Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Hash($p) {
 if ([IO.File]::Exists($p)) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant() }
 elseif (Test-Path -LiteralPath $p) { throw "Nem fájl: $p" }
 else { 'ABSENT' }
}
function Durable($p,[byte[]]$bytes) {
 $s=[IO.File]::Open($p,'CreateNew','Write','None')
 try { $s.Write($bytes,0,$bytes.Length); $s.Flush($true) } finally { $s.Dispose() }
}
function Save-Json($p,$data) {
 Durable $p ([Text.Encoding]::UTF8.GetBytes(($data | ConvertTo-Json -Depth 20)))
}
function Check-Path($p) {
 for($x=$p;$x;$x=[IO.Path]::GetDirectoryName($x)){
  if (Test-Path -LiteralPath $x) {
   if ((Get-Item -LiteralPath $x -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {throw "Reparse: $x"}
  }
 }
}
function Assert-ProtectedPolicyAcl($path,$operatorSid,$readers) {
 Check-Path $path
 $acl=[Security.AccessControl.RawSecurityDescriptor]::new((Get-Acl -LiteralPath $path).Sddl)
 Assert-ClosedAcl $path $acl $operatorSid $readers @($operatorSid)
}
function Assert-ClosedAcl($path,$acl,$operatorSid,$readers,$owners) {
 if($null -eq $acl.Owner -or $acl.Owner.Value -notin $owners -or $null -eq $acl.DiscretionaryAcl){
  throw "Védetlen policy ACL: $path"
 }
 foreach($ace in $acl.DiscretionaryAcl){
  if($ace.AceType -eq 'AccessDenied'){continue}
  if($ace.AceType -ne 'AccessAllowed'){throw "Nem támogatott policy ACE: $path"}
  $sid=$ace.SecurityIdentifier.Value
  if($sid -notin @($operatorSid,'S-1-5-18','S-1-5-32-544') -and
     ($sid -notin $readers -or ($ace.AccessMask -band (-bnot 0x1200a9)))){throw "Idegen policy ACL-jogosultság: $path"}
 }
}
function Get-LegacyAclReaders([switch]$ExecutorOnly) {
 # Existing read-only ACEs can remain during the offline transition.
 # These SIDs are never resolved, provisioned or used to run a process.
 if(-not $ExecutorOnly){'@HG_WINDOWS_MACHINE_SID@-1005'}
 '@HG_WINDOWS_MACHINE_SID@-1006'
 if(-not $ExecutorOnly){'@HG_WINDOWS_MACHINE_SID@-1007'}
}
function Assert-ProtectedAncestors($path,$operatorSid) {
 Check-Path $path
 $programData='C:\ProgramData'
 $pilot=Join-Path $programData 'HostsGuardianGovernancePilot'
 $pilotReaders=Get-LegacyAclReaders
 for($parent=[IO.Path]::GetDirectoryName($path);$parent;$parent=[IO.Path]::GetDirectoryName($parent)){
  $acl=[Security.AccessControl.RawSecurityDescriptor]::new((Get-Acl -LiteralPath $parent).Sddl)
  $trusted=@($operatorSid,'S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
  if($null -eq $acl.Owner -or $acl.Owner.Value -notin $trusted -or $null -eq $acl.DiscretionaryAcl){throw "BLOCK: Untrusted ancestor owner or DACL: $parent"}
  foreach($ace in $acl.DiscretionaryAcl){
   if($ace.AceFlags -band [Security.AccessControl.AceFlags]::InheritOnly){continue}
   if($ace.AceType -eq 'AccessDenied'){continue}
   if($ace.AceType -ne 'AccessAllowed'){throw "BLOCK: Unsupported ancestor ACE: $parent"}
   if($path -ieq $pilot -and $parent -ieq $programData -and
      $ace.SecurityIdentifier.Value -eq 'S-1-5-32-545' -and $ace.AccessMask -eq 0x116 -and
      $ace.AceFlags -eq [Security.AccessControl.AceFlags]::ContainerInherit){
    $pilotItem=Get-Item -LiteralPath $pilot -Force
    if(-not $pilotItem.PSIsContainer){throw 'BLOCK: Protected pilot directory required'}
    $pilotAcl=[Security.AccessControl.RawSecurityDescriptor]::new((Get-Acl -LiteralPath $pilot).Sddl)
    if(-not ($pilotAcl.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected)){
     throw 'BLOCK: Pilot DACL must be protected from inheritance'
    }
    Assert-ClosedAcl $pilot $pilotAcl $operatorSid $pilotReaders @($operatorSid)
    # The existing pilot child also establishes that ProgramData is nonempty.
    continue
   }
   # On an existing ancestor, adding an unrelated sibling cannot replace the protected child.
   # Delete, delete-child, ACL/owner changes, generic write and reparse-related writes can.
   if($ace.SecurityIdentifier.Value -notin $trusted -and ($ace.AccessMask -band 0x500d0150)){
    throw "BLOCK: Untrusted ancestor mutation or delete-child grant: $parent"
   }
  }
 }
}
function Assert-ApplyReview($review){
 if($review['approval'] -cne 'APPROVED' -or [string]::IsNullOrWhiteSpace($review['independent_review_ref'])){
  throw 'Apply BLOCK: független jóváhagyás függőben'
 }
 if($review['acl_verified'] -isnot [bool] -or -not $review['acl_verified'] -or
    [string]::IsNullOrWhiteSpace($review['acl_evidence_ref']) -or
    [string]::IsNullOrWhiteSpace($review['launcher_acl_sddl'])){
  throw 'Apply BLOCK: éles ACL-bizonyíték hiányzik'
 }
 $acl=[Security.AccessControl.RawSecurityDescriptor]::new($review['launcher_acl_sddl'])
 if($null -eq $acl.Owner -or $null -eq $acl.Group -or $null -eq $acl.DiscretionaryAcl){throw 'Hiányos launcher ACL'}
}
function Assert-Rows($rows,[bool]$initial) {
 foreach($x in $rows){
  Check-Path $x.Target
  if((Hash $x.New) -ne $x.After){throw "Új fájl hash eltér: $($x.New)"}
  if($x.Before -ne 'ABSENT' -and (Hash $x.Backup) -ne $x.Before){throw "Mentés hash eltér: $($x.Backup)"}
  $h=Hash $x.Target
  if($h -ne $x.Before -and ($initial -or $h -ne $x.After)){throw "Eltérő célállapot: $($x.Target)"}
  if($x.Acl -isnot [string] -or -not $x.Acl){throw 'Hiányzó journal ACL'}
  if($h -ne 'ABSENT' -and (Get-Acl -LiteralPath $x.Target).Sddl -cne $x.Acl){throw "ACL-eltérés: $($x.Target)"}
 }
}
function Confirm-Hashes($rows,$prefix) {
 $token=$prefix+' '+(($rows | ForEach-Object {$_.After}) -join ' ')
 if((Read-Host "Írd be pontosan: $token") -cne $token){throw 'Nincs pontos hash-jóváhagyás'}
}
function Read-PinnedBytes($path,$expected) {
 $bytes=[IO.File]::ReadAllBytes($path)
 if($expected -notmatch '^[a-fA-F0-9]{64}$' -or [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)) -ine $expected){throw "Független hash eltér: $path"}
 ,$bytes
}
function Read-PinnedText($path,$expected) {
 $bytes=Read-PinnedBytes $path $expected
 [Text.UTF8Encoding]::new($false,$true).GetString($bytes).TrimStart([char]0xfeff)
}
function Get-CodexRefType([string]$ref) {
 $prefix='refs/codex/turn-diffs'
 $uuid='[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'
 if($ref -cmatch "^$prefix/(?:captures/[0-9]{13}/$uuid/base|checkpoints/[0-9a-f]{32}/[0-9a-f]{32}/[0-9]{13}/$uuid)$"){return 'file'}
 if($ref -ceq $prefix -or $ref -cmatch "^$prefix/(?:captures(?:/[0-9]{13}(?:/$uuid)?)?|checkpoints(?:/[0-9a-f]{32}(?:/[0-9a-f]{32}(?:/[0-9]{13})?)?)?)$"){return 'directory'}
}
function Select-StableGitRefs($rows) {
 foreach($line in $rows){
  $ref,$oid,$symref=$line -csplit "`t",3
  if(-not $ref.StartsWith('refs/',[StringComparison]::Ordinal) -or $oid -cnotmatch '^[0-9a-f]{40}$' -or $null -eq $symref){throw "BLOCK: Érvénytelen Git-ref: $line"}
  if((Get-CodexRefType $ref) -ceq 'file'){
   if($symref){throw "BLOCK: Szimbolikus Codex-ref: $ref"}
  }else{$line}
 }
}
function Get-ManifestObjects($expected,$root,$common,$launcher,[bool]$installed) {
 $actual=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
 foreach($entry in $expected){
  if($entry.kind -ceq 'ancestor' -and (Test-Path -LiteralPath $entry.path)){
   Check-Path $entry.path
   if(-not (Test-Path -LiteralPath $entry.path -PathType Container)){throw "BLOCK: Az ancestor nem könyvtár: $($entry.path)"}
   $actual[$entry.path]='ancestor:directory'
  }
 }
 foreach($base in @($root,$common)){
  Check-Path $base
  if(-not (Test-Path -LiteralPath $base -PathType Container)){throw "BLOCK: Hiányzó forráskönyvtár: $base"}
  $actual[$base]='source:directory'
  foreach($item in Get-ChildItem -LiteralPath $base -Recurse -Force -ErrorAction Stop){
   if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw "BLOCK: Reparse: $($item.FullName)"}
   $type=if($item.Attributes -band [IO.FileAttributes]::Directory){'directory'}else{'file'}
   if($base -ieq $common){
    $ref=$item.FullName.Substring($common.Length+1).Replace('\','/')
    $codexType=Get-CodexRefType $ref
    if($codexType){
     if($codexType -cne $type){throw "BLOCK: Codex-ref típuseltérés: $ref"}
     if($type -ceq 'file'){
      $raw=[IO.File]::ReadAllText($item.FullName)
      if($raw -cnotmatch '\A[0-9a-f]{40}\r?\n\z'){throw "BLOCK: Érvénytelen laza Codex-ref: $ref"}
     }
     continue
    }
   }
   $actual[$item.FullName]="source:$type"
  }
 }
 if(-not $launcher){return ,$actual}
 Check-Path $launcher
 if($installed){
  if(-not (Test-Path -LiteralPath $launcher -PathType Leaf) -or -not $actual.ContainsKey($launcher)){throw 'BLOCK: A telepített launcher hiányzik vagy nem fájl'}
 }else{
  if((Test-Path -LiteralPath $launcher) -or $actual.ContainsKey($launcher)){throw 'BLOCK: A launcher már létezik'}
  $actual.Add($launcher,'source:file')
 }
 return ,$actual
}
function Assert-ManifestObjects($expected,$actual) {
 $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
 $differences=@(foreach($entry in $expected){
  if($entry.kind -cnotin @('ancestor','source') -or $entry.fs_type -cnotin @('file','directory') -or
     ($entry.kind -ceq 'ancestor' -and $entry.fs_type -cne 'directory') -or
     -not [IO.Path]::IsPathFullyQualified($entry.path)){throw "BLOCK: Érvénytelen jóváhagyási jegyzékbejegyzés: $($entry.path)"}
  if(-not $seen.Add($entry.path)){throw "BLOCK: Dupla jegyzékútvonal: $($entry.path)"}
  if(-not $actual.ContainsKey($entry.path)){"Hiányzik: $($entry.path)"}
  elseif($actual[$entry.path] -cne "$($entry.kind):$($entry.fs_type)"){"Eltérő kind vagy fájltípus: $($entry.path) ($($entry.kind):$($entry.fs_type) -> $($actual[$entry.path]))"}
 }
 foreach($path in $actual.Keys){if(-not $seen.Contains($path)){"Váratlan: $path"}})
 if($differences.Count){throw ("BLOCK: Eltérő objektumjegyzék ("+$differences.Count+"):`n"+(($differences | Select-Object -First 12) -join "`n"))}
}
function Read-Journal($path,$expected,$launcherPin){
 $data=Read-PinnedText $path $expected | ConvertFrom-Json
 $rows=@($data.rows)
 if($rows.Count -ne 3 -or $rows[2].After -cne $launcherPin){throw 'Érvénytelen journal vagy launcher pin'}
 foreach($x in $rows){if($x.After -cnotmatch '^[0-9a-f]{64}$'){throw 'Érvénytelen célhash'}}
 $rows
}
function Confirm-Journal($path,$digest){
 if((Hash $path) -cne $digest){throw "Journal changed"}
 $token="RECORDED $digest"
 if((Read-Host "Rögzítsd a journal SHA-256-ot a csomagon kívül, majd írd be: $token") -cne $token){throw 'Nincs külső journal-rögzítés'}
 if((Hash $path) -cne $digest){throw 'Journal megváltozott'}
}
function Assert-SourceTransition($before,$after,$relative,$launcherPin){
 foreach($key in @('root','branch','head','origin','index','refs','git_layout')){
  if($before[$key] -cne $after[$key]){throw "Forrásazonosság eltér: $key"}
 }
 if($before.files.ContainsKey($relative) -or $after.files[$relative] -cne $launcherPin -or $after.files.Count -ne ($before.files.Count+1)){throw 'Váratlan launcher vagy forráslista'}
 foreach($name in $before.files.Keys){
  if(-not $after.files.ContainsKey($name) -or $before.files[$name] -cne $after.files[$name]){throw "Forrás eltér: $name"}
 }
 $lines=@($after.status -split "`n")
 $line="?? $relative"
 if(@($lines | Where-Object {$_ -ceq $line}).Count -ne 1 -or (($lines | Where-Object {$_ -cne $line}) -join "`n") -cne $before.status){throw 'Git-státusz eltér'}
}
function Save-SourceTransition($before,$after,$relative,$launcherPin,$dir){
 Assert-SourceTransition $before.snapshot $after.snapshot $relative $launcherPin
 Save-Json (Join-Path $dir 'source-identity.json') @{
  before=$before.identity; after=$after.identity
  before_transition=$before.transition_identity; after_transition=$after.transition_identity
  added_path=$relative; added_sha256=$launcherPin
 }
}
function Assert-ApprovedSource($state,$expected){
 if($expected -cnotmatch '^[0-9a-f]{64}$' -or $state.transition_identity -cne $expected){
  throw 'BLOCK: A forrásállapot eltér a jóváhagyásra rögzített állapottól'
 }
}
function Change-File($x,$source,$expected,$current,$dir){
 Check-Path $x.Target
 if((Hash $x.Target) -ne $current){throw "Csere előtti eltérés: $($x.Target)"}
 if($current -ne 'ABSENT' -and (Get-Acl -LiteralPath $x.Target).Sddl -cne $x.Acl){throw "ACL-eltérés: $($x.Target)"}
 if($expected -eq 'ABSENT'){[IO.File]::Delete($x.Target); return}
 $tmp=Join-Path $dir ([guid]::NewGuid().ToString()+'.stage')
 Durable $tmp ([IO.File]::ReadAllBytes($source))
 if((Hash $tmp) -ne $expected){throw 'Stage hash eltér'}
 if($current -eq 'ABSENT'){
  if((Get-Acl -LiteralPath $tmp).Sddl -cne $x.Acl){
   $acl=[Security.AccessControl.FileSecurity]::new()
   $acl.SetSecurityDescriptorSddlForm($x.Acl,[Security.AccessControl.AccessControlSections]'Owner,Group,Access')
   [IO.FileSystemAclExtensions]::SetAccessControl([IO.FileInfo]::new($tmp),$acl)
  }
  if((Get-Acl -LiteralPath $tmp).Sddl -cne $x.Acl){throw 'Launcher stage ACL eltér'}
  [IO.File]::Move($tmp,$x.Target)
 }
 else{
  [IO.File]::Replace($tmp,$x.Target,($tmp + ".previous"),$false)
 }
 if((Get-Acl -LiteralPath $x.Target).Sddl -cne $x.Acl){throw "ACL-eltérés: $($x.Target)"}
 if((Hash $x.Target) -ne $expected){throw "Visszaolvasási eltérés: $($x.Target)"}
}
function Restore-Rows($rows,$dir){
 Assert-Rows $rows $false
 for($i=$rows.Count-1;$i -ge 0;$i--){
  $x=$rows[$i]
  if((Hash $x.Target) -eq $x.After){Change-File $x $x.Backup $x.Before $x.After $dir}
 }
 Assert-Rows $rows $true
}
function Apply-Rows($rows,$dir,[scriptblock]$verify,[int]$failAfter=0,[switch]$LeavePartial,[scriptblock]$anchor={Confirm-Journal $args[0] $args[1]},[hashtable]$runtime=$null){
 Assert-Rows $rows $true
 $journal=Join-Path $dir 'journal.json'
 $record=@{rows=$rows}
 if($runtime){$record.runtime=$runtime}
 $bytes=[Text.Encoding]::UTF8.GetBytes(($record | ConvertTo-Json -Depth 20))
 $digest=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
 Durable $journal $bytes
 & $anchor $journal $digest
 $stages=@(foreach($x in $rows){
  $stage=Join-Path $dir ([guid]::NewGuid().ToString()+'.prepared')
  Durable $stage ([IO.File]::ReadAllBytes($x.New))
  if((Hash $stage) -ne $x.After){throw 'Előkészített fájl hash eltér'}
  $stage
 })
 Assert-Rows $rows $true
 $count=0
 try{
  if($runtime){
   Assert-RuntimeTransaction $runtime $true
   if($runtime.ContainsKey('backup')){[IO.Directory]::Move($runtime.target,$runtime.backup)}
   [IO.Directory]::Move($runtime.stage,$runtime.target)
   Assert-RuntimeTransaction $runtime $false
  }
  foreach($x in $rows){
   Change-File $x $stages[$count] $x.After $x.Before $dir
   $count++
   Save-Json (Join-Path $dir "applied-$count.json") $x
   if($count -eq $failAfter){throw 'Szimulált megszakítás'}
  }
  & $verify
  if($runtime){
   Assert-RuntimeTransaction $runtime $false
   if(-not (Test-Path -LiteralPath $runtime.target -PathType Container)){throw 'Published runtime missing'}
  }
  Save-Json (Join-Path $dir 'completed.json') @{state='MIGRATION_APPLIED';acceptance='PENDING'}
 }catch{
  if(-not $LeavePartial){
   if($runtime){$null=Get-RuntimeTransactionState $runtime}
   Restore-Rows $rows $dir
   if($runtime){Restore-RuntimeDirectories $runtime}
   Save-Json (Join-Path $dir 'rolled-back.json') @{state='RESTORED'}
  }
  throw
 }
}

function Get-RuntimeTreeIdentity($root){
 Check-Path $root
 $rootItem=Get-Item -Force -LiteralPath $root
 if(-not $rootItem.PSIsContainer){throw 'Runtime target is not a directory'}
 $tree=[Collections.Generic.SortedDictionary[string,string]]::new([StringComparer]::Ordinal)
 $tree.Add('.',(Get-Acl -LiteralPath $root).Sddl)
 $pending=[Collections.Generic.Stack[string]]::new()
 $pending.Push($root)
 while($pending.Count){
  foreach($item in Get-ChildItem -Force -LiteralPath $pending.Pop()){
   if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw "Linked runtime object: $($item.FullName)"}
   $name=[IO.Path]::GetRelativePath($root,$item.FullName)
   $acl=(Get-Acl -LiteralPath $item.FullName).Sddl
   if($item.PSIsContainer){$pending.Push($item.FullName);$tree.Add($name,"directory $acl")}
   else{$tree.Add($name,"file $(Hash $item.FullName) $acl")}
  }
 }
 $bytes=[Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $tree -Compress))
 [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
}

function Get-RuntimeTransactionState($runtime){
 Check-Path $runtime.stage
 Check-Path $runtime.target
 $staged=Test-Path -LiteralPath $runtime.stage
 $installed=Test-Path -LiteralPath $runtime.target
 if(-not $runtime.ContainsKey('backup')){
  if($staged -eq $installed){throw 'Ambiguous or occupied runtime destination'}
  $present=if($staged){$runtime.stage}else{$runtime.target}
  if((Get-RuntimeTreeIdentity $present) -cne $runtime.tree_sha256){throw 'Runtime tree differs from journal'}
  if($staged){return 'staged'}
  return 'installed'
 }
 Check-Path $runtime.backup
 $paths=@($runtime.stage,$runtime.target,$runtime.backup)
 $parent=[IO.Path]::GetDirectoryName($runtime.target)
 if(@($paths | Sort-Object -Unique).Count -ne 3 -or
    @($paths | Where-Object {
     -not [IO.Path]::IsPathFullyQualified($_) -or $_ -cne [IO.Path]::GetFullPath($_) -or
     [IO.Path]::GetDirectoryName($_) -ine $parent
    }).Count -or $runtime.before_tree_sha256 -cnotmatch '^[0-9a-f]{64}$'){
  throw 'Invalid runtime replacement paths or old tree pin'
 }
 $backedUp=Test-Path -LiteralPath $runtime.backup
 if($staged -and $installed -and -not $backedUp){
  $state='staged'; $old=$runtime.target; $new=$runtime.stage
 }elseif($staged -and -not $installed -and $backedUp){
  $state='between-renames'; $old=$runtime.backup; $new=$runtime.stage
 }elseif(-not $staged -and $installed -and $backedUp){
  $state='installed'; $old=$runtime.backup; $new=$runtime.target
 }else{
  throw 'Ambiguous runtime replacement state'
 }
 if((Get-RuntimeTreeIdentity $old) -cne $runtime.before_tree_sha256 -or
    (Get-RuntimeTreeIdentity $new) -cne $runtime.tree_sha256){
  throw 'Runtime tree differs from journal'
 }
 $state
}

function Assert-RuntimeTransaction($runtime,[bool]$initial){
 $expected=if($initial){'staged'}else{'installed'}
 if((Get-RuntimeTransactionState $runtime) -cne $expected){throw 'Unexpected runtime transaction phase'}
}

function Restore-RuntimeDirectories($runtime){
 $state=Get-RuntimeTransactionState $runtime
 if($state -ceq 'installed'){[IO.Directory]::Move($runtime.target,$runtime.stage)}
 if($runtime.ContainsKey('backup') -and $state -cne 'staged'){
  [IO.Directory]::Move($runtime.backup,$runtime.target)
 }
 Assert-RuntimeTransaction $runtime $true
}

function Restore-RuntimeTransaction($journal,$pin,$expectedRuntime,$expectedRows,$dir,[scriptblock]$confirm){
 $record=Read-PinnedText $journal $pin | ConvertFrom-Json -AsHashtable
 $savedRuntime=$record['runtime']
 if(($null -eq $savedRuntime) -ne ($null -eq $expectedRuntime)){throw 'Runtime journal binding differs'}
 if($expectedRuntime){
  if($savedRuntime.Count -ne $expectedRuntime.Count){throw 'Runtime journal binding differs'}
  foreach($key in $expectedRuntime.Keys){
   if($savedRuntime[$key] -cne $expectedRuntime[$key]){throw "Runtime journal binding differs: $key"}
  }
 }
 if(@($record.rows).Count -ne 2 -or @($expectedRows).Count -ne 2){throw 'Policy journal row count differs'}
 for($i=0;$i -lt 2;$i++){
  $entry=$record.rows[$i]
  foreach($key in 'Target','Before','After','Backup','New','Acl'){
   if($entry[$key] -cne $expectedRows[$i].$key){throw "Policy journal binding differs: $key"}
  }
 }
 if($expectedRuntime){$null=Get-RuntimeTransactionState $expectedRuntime}
 Assert-Rows $expectedRows $false
 & $confirm
 if($expectedRuntime){$null=Get-RuntimeTransactionState $expectedRuntime}
 Restore-Rows $expectedRows $dir
 if($expectedRuntime){Restore-RuntimeDirectories $expectedRuntime}
}
