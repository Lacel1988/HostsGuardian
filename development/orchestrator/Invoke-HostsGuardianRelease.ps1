#Requires -Version 7.2
param(
 [ValidateSet('Run','Inspect','Deploy','Select')][string]$Mode='Run',
 [string]$ReleaseSource,
 [string]$Selection,
 [string]$ExpectedActive,
 [string]$LegacyWitness,
 [string[]]$RuntimeArguments=@('--workspace-status')
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$pilot='C:\ProgramData\HostsGuardianGovernancePilot'
$runtimeHome=Join-Path $pilot 'runtime'
$releaseHome=Join-Path $runtimeHome 'releases'
$hostPath=Join-Path $runtimeHome 'Invoke-HostsGuardianRelease.ps1'
$keyName='SOFTWARE\HostsGuardianGovernancePilot'
$sidType=[Security.Principal.SecurityIdentifier]
$operator=(Get-Acl -LiteralPath $pilot).GetOwner($sidType)
$operatorSid=$operator.Value
$allowed=@($operatorSid,'S-1-5-18','S-1-5-32-544')
$reader=$operatorSid -replace '-1001$','-1006'
$utf8=[Text.UTF8Encoding]::new($false,$true)

function Get-Pin($path){
 (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
}
function Get-FileAcl($path){
 [Security.AccessControl.RawSecurityDescriptor]::new((Get-Acl -LiteralPath $path).Sddl)
}
function Assert-NoAlias($path){
 for($item=$path;$item;$item=[IO.Path]::GetDirectoryName($item)){
  if((Test-Path -LiteralPath $item) -and
     ((Get-Item -LiteralPath $item -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)){
   throw "Reparse point is not allowed: $item"
  }
 }
}
function Assert-ClosedDescriptor($descriptor,$name,[switch]$AllowReaders){
 if($null -eq $descriptor.Owner -or $descriptor.Owner.Value -cne $operatorSid -or
    $null -eq $descriptor.DiscretionaryAcl){throw "Unexpected owner or DACL: $name"}
 foreach($ace in $descriptor.DiscretionaryAcl){
  if($ace.AceType -eq 'AccessDenied'){continue}
  if($ace.AceType -ne 'AccessAllowed'){throw "Unsupported ACE: $name"}
  $principal=$ace.SecurityIdentifier.Value
  if($principal -in $allowed){continue}
  $legacy=@($reader,($operatorSid -replace '-1001$','-1005'),($operatorSid -replace '-1001$','-1007'))
  if(-not $AllowReaders -or $principal -notin $legacy -or ($ace.AccessMask -band (-bnot 0x1200a9))){
   throw "Unreviewed permission: $name"
  }
 }
}
function Assert-ReleaseAcl($path){
 Assert-NoAlias $path
 Assert-ClosedDescriptor (Get-FileAcl $path) $path
}
function New-PrivateFolder($path){
 $acl=[Security.AccessControl.DirectorySecurity]::new()
 $acl.SetOwner($operator)
 $acl.SetAccessRuleProtection($true,$false)
 foreach($sid in $allowed){
  $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
   [Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
 }
 [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($path),$acl)
 Assert-ReleaseAcl $path
}
function Write-PinnedFile($from,$to,$pin){
 $data=[IO.File]::ReadAllBytes($from)
 if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($data)) -ine $pin){throw "Changed source: $from"}
 $security=[Security.AccessControl.FileSecurity]::new()
 $security.SetOwner($operator)
 $security.SetAccessRuleProtection($true,$false)
 foreach($sid in $allowed){
  $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
   [Security.Principal.SecurityIdentifier]::new($sid),'FullControl','Allow'))
 }
 $file=[IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new($to),'CreateNew',
  [Security.AccessControl.FileSystemRights]::FullControl,'None',4096,'None',$security)
 try{$file.Write($data,0,$data.Length);$file.Flush($true)}finally{$file.Dispose()}
 Assert-ReleaseAcl $to
}
function Get-SelectionParts([string]$value){
 if($value -cnotmatch '^(?<id>[a-z0-9][a-z0-9-]{0,47}):(?<pin>[a-f0-9]{64})$'){throw 'Invalid active release selector'}
 if($Matches.id -match '^(con|prn|aux|nul|com[0-9]|lpt[0-9])$'){throw 'Reserved release name'}
 @{id=$Matches.id;pin=$Matches.pin}
}
function Read-Active($registry){
 if($null -eq $registry){return 'UNSET'}
 $sec=$registry.GetAccessControl([Security.AccessControl.AccessControlSections]'Owner,Access')
 Assert-ClosedDescriptor ([Security.AccessControl.RawSecurityDescriptor]::new($sec.GetSecurityDescriptorBinaryForm(),0)) $keyName
 if(-not $sec.AreAccessRulesProtected){throw 'The release selector must use a protected registry DACL'}
 if('ActiveRelease' -notin $registry.GetValueNames()){return 'UNSET'}
 if($registry.GetValueKind('ActiveRelease') -ne [Microsoft.Win32.RegistryValueKind]::String){throw 'Invalid selector value type'}
 $value=$registry.GetValue('ActiveRelease')
 if($value -cne 'LEGACY'){$null=Get-SelectionParts $value}
 $value
}
function Open-Selector($hklm,[switch]$Create){
 $key=$hklm.OpenSubKey($keyName,[bool]$Create)
 if($null -ne $key -or -not $Create){return $key}
 $acl=[Security.AccessControl.RegistrySecurity]::new()
 $acl.SetOwner($operator)
 $acl.SetAccessRuleProtection($true,$false)
 foreach($sid in $allowed){
  $acl.AddAccessRule([Security.AccessControl.RegistryAccessRule]::new(
   [Security.Principal.SecurityIdentifier]::new($sid),'FullControl','Allow'))
 }
 $hklm.CreateSubKey($keyName,[Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,$acl)
}
function Read-Release($root,$selection,[switch]$Protected){
 $parts=Get-SelectionParts $selection
 Assert-NoAlias $root
 if($Protected){Assert-ReleaseAcl $root}
 $manifestPath=Join-Path $root 'release.json'
 Assert-NoAlias $manifestPath
 if($Protected){Assert-ReleaseAcl $manifestPath}
 $bytes=[IO.File]::ReadAllBytes($manifestPath)
 if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)) -ine $parts.pin){
  throw 'Release manifest hash differs'
 }
 $release=$utf8.GetString($bytes)|ConvertFrom-Json -AsHashtable
 if($release.schema -cne 'hg-release-v1' -or $release.id -cne $parts.id -or $release.files -isnot [Collections.IDictionary]){
  throw 'Release identity or schema differs'
 }
 foreach($name in 'runtime/runtime-code.json','runtime/Start-HostsGuardian.ps1','runtime/runtime-entry.py',
                    'policy/supervision.json','policy/protected-objects.json','support/Transaction.ps1','support/runtime-boundary.ps1'){
  if(-not $release.files.Contains($name)){throw "Missing release file: $name"}
 }
 $found=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 $dirs=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 foreach($name in $release.files.Keys){
  if($name -cnotmatch '^(runtime|policy|support)/[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)*$' -or
     @($name.Split('/')|Where-Object {$_ -in '.','..' -or $_.EndsWith('.')}).Count -or
     $release.files[$name] -cnotmatch '^[a-f0-9]{64}$'){throw "Invalid release member: $name"}
  for($dir=[IO.Path]::GetDirectoryName($name);$dir;$dir=[IO.Path]::GetDirectoryName($dir)){
   $null=$dirs.Add($dir.Replace('\','/'))
  }
 }
 foreach($item in Get-ChildItem -LiteralPath $root -Recurse -Force){
  Assert-NoAlias $item.FullName
  if($Protected){Assert-ReleaseAcl $item.FullName}
  $name=[IO.Path]::GetRelativePath($root,$item.FullName).Replace('\','/')
  if($item.PSIsContainer){
   if(-not $dirs.Contains($name)){throw "Unlisted release directory: $name"}
   continue
  }
  if($name -ceq 'release.json'){continue}
  if($item.LinkType -or -not $release.files.Contains($name) -or
     (Get-Pin $item.FullName) -cne $release.files[$name] -or -not $found.Add($name)){
   throw "Unlisted, linked or changed release member: $name"
  }
 }
 if($found.Count -ne $release.files.Count){throw 'Release inventory incomplete'}
 $configuration=[IO.File]::ReadAllText((Join-Path $root 'policy/supervision.json'))|ConvertFrom-Json -AsHashtable
 $canonical=Join-Path $releaseHome $parts.id
 if($configuration.execution_manifest_sha256 -cne $release.files['runtime/runtime-code.json'] -or
    $configuration.acl_manifest_sha256 -cne $release.files['policy/protected-objects.json'] -or
    $configuration.acl_manifest -ine (Join-Path $canonical 'policy\protected-objects.json') -or
    $configuration.acl_manifest_source -ine $configuration.acl_manifest){
  throw 'Runtime and both policies must form one bound release'
 }
 $runtimeManifest=[IO.File]::ReadAllText((Join-Path $root 'runtime/runtime-code.json'))|ConvertFrom-Json -AsHashtable
 if($runtimeManifest.schema -cne 'hg-runtime-code-v1' -or $configuration.code_pins.Count -ne $runtimeManifest.files.Count -or
    $runtimeManifest.git.git -ine (Join-Path $canonical 'runtime\git\git.exe') -or
    $runtimeManifest.git.git_sha256 -cne $release.files['runtime/git/git.exe']){
  throw 'Release runtime or Git manifest differs'
 }
 foreach($name in $runtimeManifest.files.Keys){
  $pin=$release.files["runtime/$name"]
  if($pin -cne $runtimeManifest.files[$name] -or
     $pin -cne $configuration.code_pins[(Join-Path $canonical ('runtime\'+$name.Replace('/','\')))]){
   throw "Release code pin differs: $name"
  }
 }
 foreach($name in $runtimeManifest.git.git_libraries.Keys){
  if($runtimeManifest.git.git_libraries[$name] -cne $release.files["runtime/git/$name"]){
   throw "Release Git library differs: $name"
  }
 }
 $release
}
function Publish-Release($source,$selection){
 $parts=Get-SelectionParts $selection
 $manifest=Read-Release $source $selection
 if(-not (Test-Path -LiteralPath $releaseHome)){New-PrivateFolder $releaseHome}
 Assert-ReleaseAcl $releaseHome
 $final=Join-Path $releaseHome $parts.id
 if(Test-Path -LiteralPath $final){
  $null=Read-Release $final $selection -Protected
  return $final
 }
 $stage=Join-Path $releaseHome ('.prepare-'+[guid]::NewGuid().ToString('N'))
 New-PrivateFolder $stage
 foreach($name in $manifest.files.Keys){
  $target=Join-Path $stage $name
  $parent=Split-Path $target
  $current=$stage
  foreach($part in ([IO.Path]::GetRelativePath($stage,$parent).Split('\'))){

   $current=Join-Path $current $part
   if(-not (Test-Path -LiteralPath $current)){New-PrivateFolder $current}
   Assert-ReleaseAcl $current
  }

  Write-PinnedFile (Join-Path $source $name) $target $manifest.files[$name]
 }
 Write-PinnedFile (Join-Path $source 'release.json') (Join-Path $stage 'release.json') $parts.pin
 $null=Read-Release $stage $selection -Protected
 [IO.Directory]::Move($stage,$final)
 $null=Read-Release $final $selection -Protected
 $final
}
function Assert-DeploySource($root,$selection){
 $release=Read-Release $root $selection -Protected
 foreach($name in 'support/Transaction.ps1','support/runtime-boundary.ps1'){
  $helper=Join-Path $root $name
  $bytes=[IO.File]::ReadAllBytes($helper)
  if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)) -ine $release.files[$name]){
   throw "Release support changed: $name"
  }
  . ([scriptblock]::Create($utf8.GetString($bytes)))
 }
 Assert-ProtectedAncestors $pilot $operatorSid
 $rt=Join-Path $root 'runtime'
 $bundle=Read-RuntimeBundle $rt 'runtime-code.json' $release.files['runtime/runtime-code.json']
 $cfg=Read-PinnedText (Join-Path $root 'policy/supervision.json') $release.files['policy/supervision.json'] | ConvertFrom-Json -AsHashtable
 $locks=[Collections.Generic.List[IO.FileStream]]::new()
 try{
  Lock-ProtectedPython $cfg $operatorSid $locks
  $snapshot=Invoke-SealedSourceSnapshot $cfg.python $bundle $false $rt
  if($snapshot.transition_identity -cne $release.source_transition_sha256 -or
     $snapshot.identity -cne $release.source_identity -or $snapshot.index_identity -cne $release.index_identity){
   throw 'Source or index changed since release review'
  }
 }finally{foreach($lock in $locks){$lock.Dispose()}}
}
function Get-LegacyRuntimeLocation($root,$selection){
 $release=Read-Release $root $selection -Protected
 $helper=Join-Path $root 'support/Transaction.ps1'
 $bytes=[IO.File]::ReadAllBytes($helper)
 if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)) -ine $release.files['support/Transaction.ps1']){
  throw 'Release transaction helper changed'
 }
 . ([scriptblock]::Create($utf8.GetString($bytes)))
 Assert-ProtectedAncestors $pilot $operatorSid
 $legacy=Join-Path $runtimeHome 'protected-orchestrator'
 $retired=Join-Path $releaseHome '.legacy-v1'
 $found=@(@($legacy,$retired)|Where-Object {Test-Path -LiteralPath $_})
 if($found.Count -ne 1 -or (Get-RuntimeTreeIdentity $found[0]) -cne
    'a01c246d688f8f76af9235eee9649735fc3e9c2ba8c05040e7caef707939a225'){
  throw 'Restored legacy runtime baseline differs'
 }
 foreach($name in 'supervision.json','protected-objects.json'){
  Assert-ProtectedPolicyAcl (Join-Path $pilot "policy\$name") $operatorSid (Get-LegacyAclReaders -ExecutorOnly)
 }
 if((Get-Pin (Join-Path $pilot 'policy\supervision.json')) -cne
    '608c880c2b6f021474fd97e096b19514c077b75d0e6da924e54052dec9e2bdc5' -or
    (Get-Pin (Join-Path $pilot 'policy\protected-objects.json')) -cne
    '246a4f956d3c7ff1155ce15ff514e12f9e98fbe2231fc25a999c52a3b8229029'){
  throw 'Restored legacy policies differ'
 }
 [ordered]@{current=$found[0];canonical=$legacy;archive=$retired}
}
function Invoke-ActiveRelease($active){
 if($active -in 'UNSET','LEGACY'){
  $legacy='C:\ProgramData\HostsGuardianGovernancePilot\runtime\protected-orchestrator'
  $cfg=Join-Path $pilot 'policy\supervision.json'
  if($RuntimeArguments.Count -ne 1 -or $RuntimeArguments[0] -cnotin '--workspace-status','--snapshot-only'){
   throw 'GOVERNANCE STOP: the selected v1 route permits source inspection only'
  }
  if((Get-Pin (Join-Path $legacy 'runtime-code.json')) -cne '66063e48b94970c46cb9db8e743c55788a75b416c679379a2988cad8f136e771' -or
     (Get-Pin (Join-Path $pilot 'policy\protected-objects.json')) -cne '246a4f956d3c7ff1155ce15ff514e12f9e98fbe2231fc25a999c52a3b8229029' -or
     (Get-Pin (Join-Path $legacy 'Start-HostsGuardian.ps1')) -cne '@LEGACY_LAUNCHER_SHA256@'){
   throw 'Protected v1 inventory differs'
  }
  & (Join-Path $legacy 'Start-HostsGuardian.ps1') -RuntimeRoot $legacy -Configuration $cfg -OperatorApproved -RuntimeArguments @('--snapshot-only') -ExpectedConfigurationHash '608c880c2b6f021474fd97e096b19514c077b75d0e6da924e54052dec9e2bdc5'
  return
 }
 $parts=Get-SelectionParts $active
 $root=Join-Path $releaseHome $parts.id
 Assert-ReleaseAcl $releaseHome
 $release=Read-Release $root $active -Protected
 $locks=[Collections.Generic.List[IO.FileStream]]::new()
 try{
  foreach($name in 'support/Transaction.ps1','support/runtime-boundary.ps1'){
   $path=Join-Path $root $name
   $locks.Add([IO.File]::Open($path,'Open','Read','Read'))
   $bytes=[IO.File]::ReadAllBytes($path)
   if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)) -ine $release.files[$name]){
    throw "Release support changed: $name"
   }
   . ([scriptblock]::Create($utf8.GetString($bytes)))
  }
  Assert-ProtectedAncestors $pilot $operatorSid
  Invoke-VerifiedLauncher (Join-Path $root 'runtime') $release.files['runtime/runtime-code.json'] (Join-Path $root 'policy\supervision.json') $release.files['policy/supervision.json'] -OperatorApproved -RuntimeArguments $RuntimeArguments
 }finally{foreach($lock in $locks){$lock.Dispose()}}
}

if([Security.Principal.WindowsIdentity]::GetCurrent().User -ne $operator){throw 'Native Windows Operator identity required'}
foreach($path in $pilot,$runtimeHome){
 Assert-NoAlias $path
 Assert-ClosedDescriptor (Get-FileAcl $path) $path -AllowReaders
}
$hklm=[Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry64')
$key=$null
try{
 $key=Open-Selector $hklm
 $active=Read-Active $key
 if($Mode -ceq 'Inspect'){
  if($active -cnotin 'UNSET','LEGACY'){
   $parts=Get-SelectionParts $active
   $null=Read-Release (Join-Path $releaseHome $parts.id) $active -Protected
  }
  [ordered]@{active=$active;selector=$keyName}|ConvertTo-Json -Compress
  return
 }
 if($Mode -ceq 'Run'){
  if($PSCommandPath -ine $hostPath){throw 'Use the installed protected release entry point'}
  Assert-ReleaseAcl $hostPath
  Invoke-ActiveRelease $active
  return
 }
 $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
 if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Elevated native Operator required'}
 if($ExpectedActive -cne $active){throw "Active release changed: $active"}
 if($Mode -ceq 'Deploy'){
  $deployment=Read-Release $ReleaseSource $Selection
  $helper=Join-Path $ReleaseSource 'support/Transaction.ps1'
  $helperBytes=[IO.File]::ReadAllBytes($helper)
  if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($helperBytes)) -ine $deployment.files['support/Transaction.ps1']){
   throw 'Deployment preflight helper changed'
  }
  . ([scriptblock]::Create($utf8.GetString($helperBytes)))
  Assert-ProtectedAncestors $pilot $operatorSid
 }elseif($Selection -cne 'LEGACY'){
  $parts=Get-SelectionParts $Selection
  $null=Read-Release (Join-Path $releaseHome $parts.id) $Selection -Protected
 }
 if($Mode -ceq 'Select' -and $PSCommandPath -ine $hostPath){throw 'Select must run from the protected release entry point'}
 $selfPin=Get-Pin $PSCommandPath
 if((Test-Path -LiteralPath $hostPath) -and (Get-Pin $hostPath) -cne $selfPin){throw 'Protected entry point differs'}
 $created=$false
 $mutex=[Threading.Mutex]::new($false,'Global\HostsGuardianManagedOrchestrator',[ref]$created)
 try{
  if(-not $created){throw 'An Orchestrator is running'}
  $token=if($Mode -ceq 'Deploy'){"DEPLOY GO $Selection"}else{"ACTIVATE GO $Selection"}
  Write-Host "Current selection $active"
  Write-Host "Protected entry SHA-256 $selfPin"
  if((Read-Host "Type $token") -cne $token){throw 'Native activation declined'}
  if($key){$key.Dispose();$key=$null}
  $key=Open-Selector $hklm
  if((Read-Active $key) -cne $active){throw 'Active release changed during approval'}
  if($key){$key.Dispose();$key=$null}
  if($Mode -ceq 'Deploy'){
   $published=Publish-Release $ReleaseSource $Selection
   Assert-DeploySource $published $Selection
   if(-not (Test-Path -LiteralPath $hostPath)){
    $temp=Join-Path $releaseHome ('.entry-'+[guid]::NewGuid().ToString('N')+'.prepared')
    Write-PinnedFile $PSCommandPath $temp $selfPin
    [IO.File]::Move($temp,$hostPath)
   }
  }
  Assert-ReleaseAcl $hostPath
  if((Get-Pin $hostPath) -cne $selfPin){throw 'Protected entry point changed'}
  if($Selection -cne 'LEGACY'){
   $parts=Get-SelectionParts $Selection
   $null=Read-Release (Join-Path $releaseHome $parts.id) $Selection -Protected
  }
  $audit=Join-Path $releaseHome '.activation'
  if(-not (Test-Path -LiteralPath $audit)){New-PrivateFolder $audit}
  Assert-ReleaseAcl $audit
  $row=[ordered]@{from=$active;to=$Selection;utc=[DateTime]::UtcNow.ToString('o');operator=$operatorSid;host_sha256=$selfPin}
  $note=Join-Path $audit ([guid]::NewGuid().ToString('N')+'.json')
  $stream=[IO.File]::Open($note,'CreateNew','Write','None')
  try{
   $bytes=$utf8.GetBytes(($row|ConvertTo-Json -Compress))
   $stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)
  }finally{$stream.Dispose()}
  $supportSelection=if($Selection -cne 'LEGACY'){$Selection}else{
   if($active -cin 'UNSET','LEGACY'){
    if(-not $LegacyWitness){throw 'Provide the reviewed installed release selector to resume legacy activation'}
    $LegacyWitness
   }else{$active}
  }
  $supportParts=Get-SelectionParts $supportSelection
  $supportRoot=Join-Path $releaseHome $supportParts.id
  $legacy=Get-LegacyRuntimeLocation $supportRoot $supportSelection
  if($Selection -cne 'LEGACY' -and $legacy.current -ceq $legacy.canonical){
   [IO.Directory]::Move($legacy.canonical,$legacy.archive)
   $legacy=Get-LegacyRuntimeLocation $supportRoot $supportSelection
   if($legacy.current -cne $legacy.archive){throw 'Legacy runtime retirement did not verify'}
  }
  $key=Open-Selector $hklm -Create
  if((Read-Active $key) -cne $active){throw 'Active release changed before publication'}
  $key.SetValue('ActiveRelease',$Selection,[Microsoft.Win32.RegistryValueKind]::String)
  $key.Flush()
  if((Read-Active $key) -cne $Selection){throw 'Active release readback failed'}
  if($Selection -ceq 'LEGACY' -and $legacy.current -ceq $legacy.archive){
   [IO.Directory]::Move($legacy.archive,$legacy.canonical)
   $legacy=Get-LegacyRuntimeLocation $supportRoot $supportSelection
   if($legacy.current -cne $legacy.canonical){throw 'Legacy runtime reactivation did not verify'}
  }
  [ordered]@{result='RELEASE_SELECTED';active=$Selection;intent=$note}|ConvertTo-Json -Compress
 }finally{$mutex.Dispose()}
}finally{
 if($key){$key.Dispose()}
 $hklm.Dispose()
}

