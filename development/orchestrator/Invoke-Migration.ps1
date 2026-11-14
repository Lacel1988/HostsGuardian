#Requires -Version 7.2
param(
 [ValidateSet('Apply','Rollback')][string]$Mode='Apply',
 [Parameter(Mandatory)][string]$ExpectedReviewSha256,
 [Parameter(Mandatory)][string]$ExpectedTransactionSha256,
 [string]$ExpectedJournalSha256,
 [Parameter(Mandatory)][string]$PackageRoot
)
$ErrorActionPreference='Stop'
$operator='@HG_WINDOWS_MACHINE_SID@-1001'
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
if($id.User.Value -cne $operator -or -not ([Security.Principal.WindowsPrincipal]::new($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){
 throw 'BLOCK: Elevated Operator console required'
}
$package=[IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($PackageRoot))
$helper=[IO.File]::ReadAllBytes((Join-Path $package 'Transaction.ps1'))
if($ExpectedTransactionSha256 -notmatch '^[a-fA-F0-9]{64}$' -or [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($helper)) -ine $ExpectedTransactionSha256){
 throw 'BLOCK: Transaction hash differs'
}
. ([scriptblock]::Create([Text.UTF8Encoding]::new($false,$true).GetString($helper).TrimStart([char]0xfeff)))
Assert-ProtectedPolicyAcl $package $operator @()
Assert-ProtectedAncestors $package $operator
$review=Read-PinnedText "$package/review.json" $ExpectedReviewSha256 | ConvertFrom-Json -AsHashtable
Assert-ApplyReview $review
$entryBytes=[Text.UTF8Encoding]::new($false,$true).GetBytes($MyInvocation.MyCommand.ScriptBlock.ToString())
$entryHash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($entryBytes)).ToLowerInvariant()
if($review.files['Invoke-Migration.ps1'] -cne $entryHash -or
   $review.files['Transaction.ps1'] -ine $ExpectedTransactionSha256){throw 'BLOCK: Reviewed entry point or transaction differs'}
if($review.source_transition_sha256 -cnotmatch '^[0-9a-f]{64}$'){throw 'BLOCK: Approved source identity required'}
$boundary=Read-PinnedText "$package/runtime-boundary.ps1" $review.files['runtime-boundary.ps1']
. ([scriptblock]::Create($boundary))
$bundle=Read-RuntimeBundle $package 'runtime-code.candidate.json' $review.files['runtime-code.candidate.json']
$cfg=Read-PinnedText "$package/supervision.candidate.json" $review.files['supervision.candidate.json'] | ConvertFrom-Json -AsHashtable
$pilot='C:\ProgramData\HostsGuardianGovernancePilot'
$runtimeParent=Join-Path $pilot 'runtime'
$target=Join-Path $runtimeParent 'protected-orchestrator'
$stage=Join-Path $runtimeParent 'protected-orchestrator.staged'
$policy=Join-Path $pilot 'policy'
$objects=Join-Path $policy 'protected-objects.json'
$supervision=Join-Path $policy 'supervision.json'
$dir=Join-Path $package 'execution'
$journal=Join-Path $dir 'journal.json'
$root=$bundle.manifest.git.root
$common=$bundle.manifest.git.common
if([IO.Path]::GetPathRoot($package) -ine 'C:\' -or [IO.Path]::GetPathRoot($root) -ine 'C:\'){throw 'BLOCK: C: package and worktree required'}
foreach($base in @($root,$common,$pilot)){
 if($package -ieq $base -or $package.StartsWith($base+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'BLOCK: Package must be outside source, Git and live runtime'}
}
if($cfg.schema -cne 'hg-codex-orchestrator-v1' -or $cfg.allow_development -ne $false -or $cfg.allow_recovery -ne $false -or
   $cfg.root -ine $root -or $cfg.execution_manifest_sha256 -cne $bundle.pin -or
   $bundle.manifest.git.git -ine (Join-Path $target 'git/git.exe') -or
   $cfg.acl_manifest -ine $objects -or $cfg.acl_manifest_source -ine $objects -or
   $cfg.acl_manifest_sha256 -cne $review.files['protected-objects.candidate.json']){
 throw 'BLOCK: Runtime, policy or source binding differs'
}
$manifest=Read-PinnedText "$package/protected-objects.candidate.json" $cfg.acl_manifest_sha256
$expectedObjects=@($manifest | ConvertFrom-Json)
if($cfg.code_pins.Count -ne $bundle.manifest.files.Count){throw 'BLOCK: Unexpected launcher code pin set'}
foreach($name in $bundle.manifest.files.Keys){
 if($cfg.code_pins[(Join-Path $target $name)] -cne $bundle.manifest.files[$name]){throw "BLOCK: Launcher code pin differs: $name"}
}
if($expectedObjects.Count -ne $review.objects){throw 'BLOCK: Approved object count differs'}
function Assert-Destinations {
 Assert-ProtectedAncestors $pilot $operator
 foreach($path in @($pilot,$runtimeParent)){Assert-ProtectedPolicyAcl $path $operator (Get-LegacyAclReaders)}
 foreach($path in @($policy,$objects,$supervision)){Assert-ProtectedPolicyAcl $path $operator (Get-LegacyAclReaders -ExecutorOnly)}
}
function Assert-Quiescent {
 $systemService=Get-CimInstance Win32_Service -Filter "Name='CodexSandboxService.OpenAI.Codex'"
 $running=Get-CimInstance Win32_Process
 if($running | Where-Object {
   $knownService=$_.Name -ieq 'codex-windows-sandbox-service.exe' -and $_.SessionId -eq 0 -and
    $null -ne $systemService -and $systemService.State -eq 'Running' -and
    $systemService.StartName -ceq 'LocalSystem' -and $_.ProcessId -eq $systemService.ProcessId
   -not $knownService -and ($_.Name -match '^(git(?:-.*)?|scalar|codex.*|chatgpt.*)\.exe$' -or
    $_.CommandLine -match 'orchestrator\.managed')
 }){
  throw 'BLOCK: Active Git, agent or Orchestrator'
 }
 if(Get-ScheduledTask | Where-Object { $_.State -eq 'Running' -and ($_.TaskName -match 'Git|Scalar|HostsGuardian' -or ($_.Actions.Execute -match 'git|scalar')) }){
  throw 'BLOCK: Active Git or runtime scheduled task'
 }
 if(Get-ChildItem -LiteralPath $common -Force -Recurse -File -Filter '*.lock'){throw 'BLOCK: Git lock present'}
}
function Assert-CurrentSource([bool]$stagedGit){
 Assert-ManifestObjects $expectedObjects (Get-ManifestObjects $expectedObjects $root $common $null $false)
 $state=Invoke-SealedSourceSnapshot $cfg.python $bundle $stagedGit
 Assert-ApprovedSource $state $review.source_transition_sha256
}
$created=$false
$mutex=$null
$locks=[Collections.Generic.List[IO.FileStream]]::new()
try{
 $mutex=[Threading.Mutex]::new($false,'Global\HostsGuardianManagedOrchestrator',[ref]$created)
 if(-not $created){throw 'BLOCK: Supervisor or migration mutex exists'}
 Assert-Destinations
 Assert-Quiescent
 Assert-ProtectedPolicyAcl $dir $operator @()
 $rows=@(
  [pscustomobject]@{Target=$objects;Before=$review.files['protected-objects.before.json'];After=$cfg.acl_manifest_sha256;Backup="$package/protected-objects.before.json";New="$package/protected-objects.candidate.json";Acl=(Get-Acl -LiteralPath $objects).Sddl}
  [pscustomobject]@{Target=$supervision;Before=$review.files['supervision.before.json'];After=$review.files['supervision.candidate.json'];Backup="$package/supervision.before.json";New="$package/supervision.candidate.json";Acl=(Get-Acl -LiteralPath $supervision).Sddl}
 )
 if($Mode -ceq 'Rollback'){
  $record=Read-PinnedText $journal $ExpectedJournalSha256 | ConvertFrom-Json -AsHashtable
  $runtime=@{stage=$stage;target=$target;tree_sha256=$record.runtime.tree_sha256;manifest_sha256=$bundle.pin}
  Restore-RuntimeTransaction $journal $ExpectedJournalSha256 $runtime $rows $dir {
   Confirm-Hashes $rows "ROLLBACK $($bundle.pin) $ExpectedJournalSha256"
   Assert-Destinations
   Assert-Quiescent
  }
  if(-not (Test-Path "$dir/rolled-back.json")){Save-Json "$dir/rolled-back.json" @{state='RESTORED'}}
  'RESTORED'
  return
 }
 if(@(Get-ChildItem -LiteralPath $dir -Force).Count){throw 'BLOCK: Execution directory must be empty'}
 Assert-Rows $rows $true
 Lock-ProtectedPython $cfg $operator $locks
 $runtime=Stage-RuntimeBundle $bundle $stage $target $operator
 if((Get-Acl -LiteralPath (Join-Path $stage 'Start-HostsGuardian.ps1')).Sddl -cne $review.launcher_acl_sddl){
  throw 'BLOCK: Staged launcher ACL differs from reviewed SDDL'
 }
 Assert-CurrentSource $true
 $rows | Format-Table Target,Before,After -Wrap | Out-Host
 Confirm-Hashes $rows "APPLY $($bundle.pin) $($review.source_transition_sha256)"
 Apply-Rows $rows $dir {
  Assert-Destinations
  Assert-Quiescent
  Assert-Rows $rows $false
  foreach($row in $rows){if((Hash $row.Target) -cne $row.After){throw 'Published policy differs'}}
  Assert-CurrentSource $false
 } -runtime $runtime -anchor {
  param($path,$digest)
  Confirm-Journal $path $digest
  Assert-Destinations
  Assert-Quiescent
  Assert-CurrentSource $true
 }
 'MIGRATION_APPLIED | ACCEPTANCE=PENDING | GOVERNANCE STOP'
}finally{
 foreach($stream in $locks){$stream.Dispose()}
 if($mutex){$mutex.Dispose()}
}
