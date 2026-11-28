#Requires -Version 7.2
param(
 [ValidateSet('Apply','Rollback','Rebind','RollbackRebind')][string]$Mode='Apply',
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
$rebind=$Mode -cin @('Rebind','RollbackRebind')
$workspaceGit=$bundle.manifest.git
if($rebind){
 $workspaceGit=$cfg.workspace_git
 if($null -eq $workspaceGit -or $workspaceGit.Count -ne $bundle.manifest.git.Count -or
    @($bundle.manifest.git.Keys | Where-Object {-not $workspaceGit.Contains($_)}).Count -or
    $workspaceGit.git -cne $bundle.manifest.git.git -or
    $workspaceGit.git_sha256 -cne $bundle.manifest.git.git_sha256 -or
    ($workspaceGit.git_libraries | ConvertTo-Json -Compress) -cne ($bundle.manifest.git.git_libraries | ConvertTo-Json -Compress)){
  throw 'BLOCK: Policy-only workspace binding changes the installed Git inventory'
 }
}
$root=$workspaceGit.root
$common=$workspaceGit.common
$managedLockPath=Join-Path $common 'hostsguardian-managed.lock'
$legacyMode=$cfg.schema -ceq 'hg-codex-orchestrator-v1' -and
 $cfg.allow_development -is [bool] -and -not $cfg.allow_development
$developmentMode=$cfg.schema -ceq 'hg-codex-orchestrator-v2' -and
 $cfg.allow_development -is [bool] -and $cfg.allow_development
$replacement=$null
if($developmentMode -and -not $rebind){
 $beforeTree=$review.runtime_before_tree_sha256
 if($beforeTree -cnotmatch '^[0-9a-f]{64}$'){throw 'BLOCK: Reviewed installed runtime tree required'}
 $replacement=@{backup=(Join-Path $runtimeParent "protected-orchestrator.previous-$beforeTree");before_tree_sha256=$beforeTree}
}
if([IO.Path]::GetPathRoot($package) -ine 'C:\' -or [IO.Path]::GetPathRoot($root) -ine 'C:\'){throw 'BLOCK: C: package and worktree required'}
foreach($base in @($root,$common,$pilot)){
 if($package -ieq $base -or $package.StartsWith($base+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'BLOCK: Package must be outside source, Git and live runtime'}
}
if((-not $legacyMode -and -not $developmentMode) -or $cfg.allow_recovery -isnot [bool] -or ($legacyMode -and $cfg.allow_recovery) -or
   ($rebind -and -not $developmentMode) -or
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
 if(Get-ScheduledTask | Where-Object {
   if($_.State -ne 'Running'){return $false}
   if($_.TaskName -match 'Git|Scalar|HostsGuardian'){return $true}
   foreach($action in $_.Actions){
    if($null -eq $action){continue}
    $execute=$action.PSObject.Properties['Execute']
    if($null -ne $execute -and $execute.Value -match 'git|scalar'){return $true}
   }
   return $false
 }){
  throw 'BLOCK: Active Git or runtime scheduled task'
 }
 $gitLocks=Get-ChildItem -LiteralPath $common -Force -Recurse -File -Filter '*.lock'
 if($gitLocks | Where-Object { -not $managedLock -or $_.FullName -ine $managedLockPath }){
  throw 'BLOCK: Git lock present'
 }
}
function Assert-CurrentSource([bool]$stagedGit){
 Assert-ManifestObjects $expectedObjects (Get-ManifestObjects $expectedObjects $root $common $null $false)
 $selectedBundle=$bundle
 if($rebind){
  $selectedManifest=@{schema=$bundle.manifest.schema;files=$bundle.manifest.files;git=$workspaceGit}
  $selectedBundle=@{manifest=$selectedManifest;files=$bundle.files}
 }
 $state=Invoke-SealedSourceSnapshot $cfg.python $selectedBundle $stagedGit
 Assert-ApprovedSource $state $review.source_transition_sha256
 if($developmentMode -and ($state.identity -cne $cfg.development_initial_source_identity -or
    $state.index_identity -cne $cfg.development_initial_index_identity)){
  throw 'BLOCK: Initial protected source checkpoint differs'
 }
}
$created=$false
$mutex=$null
$managedLock=$null
$locks=[Collections.Generic.List[IO.FileStream]]::new()
try{
 $mutex=[Threading.Mutex]::new($false,'Global\HostsGuardianManagedOrchestrator',[ref]$created)
 if(-not $created){throw 'BLOCK: Supervisor or migration mutex exists'}
 Check-Path $managedLockPath
 if(Test-Path -LiteralPath $managedLockPath){
  $managedLock=[IO.File]::Open($managedLockPath,'Open','ReadWrite','ReadWrite')
  $managedLock.Lock(0,1)
 }
 Assert-Destinations
 Assert-Quiescent
 Assert-ProtectedPolicyAcl $dir $operator @()
 $rows=@(
  [pscustomobject]@{Target=$objects;Before=$review.files['protected-objects.before.json'];After=$cfg.acl_manifest_sha256;Backup="$package/protected-objects.before.json";New="$package/protected-objects.candidate.json";Acl=(Get-Acl -LiteralPath $objects).Sddl}
  [pscustomobject]@{Target=$supervision;Before=$review.files['supervision.before.json'];After=$review.files['supervision.candidate.json'];Backup="$package/supervision.before.json";New="$package/supervision.candidate.json";Acl=(Get-Acl -LiteralPath $supervision).Sddl}
 )
 if($rebind){
  $priorPolicy=Read-PinnedText "$package/supervision.before.json" $review.files['supervision.before.json'] | ConvertFrom-Json -AsHashtable
  if($priorPolicy.schema -cne 'hg-codex-orchestrator-v2' -or $priorPolicy.execution_manifest_sha256 -cne $bundle.pin){
   throw 'BLOCK: Rebind requires the same already deployed v2 runtime'
  }
  $null=Read-RuntimeBundle $target 'runtime-code.json' $bundle.pin
  if($Mode -ceq 'RollbackRebind'){
   Restore-RuntimeTransaction $journal $ExpectedJournalSha256 $null $rows $dir {
    Confirm-Hashes $rows "ROLLBACK REBIND $ExpectedJournalSha256"
    Assert-Destinations
    Assert-Quiescent
   }
   'REBIND_RESTORED'
   return
  }
  if(@(Get-ChildItem -LiteralPath $dir -Force).Count){throw 'BLOCK: Execution directory must be empty'}
  Lock-ProtectedPython $cfg $operator $locks
  Assert-CurrentSource $false
  Confirm-Hashes $rows "REBIND $($bundle.pin) $($review.source_transition_sha256)"
  Apply-Rows $rows $dir {
   Assert-Destinations
   Assert-Quiescent
   Assert-CurrentSource $false
  } -anchor {
   param($path,$digest)
   Confirm-Journal $path $digest
   Assert-Quiescent
   Assert-CurrentSource $false
  }
  'WORKSPACE_REBOUND | RUNTIME_BYTES=UNCHANGED'
  return
 }
 if($Mode -ceq 'Rollback'){
  $record=Read-PinnedText $journal $ExpectedJournalSha256 | ConvertFrom-Json -AsHashtable
  $runtime=@{stage=$stage;target=$target;tree_sha256=$record.runtime.tree_sha256;manifest_sha256=$bundle.pin}
  if($replacement){
   $runtime.backup=$replacement.backup
   $runtime.before_tree_sha256=$replacement.before_tree_sha256
  }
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
 if($replacement){
  $previous=Read-PinnedText "$package/supervision.before.json" $review.files['supervision.before.json'] | ConvertFrom-Json -AsHashtable
  $null=Read-RuntimeBundle $target 'runtime-code.json' $previous.execution_manifest_sha256
 }
 $runtime=Stage-RuntimeBundle $bundle $stage $target $operator $replacement
 if((Get-Acl -LiteralPath (Join-Path $stage 'Start-HostsGuardian.ps1')).Sddl -cne $review.launcher_acl_sddl){
  throw 'BLOCK: Staged launcher ACL differs from reviewed SDDL'
 }
 Assert-CurrentSource $true
 $rows | Format-Table Target,Before,After -Wrap | Out-Host
 $applyToken="APPLY $($bundle.pin) $($review.source_transition_sha256)"
 if($replacement){$applyToken+=" $($replacement.before_tree_sha256)"}
 Confirm-Hashes $rows $applyToken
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
 if($legacyMode){'MIGRATION_APPLIED | ACCEPTANCE=PENDING | GOVERNANCE STOP'}
 else{'MIGRATION_APPLIED | ACCEPTANCE=PENDING'}
}finally{
 foreach($stream in $locks){$stream.Dispose()}
 if($managedLock){$managedLock.Dispose()}
 if($mutex){$mutex.Dispose()}
}
