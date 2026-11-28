#Requires -Version 7.2
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

# Load the real guard without running the protected installer.
$tokens=$null
$parseErrors=$null
$path=Join-Path $PSScriptRoot '../Invoke-Migration.ps1'
$ast=[Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$parseErrors)
if($parseErrors){throw ($parseErrors -join [Environment]::NewLine)}
$guard=$ast.Find({
 param($node)
 $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Assert-Quiescent'
},$false)
if($null -eq $guard){throw 'Migration quiescence guard not found'}
. ([scriptblock]::Create($guard.Extent.Text))

$common=$PSScriptRoot
$managedLock=$null
$managedLockPath=Join-Path $common 'hostsguardian-managed.lock'
function Get-CimInstance { param($ClassName,$Filter) }
function Get-ChildItem { param($LiteralPath,[switch]$Force,[switch]$Recurse,[switch]$File,$Filter) }
function Task($state,$name,$actions){
 [pscustomobject]@{State=$state;TaskName=$name;Actions=$actions}
}

$com=New-CimInstance -Namespace 'Root/Microsoft/Windows/TaskScheduler' -ClassName MSFT_TaskComHandlerAction -ClientOnly
$git=New-ScheduledTaskAction -Execute 'C:\Tools\Git\cmd\git.exe'
$scalar=New-ScheduledTaskAction -Execute 'C:\Tools\scalar.exe'
$other=New-ScheduledTaskAction -Execute 'C:\Windows\System32\notepad.exe'
$email=[pscustomobject]@{Server='fixture.invalid';Subject='Fixture'}
$message=[pscustomobject]@{Title='Fixture';Message='Fixture'}
function Get-ScheduledTask { $fixture }
$cases=@(
 @{Name='Running COM handler';Tasks=@((Task 'Running' 'Maintenance' @($com)));Block=$false}
 @{Name='Legacy email and message actions';Tasks=@((Task 'Running' 'Maintenance' @($email,$message)));Block=$false}
 @{Name='Running unrelated Exec';Tasks=@((Task 'Running' 'Maintenance' @($other)));Block=$false}
 @{Name='Running Git Exec';Tasks=@((Task 'Running' 'Maintenance' @($git)));Block=$true}
 @{Name='Running Scalar Exec';Tasks=@((Task 'Running' 'Maintenance' @($scalar)));Block=$true}
 @{Name='Mixed COM and Git Exec';Tasks=@((Task 'Running' 'Maintenance' @($com,$other,$git)));Block=$true}
 @{Name='HostsGuardian by task name';Tasks=@((Task 'Running' 'HostsGuardianSupervisor' @($com)));Block=$true}
 @{Name='Git by task name';Tasks=@((Task 'Running' 'Git maintenance' @($message)));Block=$true}
 @{Name='Scalar by task name';Tasks=@((Task 'Running' 'Scalar maintenance' @()));Block=$true}
 @{Name='Relevant tasks not running';Tasks=@((Task 'Ready' 'HostsGuardian' @($git)),(Task 'Disabled' 'Scalar' @($scalar)));Block=$false}
 @{Name='No actions';Tasks=@((Task 'Running' 'Maintenance' $null));Block=$false}
)
foreach($case in $cases){
 $fixture=$case.Tasks
 $blocked=$false
 try{Assert-Quiescent}catch{
  if($_.Exception.Message -cne 'BLOCK: Active Git or runtime scheduled task'){throw}
  $blocked=$true
 }
 if($blocked -ne $case.Block){throw "Unexpected migration decision: $($case.Name)"}
 "PASS $($case.Name)"
}
