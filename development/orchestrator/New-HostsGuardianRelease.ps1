#Requires -Version 7.2
param(
 [Parameter(Mandatory)][string]$Source,
 [Parameter(Mandatory)][string]$Destination,
 [Parameter(Mandatory)][string]$SourceEvidence,
 [Parameter(Mandatory)][ValidatePattern('^[a-z0-9][a-z0-9-]{0,47}$')][string]$ReleaseId
)
$ErrorActionPreference='Stop'
$sourcePath=(Resolve-Path -LiteralPath $Source).Path
$destinationPath=[IO.Path]::GetFullPath($Destination)
if((Test-Path -LiteralPath $destinationPath) -or
   $destinationPath.StartsWith($sourcePath+'\', [StringComparison]::OrdinalIgnoreCase)){
 throw 'Use a new release directory outside the worktree'
}
$live='C:\ProgramData\HostsGuardianGovernancePilot'
$installed="$live\runtime\protected-orchestrator"
$policy="$live\policy"
$canonical="$live\runtime\releases\$ReleaseId"
$releaseRuntime="$canonical\runtime"
$observed=Get-Content -Raw -LiteralPath $SourceEvidence | ConvertFrom-Json -AsHashtable
$cfg=Get-Content -Raw -LiteralPath "$policy/supervision.json" | ConvertFrom-Json -AsHashtable
function Pin($path){ (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() }
function WriteJson($path,$value){
 [IO.File]::WriteAllText($path,($value | ConvertTo-Json -Depth 30),[Text.UTF8Encoding]::new($false))
}
if($observed.root -cne $sourcePath -or $cfg.root -cne $sourcePath -or
   (Pin "$policy/supervision.json") -cne $observed.installed_policy -or
   $observed.head -cne (& git --no-optional-locks -C $sourcePath rev-parse HEAD)){
 throw 'Source evidence or installed policy has changed'
}
$tooling=Join-Path $sourcePath 'development/orchestrator'
. "$tooling/Transaction.ps1"
. "$tooling/runtime-boundary.ps1"
$installedPin=$cfg.execution_manifest_sha256
$existing=Read-RuntimeBundle $installed 'runtime-code.json' $installedPin
$beforeTree=Get-RuntimeTreeIdentity $installed
$operatorSid=(Get-Acl -LiteralPath $live).GetOwner([Security.Principal.SecurityIdentifier]).Value
$machineSid=$operatorSid -replace '-1001$',''
if($machineSid -eq $operatorSid){throw 'Installed Operator SID does not have the expected RID'}
$manifest=Get-Content -Raw -LiteralPath "$installed/runtime-code.json" | ConvertFrom-Json -AsHashtable
$gitBinding=$manifest.git
$gitBinding.git=Join-Path $releaseRuntime 'git\git.exe'
$oldObjects=Get-Content -Raw -LiteralPath "$policy/protected-objects.json" | ConvertFrom-Json
$objects=Get-ManifestObjects $oldObjects $sourcePath $gitBinding.common $null $false
$objectRows=@(foreach($name in ($objects.Keys | Sort-Object)){
 $kind,$fileType=$objects[$name].Split(':')
 [ordered]@{path=$name;kind=$kind;fs_type=$fileType}
})

foreach($path in @($destinationPath,"$destinationPath/runtime","$destinationPath/runtime/orchestrator","$destinationPath/runtime/git","$destinationPath/policy","$destinationPath/support")){
 $null=New-Item -ItemType Directory -Path $path
}
$utf8=[Text.UTF8Encoding]::new($false)
function CopyBound($from,$to){
 $bytes=[IO.File]::ReadAllBytes($from)
 $relative=[IO.Path]::GetRelativePath($sourcePath,$from).Replace('\','/')
 $observedPin=$observed.tooling_sha256[$relative]
 if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant() -cne $observedPin){
  throw "Source file differs from protected snapshot: $relative"
 }
 $text=[Text.UTF8Encoding]::new($false,$true).GetString($bytes).TrimStart([char]0xfeff)
 $text=$text.Replace('@HG_WINDOWS_MACHINE_SID@',$machineSid).Replace('@HG_PRIMARY_PARENT@',(Split-Path (Split-Path $gitBinding.common)))
 [IO.File]::WriteAllText($to,$text,$utf8)
}
$runtimeFiles=@($existing.manifest.files.Keys)+@('orchestrator/project_checks.py')
$manifest.files=[ordered]@{}
$cfg.code_pins=[ordered]@{}
foreach($name in ($runtimeFiles | Sort-Object -Unique)){
 $relative=if($name -ceq 'Start-HostsGuardian.ps1'){'Start-HostsGuardian.ps1.review'}else{$name}
 CopyBound "$tooling/$relative" "$destinationPath/runtime/$name"
 $pin=Pin "$destinationPath/runtime/$name"
 $manifest.files[$name]=$pin
 $cfg.code_pins[(Join-Path $releaseRuntime $name.Replace('/','\'))]=$pin
}
foreach($name in $existing.git_files.Keys){
 [IO.File]::WriteAllBytes("$destinationPath/runtime/git/$name",$existing.git_files[$name])
}
foreach($name in 'Transaction.ps1','runtime-boundary.ps1'){
 CopyBound "$tooling/$name" "$destinationPath/support/$name"
}
WriteJson "$destinationPath/policy/protected-objects.json" $objectRows
WriteJson "$destinationPath/runtime/runtime-code.json" $manifest
$cfg.schema='hg-codex-orchestrator-v2'
$cfg.allow_development=$true
$cfg.allow_recovery=$true
$cfg.execution_manifest_sha256=Pin "$destinationPath/runtime/runtime-code.json"
$cfg.acl_manifest=Join-Path $canonical 'policy\protected-objects.json'
$cfg.acl_manifest_source=$cfg.acl_manifest
$cfg.acl_manifest_sha256=Pin "$destinationPath/policy/protected-objects.json"
$cfg.development_initial_source_identity=$observed.source_identity
$cfg.development_initial_index_identity=$observed.index_identity
$cfg['workspace_git']=$gitBinding
$cfg.development_components=[ordered]@{
 wpf=@('rc2/source/HostsGuardian.Wpf','HostsGuardian.Wpf')
 core=@('rc2/source/HostsGuardian.Core','HostsGuardian.Core')
 engine=@('rc2/source/HostsGuardian.DnsEngine','HostsGuardian.DnsEngine')
 tests=@('rc2/source/HostsGuardian.RegressionTests','rc2/tests','rc2/migration-checks',
         'HostsGuardian.RegressionTests','HostsGuardian.Wpf.RegressionTests','network-validator')
 monitor=@('linux-monitor','rc2/source/linux-monitor')
 tooling=@('development')
 documentation=@('docs')
 console=@('HostsGuardian.Console')
 solution=@('HostsGuardian.sln')
}
$cfg.development_requirements=[ordered]@{
 'ARCH-01'=@($cfg.development_components.Keys)
 'UX-01'=@('wpf')
 'UX-02'=@('wpf')
 'UX-03'=@('wpf')
 'UX-04'=@('wpf')
 'SEC-01'=@('core','engine','wpf','tooling','monitor')
}
$dotnet='C:\Program Files\dotnet\dotnet.exe'
$cfg.dotnet_sdk_version=(& $dotnet --version | Select-Object -Last 1).Trim()
$cfg.dotnet_sha256=Pin $dotnet
$cfg.nuget_packages=[ordered]@{}
foreach($name in 'system.security.cryptography.protecteddata/8.0.0/system.security.cryptography.protecteddata.8.0.0.nupkg',
                  'bouncycastle.cryptography/2.6.2/bouncycastle.cryptography.2.6.2.nupkg'){
 $file=(Resolve-Path -LiteralPath (Join-Path $env:USERPROFILE ".nuget/packages/$name")).Path
 $cfg.nuget_packages[$file]=Pin $file
}
$project='rc2/source/HostsGuardian.Wpf/HostsGuardian.DesignPrototype.csproj'
$cfg.development_checks=[ordered]@{
 'dotnet-build'=@($project,'rc2/source/HostsGuardian.DnsEngine/HostsGuardian.DnsEngine.csproj',
                  'rc2/source/HostsGuardian.Core/HostsGuardian.Core.csproj','HostsGuardian.sln')
 'dotnet-run'=@('rc2/source/HostsGuardian.RegressionTests/HostsGuardian.RegressionTests.csproj',
                'rc2/tests/IntegrationChecks.csproj')
 'python-test'=@('development/orchestrator/tests','linux-monitor','rc2/source/linux-monitor')
}
$cfg.development_check_source_scope='bound-worktree-read'
$cfg.development_check_arguments=[ordered]@{
 'rc2/source/HostsGuardian.RegressionTests/HostsGuardian.RegressionTests.csproj'=@('--fingerprint-tests')
}
$cfg.project_check_limits=[ordered]@{staging_bytes=1073741824;output_bytes=2097152}
$cfg.release_max_bytes=67108864
$cfg.release_outputs=[ordered]@{}
$cfg.release_outputs[$project]=@(
 'HostsGuardian.DesignPrototype/debug/HostsGuardian.Core.dll',
 'HostsGuardian.DesignPrototype/debug/HostsGuardian.V231.deps.json',
 'HostsGuardian.DesignPrototype/debug/HostsGuardian.V231.dll',
 'HostsGuardian.DesignPrototype/debug/HostsGuardian.V231.exe',
 'HostsGuardian.DesignPrototype/debug/HostsGuardian.V231.runtimeconfig.json'
)
WriteJson "$destinationPath/policy/supervision.json" $cfg
$files=[ordered]@{}
foreach($file in (Get-ChildItem -LiteralPath $destinationPath -File -Recurse | Sort-Object FullName)){
 $files[[IO.Path]::GetRelativePath($destinationPath,$file.FullName).Replace('\','/')]=Pin $file.FullName
}
WriteJson "$destinationPath/release.json" ([ordered]@{
 schema='hg-release-v1';id=$ReleaseId;source_transition_sha256=$observed.transition_identity
 source_identity=$observed.source_identity;index_identity=$observed.index_identity;files=$files
})
$entry=Join-Path (Split-Path $destinationPath) 'Invoke-HostsGuardianRelease.ps1'
$checked=Join-Path (Split-Path $destinationPath) ('.release-host-'+[guid]::NewGuid().ToString('N')+'.prepared')
CopyBound "$tooling/Invoke-HostsGuardianRelease.ps1" $checked
$entryText=[IO.File]::ReadAllText($checked).Replace('@LEGACY_LAUNCHER_SHA256@',$existing.manifest.files['Start-HostsGuardian.ps1'])
[IO.File]::WriteAllText($checked,$entryText,$utf8)
if(Test-Path -LiteralPath $entry){
 if((Pin $entry) -cne (Pin $checked)){throw 'Existing bootstrap differs'}
 [IO.File]::Delete($checked)
}else{[IO.File]::Move($checked,$entry)}
$pin=Pin "$destinationPath/release.json"
[ordered]@{release=$destinationPath;selector="$ReleaseId`:$pin";host_sha256=(Pin $entry);
 manifest_sha256=$pin;source_transition_sha256=$observed.transition_identity;
 legacy_runtime_tree_sha256=$beforeTree;files=$files.Count}
