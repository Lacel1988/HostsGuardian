function Read-RuntimeBundle($directory,$manifestName,$manifestPin){
 Check-Path $directory
 $manifestPath=Join-Path $directory $manifestName
 Check-Path $manifestPath
 $rawManifest=Read-PinnedBytes $manifestPath $manifestPin
 $manifest=[Text.UTF8Encoding]::new($false,$true).GetString($rawManifest).TrimStart([char]0xfeff) | ConvertFrom-Json -AsHashtable
 if($manifest.schema -cne 'hg-runtime-code-v1'){throw 'Invalid runtime manifest'}
 $modules=@($manifest.files.Keys | Where-Object {$_ -cmatch '^orchestrator/[a-zA-Z_][a-zA-Z_0-9]*\.py$'})
 $moduleCount=if($modules -ccontains 'orchestrator/project_checks.py'){23}else{22}
 if($modules.Count -ne $moduleCount -or $manifest.files.Count -ne ($moduleCount+3) -or
    -not $manifest.files.ContainsKey('Start-HostsGuardian.ps1') -or
    -not $manifest.files.ContainsKey('runtime-entry.py') -or
    -not $manifest.files.ContainsKey('orchestrator/reviewer.schema.json')){throw 'Unexpected runtime file set'}
 $bytes=[ordered]@{}
 foreach($name in $manifest.files.Keys){
  $fileName=if($manifestName -eq 'runtime-code.candidate.json' -and $name -eq 'Start-HostsGuardian.ps1'){'Start-HostsGuardian.ps1.review'}else{$name}
  $path=Join-Path $directory $fileName
  Check-Path $path
  $bytes[$name]=Read-PinnedBytes $path $manifest.files[$name]
 }
 $gitDir=Join-Path $directory $(if($manifestName -ceq 'runtime-code.candidate.json'){'git-dependencies'}else{'git'})
 Check-Path $gitDir
 if($manifestName -ceq 'runtime-code.json'){
  $allowed=@('Start-HostsGuardian.ps1','runtime-entry.py','runtime-code.json','orchestrator','git')
  $rootItems=@(Get-ChildItem -LiteralPath $directory -Force)
  if($rootItems.Count -ne $allowed.Count -or @($rootItems | Where-Object {$_.Name -cnotin $allowed}).Count){
   throw 'Unexpected installed runtime directory content'
  }
  $moduleItems=@(Get-ChildItem -LiteralPath (Join-Path $directory 'orchestrator') -Force)
  if($moduleItems.Count -ne ($moduleCount+1) -or @($moduleItems | Where-Object {-not $bytes.Contains('orchestrator/'+$_.Name)}).Count){
   throw 'Unexpected installed module directory content'
  }
 }
 $dependencies=[ordered]@{'git.exe'=$manifest.git.git_sha256}
 $dlls=@('libiconv-2.dll','libintl-8.dll','libpcre2-8-0.dll','zlib1.dll')
 if($manifest.git.git_libraries.Count -ne $dlls.Count){throw 'Unexpected Git dependency set'}
 foreach($name in $dlls){$dependencies[$name]=$manifest.git.git_libraries[$name]}
 $actual=@(Get-ChildItem -LiteralPath $gitDir -Force)
 if($actual.Count -ne $dependencies.Count){throw 'Unexpected Git directory content'}
 $gitBytes=[ordered]@{}
 foreach($name in $dependencies.Keys){
  $path=Join-Path $gitDir $name
  Check-Path $path
  $gitBytes[$name]=Read-PinnedBytes $path $dependencies[$name]
 }
 [ordered]@{manifest=$manifest;manifest_bytes=$rawManifest;files=$bytes;git_files=$gitBytes;pin=$manifestPin}
}

function Set-StagedRuntimeOwner($path,[Security.Principal.SecurityIdentifier]$owner){
 $item=Get-Item -LiteralPath $path -Force
 if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw "Linked staging object: $path"}
 if($item.PSIsContainer){
  $acl=[Security.AccessControl.DirectorySecurity]::new()
 }else{
  $acl=[Security.AccessControl.FileSecurity]::new()
 }
 # Change only the owner. The DACL inherited from the closed stage is retained.
 $acl.SetOwner($owner)
 [IO.FileSystemAclExtensions]::SetAccessControl($item,$acl)
 Assert-ProtectedPolicyAcl $path $owner.Value @()
}

function Stage-RuntimeBundle($bundle,$stage,$target,$operator,$replacement=$null){
 $owner=[Security.Principal.SecurityIdentifier]::new($operator)
 Check-Path $stage
 Check-Path $target
 if([IO.Path]::GetPathRoot($stage) -ine [IO.Path]::GetPathRoot($target)){throw 'Runtime staging must be on the target volume'}
 Assert-ProtectedPolicyAcl (Split-Path $stage) $operator (Get-LegacyAclReaders)
 Assert-ProtectedPolicyAcl $stage $operator @()
 Assert-ProtectedPolicyAcl (Split-Path $target) $operator (Get-LegacyAclReaders)
 if(-not (Get-Acl -LiteralPath $stage).AreAccessRulesProtected){
  throw 'Runtime staging root must have a protected DACL'
 }
 if(@(Get-ChildItem -Force -LiteralPath $stage).Count -or
    (-not $replacement -and (Test-Path -LiteralPath $target))){
  throw 'Runtime target occupied or staging not empty'
 }
 if($replacement){
  Check-Path $replacement.backup
  Assert-ProtectedPolicyAcl $target $operator @()
  if((Test-Path -LiteralPath $replacement.backup) -or
     (Get-RuntimeTreeIdentity $target) -cne $replacement.before_tree_sha256){
   throw 'Installed runtime differs from reviewed replacement preimage'
  }
 }
 $moduleDir=Join-Path $stage 'orchestrator'
 $null=New-Item -ItemType Directory -Path $moduleDir
 Set-StagedRuntimeOwner $moduleDir $owner
 foreach($name in $bundle.files.Keys){
  $path=Join-Path $stage $name
  Durable $path $bundle.files[$name]
  Set-StagedRuntimeOwner $path $owner
 }
 $gitDir=(New-Item -ItemType Directory -Path (Join-Path $stage 'git')).FullName
 Set-StagedRuntimeOwner $gitDir $owner
 foreach($name in $bundle.git_files.Keys){
  $path=Join-Path $gitDir $name
  Durable $path $bundle.git_files[$name]
  Set-StagedRuntimeOwner $path $owner
 }
 $manifest=Join-Path $stage 'runtime-code.json'
 Durable $manifest $bundle.manifest_bytes
 Set-StagedRuntimeOwner $manifest $owner
 $null=Read-RuntimeBundle $stage 'runtime-code.json' $bundle.pin
 $runtime=@{stage=$stage;target=$target;tree_sha256=(Get-RuntimeTreeIdentity $stage);manifest_sha256=$bundle.pin}
 if($replacement){
  $runtime.backup=$replacement.backup
  $runtime.before_tree_sha256=$replacement.before_tree_sha256
  Assert-RuntimeTransaction $runtime $true
 }
 $runtime
}

function Invoke-SealedSourceSnapshot($python,$bundle,[bool]$stagedGit=$false,[string]$releaseRuntime=''){
 # Send verified bytes over stdin; no Python module is imported from the worktree.
 $payload=[ordered]@{manifest=$bundle.manifest;files=[ordered]@{};staged_git=$stagedGit;release_runtime=$releaseRuntime}
 foreach($name in $bundle.files.Keys){$payload.files[$name]=[Convert]::ToBase64String($bundle.files[$name])}
 $code=@'
import base64,json,sys
from pathlib import Path
payload=json.load(sys.stdin)
files={name:base64.b64decode(value) for name,value in payload["files"].items()}
entry={}
exec(compile(files["runtime-entry.py"],"<verified runtime entry>","exec"),entry)
runtime=Path(payload["release_runtime"]) if payload["release_runtime"] else Path(sys.executable).parent
loader=entry["SealedModules"](runtime,files)
raise SystemExit(entry["invoke_bundle"](payload["manifest"],loader,["--snapshot-only"],payload["staged_git"]))
'@
 $start=[Diagnostics.ProcessStartInfo]::new()
 $start.FileName=$python
 $start.WorkingDirectory=[IO.Path]::GetDirectoryName($python)
 $start.UseShellExecute=$false
 $start.Environment['PATH']=[Environment]::SystemDirectory
 $start.Environment['SystemRoot']=[IO.Path]::GetDirectoryName([Environment]::SystemDirectory)
 $start.Environment['WINDIR']=$start.Environment['SystemRoot']
 $start.RedirectStandardInput=$true
 $start.RedirectStandardOutput=$true
 $start.RedirectStandardError=$true
 $start.StandardInputEncoding=[Text.UTF8Encoding]::new($false)
 foreach($arg in @('-I','-S','-B','-c',$code)){$start.ArgumentList.Add($arg)}
 $process=[Diagnostics.Process]::Start($start)
 try{
  $out=$process.StandardOutput.ReadToEndAsync()
  $err=$process.StandardError.ReadToEndAsync()
  $process.StandardInput.Write((ConvertTo-Json -InputObject $payload -Depth 12 -Compress))
  $process.StandardInput.Close()
  if(-not $process.WaitForExit(60000)){ $process.Kill($true); throw 'Source inspection timed out' }
  if($process.ExitCode){throw "Protected source inspection failed: $($err.GetAwaiter().GetResult())"}
  $out.GetAwaiter().GetResult() | ConvertFrom-Json -AsHashtable
 }finally{$process.Dispose()}
}

function Lock-ProtectedPython($cfg,$operator,$locks){
 $pythonRoot='C:\ProgramData\HostsGuardianGovernancePilot\runtime\protected-python'
 if($cfg.python -ine (Join-Path $pythonRoot 'python.exe') -or $cfg.bootstrap_python -ine $cfg.python){
  throw 'Protected Python path required'
 }
 Assert-ProtectedAncestors (Split-Path (Split-Path $pythonRoot)) $operator
 foreach($path in @($pythonRoot,(Split-Path $pythonRoot),(Split-Path (Split-Path $pythonRoot)))){
  Assert-ProtectedPolicyAcl $path $operator (Get-LegacyAclReaders)
 }
 $inventory=Read-PinnedText $cfg.runtime_manifest $cfg.runtime_manifest_sha256 | ConvertFrom-Json -AsHashtable
 $pins=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
 foreach($entry in $inventory){
  if($entry.runtime -cne 'python'){continue}
  $path=[IO.Path]::GetFullPath((Join-Path $pythonRoot $entry.relative))
  if(-not $path.StartsWith($pythonRoot+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Invalid Python inventory path'}
  $pins.Add($path,$entry.sha256)
 }
 if($pins.Count -eq 0 -or $pins[$cfg.python] -cne $cfg.python_sha256){throw 'Python inventory binding differs'}
 foreach($item in Get-ChildItem -LiteralPath $pythonRoot -Force -Recurse){
  Check-Path $item.FullName
  $acl=[Security.AccessControl.RawSecurityDescriptor]::new((Get-Acl -LiteralPath $item.FullName).Sddl)
  Assert-ClosedAcl $item.FullName $acl $operator (Get-LegacyAclReaders -ExecutorOnly) @($operator,'S-1-5-32-544')
  if($item.PSIsContainer){continue}
  if(-not $pins.ContainsKey($item.FullName)){throw "Unexpected Python object: $($item.FullName)"}
  $locks.Add([IO.File]::Open($item.FullName,'Open','Read','Read'))
  if((Hash $item.FullName) -cne $pins[$item.FullName]){throw "Python hash differs: $($item.FullName)"}
  $null=$pins.Remove($item.FullName)
 }
 if($pins.Count){throw 'Python inventory incomplete'}
}

function Invoke-VerifiedLauncher($runtimeRoot,$manifestPin,$configuration,$configurationPin,[switch]$OperatorApproved,[string[]]$RuntimeArguments=@("--snapshot-only")){
 if(-not $OperatorApproved){throw 'Explicit bounded Windows operator authorization required'}
 $legacyRoot='C:\ProgramData\HostsGuardianGovernancePilot\runtime\protected-orchestrator'
 $releaseParent='C:\ProgramData\HostsGuardianGovernancePilot\runtime\releases'
 $release=Split-Path $runtimeRoot
 if($runtimeRoot -ieq $legacyRoot){
  $expectedConfiguration='C:\ProgramData\HostsGuardianGovernancePilot\policy\supervision.json'
 }elseif((Split-Path $runtimeRoot -Leaf) -ceq 'runtime' -and (Split-Path $release) -ieq $releaseParent){
  $expectedConfiguration=Join-Path $release 'policy\supervision.json'
 }else{throw 'Protected runtime path required'}
 $operator='@HG_WINDOWS_MACHINE_SID@-1001'

 $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
 if($identity.User.Value -cne $operator){
  throw 'Operator Windows identity required'
 }
 $pilot='C:\ProgramData\HostsGuardianGovernancePilot'
 Assert-ProtectedAncestors $pilot $operator
 if($runtimeRoot -ine $legacyRoot){
  Assert-ProtectedPolicyAcl (Split-Path $releaseParent) $operator (Get-LegacyAclReaders)
  foreach($path in $releaseParent,$release){Assert-ProtectedPolicyAcl $path $operator @()}
 }
 foreach($path in @($runtimeRoot,(Split-Path $runtimeRoot),(Split-Path (Split-Path $runtimeRoot)),(Join-Path $runtimeRoot 'orchestrator'))){
  Assert-ProtectedPolicyAcl $path $operator (Get-LegacyAclReaders)
 }
 $locks=[Collections.Generic.List[IO.FileStream]]::new()
 try{
  if($configuration -ine $expectedConfiguration){throw 'Protected configuration path required'}
  Assert-ProtectedPolicyAcl (Split-Path $configuration) $operator (Get-LegacyAclReaders -ExecutorOnly)
  Assert-ProtectedPolicyAcl $configuration $operator (Get-LegacyAclReaders -ExecutorOnly)
  $locks.Add([IO.File]::Open($configuration,'Open','Read','Read'))
  $cfg=Read-PinnedText $configuration $configurationPin | ConvertFrom-Json -AsHashtable
  if($cfg.execution_manifest_sha256 -cne $manifestPin){throw 'Configuration and runtime manifest differ'}
  $manifestPath=Join-Path $runtimeRoot 'runtime-code.json'
  Check-Path $manifestPath
  $locks.Add([IO.File]::Open($manifestPath,'Open','Read','Read'))
  $bundle=Read-RuntimeBundle $runtimeRoot 'runtime-code.json' $manifestPin
  foreach($name in $bundle.files.Keys){
   $path=Join-Path $runtimeRoot $name
   Assert-ProtectedPolicyAcl $path $operator @()
   $locks.Add([IO.File]::Open($path,'Open','Read','Read'))
   $null=Read-PinnedBytes $path $bundle.manifest.files[$name]
  }
  Assert-ProtectedPolicyAcl $manifestPath $operator @()
  Lock-ProtectedPython $cfg $operator $locks
  $raw=$bundle.files['Start-HostsGuardian.ps1']
  $launcher=[scriptblock]::Create([Text.UTF8Encoding]::new($false,$true).GetString($raw))
  $previousPath=$env:PATH
  try{
   $env:PATH=[Environment]::SystemDirectory
   & $launcher -RuntimeRoot $runtimeRoot -Configuration $configuration -ExpectedConfigurationHash $configurationPin -OperatorApproved -RuntimeArguments $RuntimeArguments
  }finally{$env:PATH=$previousPath}
 }finally{
  foreach($stream in $locks){$stream.Dispose()}
 }
}
