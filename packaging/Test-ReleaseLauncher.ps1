param([Parameter(Mandatory)][string]$WpfDirectory)
$ErrorActionPreference='Stop'
$testRoot=Join-Path ([IO.Path]::GetTempPath()) ('hg-launcher-test-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path (Join-Path $testRoot 'wpf') | Out-Null
Copy-Item (Join-Path $PSScriptRoot 'Start-HostsGuardianRelease.ps1') $testRoot
foreach($name in @('HostsGuardian.V231.exe','HostsGuardian.V231.dll')) {Copy-Item -LiteralPath (Join-Path $WpfDirectory $name) -Destination (Join-Path $testRoot 'wpf')}
$entries=@(Get-ChildItem (Join-Path $testRoot 'wpf') -File | ForEach-Object {@{path='wpf/'+$_.Name;sha256=(Get-FileHash $_.FullName).Hash}})
$version=(Get-Item (Join-Path $testRoot 'wpf/HostsGuardian.V231.dll')).VersionInfo.ProductVersion
$manifest=@{schemaVersion=1;releaseId='isolated-launcher-test';sourceCommit=('a'*40);informationalVersion=$version;files=$entries}
function WriteManifest { $manifest | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $testRoot 'release.json') -Encoding utf8 }
function MustReject([string]$case) { $rejected=$false; try { & (Join-Path $testRoot 'Start-HostsGuardianRelease.ps1') -VerifyOnly } catch {$rejected=$true}; if(-not $rejected){throw "Accepted invalid $case"}; Write-Output "PASS refused $case" }
WriteManifest
& (Join-Path $testRoot 'Start-HostsGuardianRelease.ps1') -VerifyOnly
$manifest.informationalVersion='incorrect';WriteManifest;MustReject 'version';$manifest.informationalVersion=$version
$entries[0].path='../escape.exe';WriteManifest;MustReject 'path traversal';$entries[0].path='wpf/HostsGuardian.V231.exe'
# Rebuild entries to avoid relying on directory order.
$manifest.files=@(Get-ChildItem (Join-Path $testRoot 'wpf') -File | ForEach-Object {@{path='wpf/'+$_.Name;sha256=(Get-FileHash $_.FullName).Hash}})
WriteManifest
[IO.File]::AppendAllText((Join-Path $testRoot 'wpf/HostsGuardian.V231.exe'),'tamper')
MustReject 'artifact tampering'
Write-Output 'Launcher: 4 checks PASS; no application started; private temporary fixture retained'
