param([switch]$VerifyOnly)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$manifest = Get-Content -LiteralPath (Join-Path $root 'release.json') -Raw | ConvertFrom-Json
if ($manifest.schemaVersion -ne 1 -or $manifest.sourceCommit -notmatch '^[a-f0-9]{40}$') { throw 'Invalid release identity' }
foreach ($entry in $manifest.files) {
    $relative = [string]$entry.path
    if ([IO.Path]::IsPathRooted($relative) -or $relative -match '(^|[\\/])\.\.([\\/]|$)') { throw 'Invalid artifact path' }
    $path = [IO.Path]::GetFullPath((Join-Path $root $relative))
    if (-not $path.StartsWith($root + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { throw 'Artifact outside release' }
    if ((Get-Item -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked artifact refused' }
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $entry.sha256) { throw "Artifact mismatch: $relative" }
}
$exe = 'wpf/HostsGuardian.V231.exe'
$dll = 'wpf/HostsGuardian.V231.dll'
if (@($manifest.files | Where-Object path -eq $exe).Count -ne 1 -or @($manifest.files | Where-Object path -eq $dll).Count -ne 1) { throw 'Missing WPF identity' }
if ((Get-Item -LiteralPath (Join-Path $root $dll)).VersionInfo.ProductVersion -ne $manifest.informationalVersion) { throw 'WPF version mismatch' }
if ($VerifyOnly) { Write-Output "Verified $($manifest.releaseId) source $($manifest.sourceCommit)"; return }
Start-Process -FilePath (Join-Path $root $exe) -WorkingDirectory (Join-Path $root 'wpf')
