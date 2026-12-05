param([Parameter(Mandatory)][string]$OutputDirectory, [Parameter(Mandatory)][string]$MonitorPackage,
      [ValidatePattern('^[a-z][a-z0-9.-]*$')][string]$Phase = 'p3b')
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
Push-Location $repo
try {
    if (git status --porcelain) { throw 'Release requires a clean committed source tree' }
    $commit = (git rev-parse HEAD).Trim()
    $version = '2.3.1-' + $Phase + '-rc.' + $commit.Substring(0,12)
    $id = 'HG-' + $version
    $destination = [IO.Path]::GetFullPath($OutputDirectory)
    if (Test-Path -LiteralPath $destination) { throw 'Output must be a new release directory' }
    New-Item -ItemType Directory -Path $destination | Out-Null
    foreach ($item in @(@('rc2/source/HostsGuardian.DnsEngine/HostsGuardian.DnsEngine.csproj','engine'), @('rc2/source/HostsGuardian.Wpf/HostsGuardian.DesignPrototype.csproj','wpf'))) {
        dotnet publish $item[0] -c Release --no-self-contained -p:InformationalVersion=$version -p:IncludeSourceRevisionInInformationalVersion=false -o (Join-Path $destination $item[1])
        if ($LASTEXITCODE -ne 0) { throw 'Publish failed' }
    }
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Start-HostsGuardianRelease.ps1') -Destination $destination
    # Monitor package is built and tested natively, then supplied alongside this manifest.
    Copy-Item -LiteralPath $MonitorPackage -Destination (Join-Path $destination 'hostsguardian-monitor.deb')
    git ls-files linux-monitor | ForEach-Object {
        $target = Join-Path $destination $_
        New-Item -ItemType Directory -Path (Split-Path $target -Parent) -Force | Out-Null
        Copy-Item -LiteralPath $_ -Destination $target
    }
    @{sdk=(dotnet --version);runtimes=@(dotnet --list-runtimes);configuration='Release';targetEngine='net8.0';targetWpf='net8.0-windows';selfContained=$false;sourceCommit=$commit;monitorPackage=(Split-Path $MonitorPackage -Leaf)} | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $destination 'build-inputs.json') -Encoding utf8
    $files = @(Get-ChildItem -LiteralPath $destination -File -Recurse | ForEach-Object {
        @{path=[IO.Path]::GetRelativePath($destination,$_.FullName).Replace('\','/');sha256=(Get-FileHash -LiteralPath $_.FullName).Hash.ToLowerInvariant()}
    } | Sort-Object { $_.path })
    @{schemaVersion=1;releaseId=$id;sourceCommit=$commit;informationalVersion=$version;sdk=(dotnet --version);files=$files} | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $destination 'release.json') -Encoding utf8
    & (Join-Path $destination 'Start-HostsGuardianRelease.ps1') -VerifyOnly
    if ($LASTEXITCODE -ne 0) { throw 'Release verification failed' }
} finally { Pop-Location }
