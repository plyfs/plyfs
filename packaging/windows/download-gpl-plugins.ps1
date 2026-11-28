[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $InstallDir,
    [string] $Version = '0.1.1',
    [string] $RepoOwner = 'plyfs',
    [string] $RepoName = 'plyfs'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
Add-Type -AssemblyName System.IO.Compression.FileSystem

$binDir = Join-Path $InstallDir 'bin'
$pluginsDir = Join-Path $binDir 'plugins'
$licPluginsDir = Join-Path (Join-Path $InstallDir 'licenses') 'plugins'

$tempWork = Join-Path ([IO.Path]::GetTempPath()) ("plyfs-gpl-dl-" + [Guid]::NewGuid().ToString('N').Substring(0, 10))
New-Item -ItemType Directory -Force -Path $tempWork | Out-Null

try {
    $zipName = "plyfs-plugins-gpl-windows-x64-$Version.zip"
    $baseUrl = "https://github.com/$RepoOwner/$RepoName/releases/download/v$Version"
    $zipPath = Join-Path $tempWork $zipName
    $shaPath = "$zipPath.sha256"

    Write-Host "Downloading optional copyleft plugins ($zipName) ..."
    Invoke-WebRequest -Uri "$baseUrl/$zipName" -OutFile $zipPath -UseBasicParsing
    Invoke-WebRequest -Uri "$baseUrl/$zipName.sha256" -OutFile $shaPath -UseBasicParsing

    $expectedHex = ((Get-Content -LiteralPath $shaPath -Raw -Encoding UTF8).Trim() -split '\s+')[0].ToLowerInvariant()
    $actualHex = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($expectedHex -notmatch '^[0-9a-f]{64}$' -or $actualHex -ne $expectedHex) {
        throw "SHA-256 verification failed for $zipName (expected=$expectedHex, actual=$actualHex)"
    }

    $extractDir = Join-Path $tempWork 'extract'
    [System.IO.Compression.ZipFile]::ExtractToDirectory($zipPath, $extractDir)

    $srcPlugins = Join-Path $extractDir 'plugins'
    if (Test-Path -LiteralPath $srcPlugins -PathType Container) {
        New-Item -ItemType Directory -Force -Path $pluginsDir | Out-Null
        Copy-Item -Path (Join-Path $srcPlugins '*.dll') -Destination $pluginsDir -Force
    }
    $srcLic = Join-Path $extractDir 'licenses'
    if (Test-Path -LiteralPath $srcLic -PathType Container) {
        New-Item -ItemType Directory -Force -Path $licPluginsDir | Out-Null
        Copy-Item -Path (Join-Path $srcLic '*') -Destination $licPluginsDir -Force
    }

    Write-Host "Installed optional GPL/LGPL plugins into $pluginsDir"
} catch {
    Write-Warning "Failed to install optional GPL/LGPL plugins (MIT core remains installed): $($_.Exception.Message)"
    exit 0
} finally {
    if (Test-Path -LiteralPath $tempWork) {
        Remove-Item -LiteralPath $tempWork -Recurse -Force -ErrorAction SilentlyContinue
    }
}
