[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $InstallDir,
    [string] $Version = '0.1.2',
    [string] $RepoOwner = 'plyfs',
    [string] $RepoName = 'plyfs',
    [switch] $Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $Force) {
    $existingPlugin = Join-Path $InstallDir 'bin\plugins\winfsp-frontend.dll'
    $manifestPath = Join-Path $InstallDir 'release-manifest.json'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        $manifestPath = Join-Path $InstallDir 'RELEASE-MANIFEST.json'
    }
    if ((Test-Path -LiteralPath $existingPlugin -PathType Leaf) -and
        (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        $raw = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
        if ($raw -and ($raw -match [regex]::Escape($Version)) -and ($raw -match 'full-gpl|winfsp-frontend')) {
            Write-Host "Optional GPL/LGPL plugins for v$Version are already installed in $InstallDir; skipping download (pass -Force to re-download)."
            exit 0
        }
    }
}

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
Add-Type -AssemblyName System.IO.Compression.FileSystem

$tempWork = Join-Path ([IO.Path]::GetTempPath()) ("plyfs-gpl-dl-" + [Guid]::NewGuid().ToString('N').Substring(0, 10))
New-Item -ItemType Directory -Force -Path $tempWork | Out-Null

try {
    # Pure-MIT plyfs.exe enforces UNIONFS_PACKAGE_MIT_ONLY at compile time;
    # opting into copyleft plugins upgrades bin\ + plugins\ + plugins.manifest
    # cleanly from the matching full-gpl release bundle (SHA-256 verified).
    $zipName = "plyfs-windows-x64-full-gpl-$Version.zip"
    $baseUrl = "https://github.com/$RepoOwner/$RepoName/releases/download/v$Version"
    $zipPath = Join-Path $tempWork $zipName
    $shaPath = "$zipPath.sha256"

    Write-Host "Downloading optional Full GPL/LGPL plugin bundle ($zipName) ..."
    Invoke-WebRequest -Uri "$baseUrl/$zipName" -OutFile $zipPath -UseBasicParsing -TimeoutSec 180
    Invoke-WebRequest -Uri "$baseUrl/$zipName.sha256" -OutFile $shaPath -UseBasicParsing -TimeoutSec 60

    $expectedHex = ((Get-Content -LiteralPath $shaPath -Raw -Encoding UTF8).Trim() -split '\s+')[0].ToLowerInvariant()
    $actualHex = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($expectedHex -notmatch '^[0-9a-f]{64}$' -or $actualHex -ne $expectedHex) {
        throw "SHA-256 verification failed for $zipName (expected=$expectedHex, actual=$actualHex)"
    }

    $extractDir = Join-Path $tempWork 'extract'
    [System.IO.Compression.ZipFile]::ExtractToDirectory($zipPath, $extractDir)

    $srcBin = Join-Path $extractDir 'bin'
    if (-not (Test-Path -LiteralPath $srcBin -PathType Container)) {
        $subDirs = @(Get-ChildItem -LiteralPath $extractDir -Directory)
        if ($subDirs.Count -eq 1 -and (Test-Path -LiteralPath (Join-Path $subDirs[0].FullName 'bin') -PathType Container)) {
            $extractDir = $subDirs[0].FullName
            $srcBin = Join-Path $extractDir 'bin'
        } else {
            throw "Unexpected archive layout in $zipName (missing bin\)"
        }
    }

    $wasRunning = $false
    $svc = Get-Service -Name 'PlyFS' -ErrorAction SilentlyContinue
    if ($null -ne $svc -and $svc.Status -ne 'Stopped') {
        $wasRunning = $true
        Write-Host "Stopping running PlyFS service before upgrading bin\ ..."
        Stop-Service -Name 'PlyFS' -Force -ErrorAction SilentlyContinue
        $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
    }

    try {
        Copy-Item -Path (Join-Path $srcBin '*') -Destination (Join-Path $InstallDir 'bin') -Recurse -Force

        $srcLic = Join-Path $extractDir 'licenses'
        if (Test-Path -LiteralPath $srcLic -PathType Container) {
            $dstLic = Join-Path $InstallDir 'licenses'
            New-Item -ItemType Directory -Force -Path $dstLic | Out-Null
            Copy-Item -Path (Join-Path $srcLic '*') -Destination $dstLic -Recurse -Force
        }
        foreach ($notice in @('THIRD_PARTY_NOTICES.txt', 'release-manifest.json', 'release-manifest.json.sha256', 'RELEASE-MANIFEST.json', 'RELEASE-MANIFEST.json.sha256')) {
            $srcNotice = Join-Path $extractDir $notice
            if (Test-Path -LiteralPath $srcNotice -PathType Leaf) {
                Copy-Item -LiteralPath $srcNotice -Destination (Join-Path $InstallDir $notice) -Force
            }
        }
    } finally {
        if ($wasRunning) {
            Start-Service -Name 'PlyFS' -ErrorAction SilentlyContinue
        }
    }

    Write-Host "Installed optional GPL/LGPL plugins & updated plugins.manifest into $InstallDir (verified SHA-256: $actualHex)"
} catch {
    Write-Warning "Failed to install optional GPL/LGPL bundle (MIT core remains installed): $($_.Exception.Message)"
    exit 0
} finally {
    if (Test-Path -LiteralPath $tempWork) {
        Remove-Item -LiteralPath $tempWork -Recurse -Force -ErrorAction SilentlyContinue
    }
}
