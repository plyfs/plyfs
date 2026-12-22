[CmdletBinding()]
param(
    [string] $Version = $(if (-not [string]::IsNullOrWhiteSpace($env:PLYFS_VERSION)) { $env:PLYFS_VERSION } else { '0.5.6' }),
    [string] $InstallDir = $(if (-not [string]::IsNullOrWhiteSpace($env:PLYFS_INSTALL_DIR)) { $env:PLYFS_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'PlyFS' }),
    [string] $RepoOwner = $(if (-not [string]::IsNullOrWhiteSpace($env:PLYFS_REPO_OWNER)) { $env:PLYFS_REPO_OWNER } else { 'plyfs' }),
    [string] $RepoName = $(if (-not [string]::IsNullOrWhiteSpace($env:PLYFS_REPO_NAME)) { $env:PLYFS_REPO_NAME } else { 'plyfs' }),
    [string] $LocalZip = '',
    [string] $LocalGplZip = '',
    [string] $Sha256 = '',
    [switch] $RegisterShell,
    [switch] $WithGplPlugins,
    [switch] $NoPathUpdate,
    [switch] $Uninstall
)

if ($env:PLYFS_EDITION -eq 'full') { $WithGplPlugins = $true }

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-SafeInstallDir([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw 'PlyFS install directory cannot be empty.'
    }
    if ($Path.StartsWith('\\')) {
        throw "Refusing UNC install path: $Path"
    }
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
    $root = [IO.Path]::GetPathRoot($full).TrimEnd('\', '/')
    if ($full -eq $root -or $full.Length -le 3) {
        throw "Refusing drive root as install directory: $full"
    }
    foreach ($envVar in @('SystemRoot', 'WINDIR', 'ProgramFiles', 'ProgramFiles(x86)', 'ProgramData', 'USERPROFILE')) {
        $val = [Environment]::GetEnvironmentVariable($envVar)
        if (-not [string]::IsNullOrWhiteSpace($val)) {
            $norm = [IO.Path]::GetFullPath($val).TrimEnd('\', '/')
            if ([string]::Equals($full, $norm, [StringComparison]::OrdinalIgnoreCase)) {
                throw "Refusing protected system/user root as install directory: $full"
            }
        }
    }
    if (Test-Path -LiteralPath $full) {
        $item = Get-Item -LiteralPath $full -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing reparse point install directory: $full"
        }
        if (-not $item.PSIsContainer) {
            throw "Install target exists and is not a directory: $full"
        }
    }
    return $full
}

function Update-UserPath([string]$BinDir, [bool]$Add) {
    $current = [Environment]::GetEnvironmentVariable('Path', 'User')
    $parts = @()
    if (-not [string]::IsNullOrWhiteSpace($current)) {
        $parts = @($current -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    }
    $filtered = @($parts | Where-Object {
        -not [string]::Equals($_.TrimEnd('\', '/'), $BinDir.TrimEnd('\', '/'), [StringComparison]::OrdinalIgnoreCase)
    })
    if ($Add) {
        $updated = (@($BinDir) + $filtered) -join ';'
    } else {
        $updated = $filtered -join ';'
    }
    if ($updated -ne $current) {
        [Environment]::SetEnvironmentVariable('Path', $updated, 'User')
    }
}

function Get-ExpectedSha256FromSidecar([string]$SidecarPath) {
    $raw = (Get-Content -LiteralPath $SidecarPath -Raw -Encoding UTF8).Trim()
    $token = ($raw -split '\s+')[0].ToLowerInvariant()
    if ($token -notmatch '^[0-9a-f]{64}$') {
        throw "Invalid SHA-256 sidecar format: $SidecarPath"
    }
    return $token
}

function Assert-Sha256([string]$FilePath, [string]$ExpectedHex) {
    $actual = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $expected = $ExpectedHex.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "SHA-256 mismatch for $FilePath (expected=$expected, actual=$actual)"
    }
}

$targetRoot = Assert-SafeInstallDir $InstallDir
$binDir = Join-Path $targetRoot 'bin'

if ($Uninstall) {
    $regExe = Join-Path $binDir 'plyfs-shell-register.exe'
    if (Test-Path -LiteralPath $regExe -PathType Leaf) {
        try {
            & $regExe unregister --product-dir $binDir 2>&1 | Out-Null
        } catch {
            Write-Host "Note: shell unregister skipped ($($_.Exception.Message))"
        }
    }
    if (-not $NoPathUpdate) {
        Update-UserPath $binDir $false
    }
    if (Test-Path -LiteralPath $targetRoot) {
        $item = Get-Item -LiteralPath $targetRoot -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing to delete reparse point: $targetRoot"
        }
        Remove-Item -LiteralPath $targetRoot -Recurse -Force
    }
    Write-Host "Uninstalled PlyFS from $targetRoot"
    return
}

if ($Version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?(-[0-9A-Za-z.-]+)?$') {
    throw "Invalid Version format: $Version"
}

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
Add-Type -AssemblyName System.IO.Compression.FileSystem

$tempWork = Join-Path ([IO.Path]::GetTempPath()) ("plyfs-install-" + [Guid]::NewGuid().ToString('N').Substring(0, 12))
New-Item -ItemType Directory -Force -Path $tempWork | Out-Null

try {
    $directFullMode = ($WithGplPlugins -and [string]::IsNullOrWhiteSpace($LocalZip))
    $primaryZipName = if ($directFullMode) { "plyfs-windows-x64-full-gpl-$Version.zip" } else { "plyfs-windows-x64-mit-$Version.zip" }
    $primaryZip = Join-Path $tempWork $primaryZipName
    $primaryShaFile = "$primaryZip.sha256"

    if ($directFullMode -and -not [string]::IsNullOrWhiteSpace($LocalGplZip)) {
        if (-not (Test-Path -LiteralPath $LocalGplZip -PathType Leaf)) {
            throw "LocalGplZip not found: $LocalGplZip"
        }
        Copy-Item -LiteralPath $LocalGplZip -Destination $primaryZip -Force
        if (-not [string]::IsNullOrWhiteSpace($Sha256)) {
            Assert-Sha256 $primaryZip $Sha256
        } elseif (Test-Path -LiteralPath "$LocalGplZip.sha256" -PathType Leaf) {
            Assert-Sha256 $primaryZip (Get-ExpectedSha256FromSidecar "$LocalGplZip.sha256")
        }
    } elseif (-not $directFullMode -and -not [string]::IsNullOrWhiteSpace($LocalZip)) {
        if (-not (Test-Path -LiteralPath $LocalZip -PathType Leaf)) {
            throw "LocalZip not found: $LocalZip"
        }
        Copy-Item -LiteralPath $LocalZip -Destination $primaryZip -Force
        if (-not [string]::IsNullOrWhiteSpace($Sha256)) {
            Assert-Sha256 $primaryZip $Sha256
        } elseif (Test-Path -LiteralPath "$LocalZip.sha256" -PathType Leaf) {
            $expected = Get-ExpectedSha256FromSidecar "$LocalZip.sha256"
            Assert-Sha256 $primaryZip $expected
        }
    } else {
        $baseUrl = "https://github.com/$RepoOwner/$RepoName/releases/download/v$Version"
        $zipUrl = "$baseUrl/$primaryZipName"
        $shaUrl = "$zipUrl.sha256"
        $editionLabel = if ($directFullMode) { 'Windows x64 Full-GPL (GPLv3/LGPLv3)' } else { 'Windows x64 MIT' }
        Write-Host "Downloading PlyFS v$Version ($editionLabel) from $zipUrl ..."
        Invoke-WebRequest -Uri $zipUrl -OutFile $primaryZip -UseBasicParsing
        Invoke-WebRequest -Uri $shaUrl -OutFile $primaryShaFile -UseBasicParsing
        $expected = Get-ExpectedSha256FromSidecar $primaryShaFile
        Assert-Sha256 $primaryZip $expected
    }

    $extractDir = Join-Path $tempWork 'extract-primary'
    [System.IO.Compression.ZipFile]::ExtractToDirectory($primaryZip, $extractDir)

    $payloadRoot = $extractDir
    if (-not (Test-Path -LiteralPath (Join-Path (Join-Path $payloadRoot 'bin') 'plyfs.exe') -PathType Leaf)) {
        $subdirs = @(Get-ChildItem -LiteralPath $extractDir -Directory)
        if ($subdirs.Count -eq 1 -and (Test-Path -LiteralPath (Join-Path (Join-Path $subdirs[0].FullName 'bin') 'plyfs.exe') -PathType Leaf)) {
            $payloadRoot = $subdirs[0].FullName
        } else {
            throw "Extracted archive does not contain bin\plyfs.exe"
        }
    }

    New-Item -ItemType Directory -Force -Path $targetRoot | Out-Null
    Copy-Item -Path (Join-Path $payloadRoot '*') -Destination $targetRoot -Recurse -Force

    if ($WithGplPlugins -and -not $directFullMode) {
        Write-Host ""
        Write-Host "[Notice] Upgrading to optional Full GPL/LGPL bundle (GPLv2+/GPLv3/LGPLv3) from https://github.com/$RepoOwner/$RepoName"
        $gplZip = Join-Path $tempWork "plyfs-windows-x64-full-gpl-$Version.zip"
        $gplSha = "$gplZip.sha256"
        if (-not [string]::IsNullOrWhiteSpace($LocalGplZip)) {
            if (-not (Test-Path -LiteralPath $LocalGplZip -PathType Leaf)) {
                throw "LocalGplZip not found: $LocalGplZip"
            }
            Copy-Item -LiteralPath $LocalGplZip -Destination $gplZip -Force
            if (Test-Path -LiteralPath "$LocalGplZip.sha256" -PathType Leaf) {
                Assert-Sha256 $gplZip (Get-ExpectedSha256FromSidecar "$LocalGplZip.sha256")
            }
        } else {
            $gplUrl = "https://github.com/$RepoOwner/$RepoName/releases/download/v$Version/plyfs-windows-x64-full-gpl-$Version.zip"
            Invoke-WebRequest -Uri $gplUrl -OutFile $gplZip -UseBasicParsing
            Invoke-WebRequest -Uri "$gplUrl.sha256" -OutFile $gplSha -UseBasicParsing
            Assert-Sha256 $gplZip (Get-ExpectedSha256FromSidecar $gplSha)
        }
        $gplExtract = Join-Path $tempWork 'extract-gpl'
        [System.IO.Compression.ZipFile]::ExtractToDirectory($gplZip, $gplExtract)
        $gplRoot = $gplExtract
        $gplSubdirs = @(Get-ChildItem -LiteralPath $gplExtract -Directory)
        if (-not (Test-Path -LiteralPath (Join-Path $gplRoot 'bin') -PathType Container) -and
            $gplSubdirs.Count -eq 1 -and
            (Test-Path -LiteralPath (Join-Path $gplSubdirs[0].FullName 'bin') -PathType Container)) {
            $gplRoot = $gplSubdirs[0].FullName
        }
        $srcGplBin = Join-Path $gplRoot 'bin'
        if (Test-Path -LiteralPath $srcGplBin -PathType Container) {
            Copy-Item -Path (Join-Path $srcGplBin '*') -Destination $binDir -Recurse -Force
        } else {
            $srcPlugins = Join-Path $gplRoot 'plugins'
            $dstPlugins = Join-Path $binDir 'plugins'
            if (Test-Path -LiteralPath $srcPlugins -PathType Container) {
                New-Item -ItemType Directory -Force -Path $dstPlugins | Out-Null
                Copy-Item -Path (Join-Path $srcPlugins '*.dll') -Destination $dstPlugins -Force
            }
        }
        $srcGplLic = Join-Path $gplRoot 'licenses'
        if (Test-Path -LiteralPath $srcGplLic -PathType Container) {
            $dstGplLic = Join-Path $targetRoot 'licenses'
            New-Item -ItemType Directory -Force -Path $dstGplLic | Out-Null
            Copy-Item -Path (Join-Path $srcGplLic '*') -Destination $dstGplLic -Recurse -Force
        }
        foreach ($notice in @('THIRD_PARTY_NOTICES.txt', 'release-manifest.json', 'release-manifest.json.sha256')) {
            $srcNotice = Join-Path $gplRoot $notice
            if (Test-Path -LiteralPath $srcNotice -PathType Leaf) {
                Copy-Item -LiteralPath $srcNotice -Destination (Join-Path $targetRoot $notice) -Force
            }
        }
    }

    if (-not $NoPathUpdate) {
        Update-UserPath $binDir $true
        $env:PATH = "$binDir;$env:PATH"
    }

    if ($RegisterShell) {
        $regExe = Join-Path $binDir 'plyfs-shell-register.exe'
        if (Test-Path -LiteralPath $regExe -PathType Leaf) {
            & $regExe register --product-dir $binDir
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "Shell extension registration returned exit code $LASTEXITCODE"
            }
        }
    }

    $plyfsExe = Join-Path $binDir 'plyfs.exe'
    $verOut = (& $plyfsExe --version 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "Installed plyfs.exe failed --version check (exit=$LASTEXITCODE): $verOut"
    }

    Write-Host ""
    Write-Host "Installed $verOut -> $targetRoot"
    Write-Host "Next steps:"
    Write-Host "  plyfs doctor"
    Write-Host "  plyfs inspect <image-or-directory>"
    Write-Host "  plyfs mount <image-or-directory> <mount-dir> --direct"
    if (-not $WithGplPlugins) {
        Write-Host ""
        Write-Host "Tip: Need --cow/--rw mounts, WinFsp 2.2 / Dokany 2 drivers, or DwarFS/NTFS/writable-Ext4 plugins? Upgrade to Full-GPL Desktop:"
        Write-Host "  irm https://plyfs.github.io/install-full.ps1 | iex"
    }
} finally {
    if (Test-Path -LiteralPath $tempWork) {
        Remove-Item -LiteralPath $tempWork -Recurse -Force -ErrorAction SilentlyContinue
    }
}
