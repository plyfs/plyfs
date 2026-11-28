[CmdletBinding()]
param(
    [string] $Version = '0.1.0',
    [string] $InstallDir = $(if (-not [string]::IsNullOrWhiteSpace($env:PLYFS_INSTALL_DIR)) { $env:PLYFS_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'PlyFS' }),
    [string] $RepoOwner = 'plyfs',
    [string] $RepoName = 'plyfs',
    [string] $LocalZip = '',
    [string] $LocalGplZip = '',
    [string] $Sha256 = '',
    [switch] $RegisterShell,
    [switch] $WithGplPlugins,
    [switch] $NoPathUpdate,
    [switch] $Uninstall
)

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
    $mitZip = Join-Path $tempWork "plyfs-windows-x64-mit-$Version.zip"
    $mitShaFile = "$mitZip.sha256"

    if (-not [string]::IsNullOrWhiteSpace($LocalZip)) {
        if (-not (Test-Path -LiteralPath $LocalZip -PathType Leaf)) {
            throw "LocalZip not found: $LocalZip"
        }
        Copy-Item -LiteralPath $LocalZip -Destination $mitZip -Force
        if (-not [string]::IsNullOrWhiteSpace($Sha256)) {
            Assert-Sha256 $mitZip $Sha256
        } elseif (Test-Path -LiteralPath "$LocalZip.sha256" -PathType Leaf) {
            $expected = Get-ExpectedSha256FromSidecar "$LocalZip.sha256"
            Assert-Sha256 $mitZip $expected
        }
    } else {
        $baseUrl = "https://github.com/$RepoOwner/$RepoName/releases/download/v$Version"
        $zipUrl = "$baseUrl/plyfs-windows-x64-mit-$Version.zip"
        $shaUrl = "$zipUrl.sha256"
        Write-Host "Downloading PlyFS v$Version (Windows x64 MIT) from $zipUrl ..."
        Invoke-WebRequest -Uri $zipUrl -OutFile $mitZip -UseBasicParsing
        Invoke-WebRequest -Uri $shaUrl -OutFile $mitShaFile -UseBasicParsing
        $expected = Get-ExpectedSha256FromSidecar $mitShaFile
        Assert-Sha256 $mitZip $expected
    }

    $extractDir = Join-Path $tempWork 'extract-mit'
    [System.IO.Compression.ZipFile]::ExtractToDirectory($mitZip, $extractDir)

    $payloadRoot = $extractDir
    if (-not (Test-Path -LiteralPath (Join-Path (Join-Path $payloadRoot 'bin') 'plyfs.exe') -PathType Leaf)) {
        $subdirs = @(Get-ChildItem -LiteralPath $extractDir -Directory)
        if ($subdirs.Count -eq 1 -and (Test-Path -LiteralPath (Join-Path (Join-Path $subdirs[0].FullName 'bin') 'plyfs.exe') -PathType Leaf)) {
            $payloadRoot = $subdirs[0].FullName
        } else {
            throw "Extracted archive does not contain bin\plyfs.exe"
        }
    }

    if (Test-Path -LiteralPath $targetRoot) {
        Remove-Item -LiteralPath $targetRoot -Recurse -Force
    }
    New-Item -ItemType Directory -Force -Path $targetRoot | Out-Null
    Copy-Item -Path (Join-Path $payloadRoot '*') -Destination $targetRoot -Recurse -Force

    if ($WithGplPlugins) {
        Write-Host ""
        Write-Host "[Notice] Installing optional copyleft plugins (GPLv2+/GPLv3/LGPLv3) separately from https://github.com/$RepoOwner/plyfs-plugins-gpl"
        $gplZip = Join-Path $tempWork "plyfs-plugins-gpl-windows-x64-$Version.zip"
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
            $gplUrl = "https://github.com/$RepoOwner/$RepoName/releases/download/v$Version/plyfs-plugins-gpl-windows-x64-$Version.zip"
            Invoke-WebRequest -Uri $gplUrl -OutFile $gplZip -UseBasicParsing
            Invoke-WebRequest -Uri "$gplUrl.sha256" -OutFile $gplSha -UseBasicParsing
            Assert-Sha256 $gplZip (Get-ExpectedSha256FromSidecar $gplSha)
        }
        $gplExtract = Join-Path $tempWork 'extract-gpl'
        [System.IO.Compression.ZipFile]::ExtractToDirectory($gplZip, $gplExtract)
        $srcPlugins = Join-Path $gplExtract 'plugins'
        $dstPlugins = Join-Path $binDir 'plugins'
        if (Test-Path -LiteralPath $srcPlugins -PathType Container) {
            New-Item -ItemType Directory -Force -Path $dstPlugins | Out-Null
            Copy-Item -Path (Join-Path $srcPlugins '*.dll') -Destination $dstPlugins -Force
        }
        $srcGplLic = Join-Path $gplExtract 'licenses'
        $dstGplLic = Join-Path (Join-Path $targetRoot 'licenses') 'plugins'
        if (Test-Path -LiteralPath $srcGplLic -PathType Container) {
            New-Item -ItemType Directory -Force -Path $dstGplLic | Out-Null
            Copy-Item -Path (Join-Path $srcGplLic '*') -Destination $dstGplLic -Force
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
} finally {
    if (Test-Path -LiteralPath $tempWork) {
        Remove-Item -LiteralPath $tempWork -Recurse -Force -ErrorAction SilentlyContinue
    }
}
