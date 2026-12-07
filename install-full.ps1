[CmdletBinding()]
param(
    [string] $Version = $(if (-not [string]::IsNullOrWhiteSpace($env:PLYFS_VERSION)) { $env:PLYFS_VERSION } else { '0.3.3' }),
    [string] $InstallDir = $(if (-not [string]::IsNullOrWhiteSpace($env:PLYFS_INSTALL_DIR)) { $env:PLYFS_INSTALL_DIR } else { '' }),
    [string] $RepoOwner = $(if (-not [string]::IsNullOrWhiteSpace($env:PLYFS_REPO_OWNER)) { $env:PLYFS_REPO_OWNER } else { 'plyfs' }),
    [string] $RepoName = $(if (-not [string]::IsNullOrWhiteSpace($env:PLYFS_REPO_NAME)) { $env:PLYFS_REPO_NAME } else { 'plyfs' }),
    [string] $LocalSetupExe = $(if (-not [string]::IsNullOrWhiteSpace($env:PLYFS_LOCAL_SETUP)) { $env:PLYFS_LOCAL_SETUP } else { '' }),
    [string] $Sha256 = '',
    [switch] $Silent,
    [switch] $NoWinFsp,
    [switch] $WithDokany,
    [switch] $NoDokany,
    [switch] $WithWinFsp
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($env:PLYFS_SILENT -eq '1') { $Silent = $true }
if ($env:PLYFS_NO_WINFSP -eq '1') { $NoWinFsp = $true }
if ($env:PLYFS_WITH_DOKANY -eq '1') { $WithDokany = $true }
if ($env:PLYFS_NO_DOKANY -eq '1') { $NoDokany = $true }
if ($env:PLYFS_WITH_WINFSP -eq '1') { $WithWinFsp = $true }
if ($WithWinFsp) { $NoWinFsp = $false }

if ($Version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?(-[0-9A-Za-z.-]+)?$') {
    throw "Invalid Version format: $Version"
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

Write-Host "PlyFS v$Version Full Desktop Installer (Windows x64)"
Write-Host "  - Launches official setup wizard (UAC global install -> Program Files, Service, Explorer menu)"
Write-Host "  - Pre-selects optional GPLv3/LGPLv3 plugins (WinFsp, Dokany 2, DwarFS, ntfs-3g, fuse2fs)"
if (-not $NoWinFsp) {
    Write-Host "  - Pre-selects WinFsp 2.2 driver (GPLv3+FLOSS Exception, primary zero-disk-write engine)"
}
if ($WithDokany -and -not $NoDokany) {
    Write-Host "  - Pre-selects Dokany 2 driver (LGPL-3.0, optional secondary engine)"
}
Write-Host "  - For pure-MIT user-space CLI without UAC, use: irm https://plyfs.github.io/install.ps1 | iex"
Write-Host ""

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$tempWork = Join-Path ([IO.Path]::GetTempPath()) ("plyfs-setup-" + [Guid]::NewGuid().ToString('N').Substring(0, 12))
New-Item -ItemType Directory -Force -Path $tempWork | Out-Null

try {
    $setupName = "plyfs-setup-$Version-x64.exe"
    $setupExe = Join-Path $tempWork $setupName
    $setupSha = "$setupExe.sha256"

    if (-not [string]::IsNullOrWhiteSpace($LocalSetupExe)) {
        if (-not (Test-Path -LiteralPath $LocalSetupExe -PathType Leaf)) {
            throw "LocalSetupExe not found: $LocalSetupExe"
        }
        Copy-Item -LiteralPath $LocalSetupExe -Destination $setupExe -Force
        if (-not [string]::IsNullOrWhiteSpace($Sha256)) {
            Assert-Sha256 $setupExe $Sha256
        } elseif (Test-Path -LiteralPath "$LocalSetupExe.sha256" -PathType Leaf) {
            Assert-Sha256 $setupExe (Get-ExpectedSha256FromSidecar "$LocalSetupExe.sha256")
        }
    } else {
        $baseUrl = "https://github.com/$RepoOwner/$RepoName/releases/download/v$Version"
        $exeUrl = "$baseUrl/$setupName"
        $shaUrl = "$exeUrl.sha256"
        Write-Host "Downloading $setupName from $exeUrl ..."
        Invoke-WebRequest -Uri $exeUrl -OutFile $setupExe -UseBasicParsing
        Invoke-WebRequest -Uri $shaUrl -OutFile $setupSha -UseBasicParsing
        Assert-Sha256 $setupExe (Get-ExpectedSha256FromSidecar $setupSha)
        Write-Host "SHA-256 verification passed."
    }

    $mergeTasks = @('gplplugins')
    if (-not $NoWinFsp) { $mergeTasks += 'installwinfsp' }
    if ($WithDokany -and -not $NoDokany) { $mergeTasks += 'installdokany' }

    $argList = @("/MERGETASKS=`"$($mergeTasks -join ',')`"")
    if (-not [string]::IsNullOrWhiteSpace($InstallDir)) {
        $argList += "/DIR=`"$InstallDir`""
    }
    if ($Silent) {
        $argList += @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART')
    }

    Write-Host "Launching $setupName $($argList -join ' ') ..."
    $proc = Start-Process -FilePath $setupExe -ArgumentList $argList -Wait -PassThru
    if ($proc.ExitCode -eq 0) {
        Write-Host ""
        Write-Host "PlyFS v$Version installation completed."
        Write-Host "Open a new terminal and run: plyfs doctor"
    } elseif ($proc.ExitCode -eq 3010) {
        Write-Host ""
        Write-Host "PlyFS v$Version installed; Windows requested a reboot to finalize driver activation."
        Write-Host "Before rebooting, PlyFS will seamlessly use built-in Windows ProjFS."
    } else {
        throw "Installer exited with code $($proc.ExitCode)"
    }
} finally {
    if (Test-Path -LiteralPath $tempWork) {
        Remove-Item -LiteralPath $tempWork -Recurse -Force -ErrorAction SilentlyContinue
    }
}
