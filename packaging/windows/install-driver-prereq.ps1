[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('winfsp', 'dokany')]
    [string] $Driver,
    [switch] $DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-DriverInstalled([string]$Name) {
    if ($Name -eq 'winfsp') {
        $candidates = @()
        if (-not [string]::IsNullOrWhiteSpace($env:ProgramFiles)) {
            $candidates += (Join-Path $env:ProgramFiles 'WinFsp\bin\winfsp-x64.dll')
        }
        $pf86 = [Environment]::GetEnvironmentVariable('ProgramFiles(x86)')
        if (-not [string]::IsNullOrWhiteSpace($pf86)) {
            $candidates += (Join-Path $pf86 'WinFsp\bin\winfsp-x64.dll')
        }
        if (-not [string]::IsNullOrWhiteSpace($env:SystemRoot)) {
            $candidates += (Join-Path $env:SystemRoot 'System32\winfsp-x64.dll')
        }
        return ($candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1)
    }
    $dok = Join-Path $env:SystemRoot 'System32\dokan2.dll'
    if (Test-Path -LiteralPath $dok -PathType Leaf) { return $dok }
    return $null
}

$existing = Test-DriverInstalled $Driver
if ($null -ne $existing) {
    Write-Host "[$Driver] Already installed ($existing); skipping download so existing driver is preserved."
    exit 0
}

$catalog = @{
    winfsp = @{
        DisplayName = 'WinFsp 2.2 (2026)'
        Url = 'https://github.com/winfsp/winfsp/releases/download/v2.2/winfsp-2.2.26323.msi'
        Sha256 = '36ce01f9eedbbe6842b7fb4bedc79d7d4f71983e8aceb6877b46a07b331c7e19'
        FileName = 'winfsp-2.2.26323.msi'
        WingetCmd = 'winget install WinFsp.WinFsp'
    }
    dokany = @{
        DisplayName = 'Dokany 2.3.1.1000 (LGPL)'
        Url = 'https://github.com/dokan-dev/dokany/releases/download/v2.3.1.1000/Dokan_x64.msi'
        Sha256 = '69ff8cb37bfec3a75921c85ffd1c6370b50a9ec4ecef2cf3a009d488dcbf5465'
        FileName = 'Dokan_x64.msi'
        WingetCmd = 'winget install Dokan-dev.Dokany'
    }
}

$spec = $catalog[$Driver]
if ($DryRun) {
    Write-Host "DRYRUN: would download $($spec.DisplayName) from $($spec.Url) (sha256=$($spec.Sha256))"
    exit 0
}

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$tempWork = Join-Path ([IO.Path]::GetTempPath()) ("plyfs-drv-" + [Guid]::NewGuid().ToString('N').Substring(0, 10))
New-Item -ItemType Directory -Force -Path $tempWork | Out-Null

try {
    $msiPath = Join-Path $tempWork $spec.FileName
    Write-Host "Downloading $($spec.DisplayName) from $($spec.Url) ..."
    Invoke-WebRequest -Uri $spec.Url -OutFile $msiPath -UseBasicParsing -TimeoutSec 120

    $actual = (Get-FileHash -LiteralPath $msiPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $spec.Sha256.ToLowerInvariant()) {
        throw "SHA-256 mismatch for $($spec.FileName): expected=$($spec.Sha256), actual=$actual"
    }

    Write-Host "Installing $($spec.DisplayName) (verified SHA-256: $actual) ..."
    $proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/i', "`"$msiPath`"", '/passive', '/norestart') -PassThru
    if (-not $proc.WaitForExit(180000)) {
        try { $proc.Kill() } catch {}
        throw "msiexec timed out after 180s (another installer may be holding Windows Installer)"
    }
    if ($proc.ExitCode -ne 0 -and $proc.ExitCode -ne 3010) {
        throw "msiexec exited with code $($proc.ExitCode)"
    }
    Write-Host "Installed $($spec.DisplayName) cleanly (exit=$($proc.ExitCode))."
} catch {
    Write-Warning "Failed to install $($spec.DisplayName) automatically (MIT core remains usable via built-in Windows ProjFS; WinFsp/Dokany 2 are only needed as fallback drivers when ProjFS is unavailable). You can install it manually via: $($spec.WingetCmd). Error: $($_.Exception.Message)"
    exit 0
} finally {
    if (Test-Path -LiteralPath $tempWork) {
        Remove-Item -LiteralPath $tempWork -Recurse -Force -ErrorAction SilentlyContinue
    }
}
