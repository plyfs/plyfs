[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('winfsp', 'dokany')]
    [string] $Driver,
    [string] $MirrorPrefix = '',
    [switch] $NoMirror,
    [string] $LocalMsiPath = '',
    [string] $MirrorsJsonUrl = '',
    [switch] $Silent,
    [switch] $DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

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

function Normalize-MirrorPrefix([string]$Prefix) {
    if ([string]::IsNullOrWhiteSpace($Prefix)) { return '' }
    $p = $Prefix.Trim()
    if ($p -notmatch '^https://[^\s"''<>]{3,120}$') { return '' }
    if (-not $p.EndsWith('/')) { $p += '/' }
    return $p
}

function Get-DynamicMirrorPrefixes([string]$JsonUrl) {
    $result = @()
    if ([string]::IsNullOrWhiteSpace($JsonUrl)) { return $result }
    try {
        $req = [Net.HttpWebRequest]::Create($JsonUrl)
        $req.Method = 'GET'
        $req.Timeout = 2500
        $req.ReadWriteTimeout = 2500
        $req.UserAgent = 'PlyFS-Setup/0.2.4'
        $resp = $req.GetResponse()
        try {
            $reader = New-Object System.IO.StreamReader($resp.GetResponseStream(), [Text.Encoding]::UTF8)
            $raw = $reader.ReadToEnd()
            $reader.Close()
        } finally {
            $resp.Close()
        }
        $parsed = $raw | ConvertFrom-Json
        if ($null -ne $parsed -and $null -ne $parsed.github_mirrors) {
            foreach ($item in $parsed.github_mirrors) {
                $norm = Normalize-MirrorPrefix ([string]$item)
                if ($norm -and ($result -notcontains $norm)) {
                    $result += $norm
                    if ($result.Count -ge 6) { break }
                }
            }
        }
    } catch {
        # Dynamic mirror config is strictly optional; silently fall back to built-in list.
    }
    return $result
}

function Get-CandidatePrefixes {
    param(
        [string] $CustomPrefix,
        [bool] $DisableMirror,
        [string] $ConfigUrl,
        [bool] $SkipNetworkProbe
    )
    $list = New-Object System.Collections.Generic.List[string]
    $addUnique = {
        param([string]$Val)
        if (-not $list.Contains($Val)) { $list.Add($Val) }
    }

    if ($DisableMirror) {
        & $addUnique ''
        return $list.ToArray()
    }

    $userMirror = Normalize-MirrorPrefix $CustomPrefix
    if ($userMirror) { & $addUnique $userMirror }

    $uiName = ''
    try { $uiName = [Globalization.CultureInfo]::CurrentUICulture.Name } catch {}
    $preferMirrorFirst = ($uiName -like 'zh-CN*' -or $uiName -like 'zh-Hans*')

    $dynamic = @()
    if (-not $SkipNetworkProbe) {
        $dynamic = @(Get-DynamicMirrorPrefixes $ConfigUrl)
    }
    $builtin = @(
        'https://gh-proxy.org/',
        'https://gh-proxy.com/',
        'https://gh.ddlc.top/',
        'https://hk.gh-proxy.com/',
        'https://ghfast.top/'
    )

    if (-not $preferMirrorFirst -and -not $userMirror) {
        & $addUnique ''
    }
    foreach ($m in $dynamic) { & $addUnique $m }
    foreach ($m in $builtin) { & $addUnique $m }
    & $addUnique ''
    return $list.ToArray()
}

function Download-FileFast {
    param(
        [Parameter(Mandatory = $true)][string] $Url,
        [Parameter(Mandatory = $true)][string] $OutPath,
        [int] $TimeoutMs = 20000
    )
    $req = [Net.HttpWebRequest]::Create($Url)
    $req.Method = 'GET'
    $req.Timeout = $TimeoutMs
    $req.ReadWriteTimeout = 30000
    $req.AllowAutoRedirect = $true
    $req.UserAgent = 'PlyFS-Setup/0.2.4'
    $resp = $req.GetResponse()
    try {
        $inStream = $resp.GetResponseStream()
        $outStream = [IO.File]::Create($OutPath)
        try {
            $buf = New-Object byte[] 65536
            while (($read = $inStream.Read($buf, 0, $buf.Length)) -gt 0) {
                $outStream.Write($buf, 0, $read)
            }
        } finally {
            $outStream.Close()
            $inStream.Close()
        }
    } finally {
        $resp.Close()
    }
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
if ([string]::IsNullOrWhiteSpace($MirrorPrefix) -and -not [string]::IsNullOrWhiteSpace($env:PLYFS_MIRROR_PREFIX)) {
    $MirrorPrefix = $env:PLYFS_MIRROR_PREFIX
}
$disableMirrors = $NoMirror.IsPresent -or ($env:PLYFS_NO_MIRROR -eq '1')
if ([string]::IsNullOrWhiteSpace($MirrorsJsonUrl)) {
    $MirrorsJsonUrl = if (-not [string]::IsNullOrWhiteSpace($env:PLYFS_MIRRORS_URL)) {
        $env:PLYFS_MIRRORS_URL
    } else {
        'https://plyfs.github.io/mirrors.json'
    }
}

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

if ($DryRun) {
    $prefixes = Get-CandidatePrefixes -CustomPrefix $MirrorPrefix -DisableMirror $disableMirrors -ConfigUrl $MirrorsJsonUrl -SkipNetworkProbe $true
    Write-Host "DRYRUN: would download $($spec.DisplayName) (sha256=$($spec.Sha256))"
    foreach ($p in $prefixes) {
        $u = if ($p) { "$p$($spec.Url)" } else { $spec.Url }
        Write-Host "  candidate: $u"
    }
    exit 0
}

$tempWork = Join-Path ([IO.Path]::GetTempPath()) ("plyfs-drv-" + [Guid]::NewGuid().ToString('N').Substring(0, 10))
New-Item -ItemType Directory -Force -Path $tempWork | Out-Null

try {
    $msiPath = ''
    $expectedSha = $spec.Sha256.ToLowerInvariant()

    if (-not [string]::IsNullOrWhiteSpace($LocalMsiPath)) {
        if (-not (Test-Path -LiteralPath $LocalMsiPath -PathType Leaf)) {
            throw "LocalMsiPath not found: $LocalMsiPath"
        }
        $actual = (Get-FileHash -LiteralPath $LocalMsiPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $expectedSha) {
            throw "SHA-256 mismatch for local MSI $($spec.FileName): expected=$expectedSha, actual=$actual"
        }
        $msiPath = $LocalMsiPath
    } else {
        $msiPath = Join-Path $tempWork $spec.FileName
        $prefixes = Get-CandidatePrefixes -CustomPrefix $MirrorPrefix -DisableMirror $disableMirrors -ConfigUrl $MirrorsJsonUrl -SkipNetworkProbe $false
        $downloadedOk = $false
        $lastErr = ''
        foreach ($p in $prefixes) {
            $candidateUrl = if ($p) { "$p$($spec.Url)" } else { $spec.Url }
            $label = if ($p) { $p } else { 'github.com (direct)' }
            try {
                Write-Host "Downloading $($spec.DisplayName) via $label ..."
                if (Test-Path -LiteralPath $msiPath) {
                    Remove-Item -LiteralPath $msiPath -Force -ErrorAction SilentlyContinue
                }
                Download-FileFast -Url $candidateUrl -OutPath $msiPath
                $actual = (Get-FileHash -LiteralPath $msiPath -Algorithm SHA256).Hash.ToLowerInvariant()
                if ($actual -ne $expectedSha) {
                    Remove-Item -LiteralPath $msiPath -Force -ErrorAction SilentlyContinue
                    throw "SHA-256 mismatch (expected=$expectedSha, actual=$actual)"
                }
                $downloadedOk = $true
                break
            } catch {
                $lastErr = "$label -> $($_.Exception.Message)"
                Write-Host "  source failed ($lastErr); trying next source..."
            }
        }
        if (-not $downloadedOk) {
            throw "All download sources failed. Last error: $lastErr"
        }
    }

    $verifiedSha = (Get-FileHash -LiteralPath $msiPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host "Installing $($spec.DisplayName) (verified SHA-256: $verifiedSha) ..."
    $uiFlag = if ($Silent.IsPresent) { '/qn' } else { '/passive' }
    $proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/i', "`"$msiPath`"", $uiFlag, '/norestart') -PassThru
    if (-not $proc.WaitForExit(180000)) {
        try { $proc.Kill() } catch {}
        throw "msiexec timed out after 180s (another installer may be holding Windows Installer)"
    }
    if ($proc.ExitCode -ne 0 -and $proc.ExitCode -ne 3010) {
        throw "msiexec exited with code $($proc.ExitCode)"
    }
    if ($proc.ExitCode -eq 3010) {
        Write-Host "Installed $($spec.DisplayName) (exit=3010: Windows reboot required to activate driver; PlyFS will seamlessly use built-in Windows ProjFS until reboot)."
    } else {
        Write-Host "Installed $($spec.DisplayName) cleanly (exit=0)."
    }
} catch {
    Write-Warning "Failed to install $($spec.DisplayName) automatically (PlyFS core remains immediately usable via built-in Windows ProjFS; Dokany 2 is the recommended zero-write primary driver). You can install it manually via: $($spec.WingetCmd). Error: $($_.Exception.Message)"
    exit 0
} finally {
    if (Test-Path -LiteralPath $tempWork) {
        Remove-Item -LiteralPath $tempWork -Recurse -Force -ErrorAction SilentlyContinue
    }
}
