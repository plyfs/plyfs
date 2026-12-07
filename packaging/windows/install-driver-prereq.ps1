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
    [switch] $NoUpgrade,
    [switch] $CheckOnly,
    [switch] $DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Get-InstalledDriverInfo([string]$Name) {
    $path = $null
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
        $path = ($candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1)
    } else {
        $sysDrv = Join-Path $env:SystemRoot 'System32\drivers\dokan2.sys'
        $sysDll = Join-Path $env:SystemRoot 'System32\dokan2.dll'
        if (Test-Path -LiteralPath $sysDrv -PathType Leaf) { $path = $sysDrv }
        elseif (Test-Path -LiteralPath $sysDll -PathType Leaf) { $path = $sysDll }
    }
    if (-not $path) { return $null }

    $ver = [version]'0.0.0.0'
    $verStr = 'unknown'
    try {
        $vi = [Diagnostics.FileVersionInfo]::GetVersionInfo($path)
        $ver = [version]::new($vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart)
        $verStr = if ($Name -eq 'winfsp') {
            "$($vi.FileMajorPart).$($vi.FileMinorPart).$($vi.FileBuildPart)"
        } else {
            "$($vi.FileMajorPart).$($vi.FileMinorPart).$($vi.FileBuildPart).$($vi.FilePrivatePart)"
        }
    } catch {}
    return [pscustomobject]@{
        Path = $path
        Version = $ver
        VersionString = $verStr
    }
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
        $req.UserAgent = 'PlyFS-Setup/0.3.4'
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
    $req.UserAgent = 'PlyFS-Setup/0.3.4'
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

$catalog = @{
    winfsp = @{
        DisplayName = 'WinFsp 2.2 (2026)'
        TargetVersion = [version]'2.2.26323.0'
        TargetVersionString = '2.2.26323'
        Url = 'https://github.com/winfsp/winfsp/releases/download/v2.2/winfsp-2.2.26323.msi'
        Sha256 = '36ce01f9eedbbe6842b7fb4bedc79d7d4f71983e8aceb6877b46a07b331c7e19'
        FileName = 'winfsp-2.2.26323.msi'
        WingetCmd = 'winget install WinFsp.WinFsp'
    }
    dokany = @{
        DisplayName = 'Dokany 2.3.1.1000 (LGPL)'
        TargetVersion = [version]'2.3.1.1000'
        TargetVersionString = '2.3.1.1000'
        Url = 'https://github.com/dokan-dev/dokany/releases/download/v2.3.1.1000/Dokan_x64.msi'
        Sha256 = '69ff8cb37bfec3a75921c85ffd1c6370b50a9ec4ecef2cf3a009d488dcbf5465'
        FileName = 'Dokan_x64.msi'
        WingetCmd = 'winget install Dokan-dev.Dokany'
    }
}

$spec = $catalog[$Driver]
$existing = Get-InstalledDriverInfo $Driver
$action = 'install'
if ($null -ne $existing) {
    if ($existing.Version -ge $spec.TargetVersion) {
        Write-Host "[$Driver] Already up to date ($($existing.VersionString) >= $($spec.TargetVersionString), path=$($existing.Path)); skipping."
        exit 0
    }
    if ($NoUpgrade) {
        Write-Host "[$Driver] Installed outdated version ($($existing.VersionString) < $($spec.TargetVersionString), path=$($existing.Path)); skipping due to -NoUpgrade."
        exit 0
    }
    $action = 'upgrade'
    Write-Host "[$Driver] Installed version $($existing.VersionString) is older than target $($spec.TargetVersionString) (path=$($existing.Path)); upgrade available."
}
if ($CheckOnly) {
    Write-Host "[$Driver] status=$action target=$($spec.TargetVersionString)"
    exit 0
}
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
    Write-Host "DRYRUN: would $action $($spec.DisplayName) (sha256=$($spec.Sha256))"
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
    $uiFlag = if ($Silent.IsPresent) { '/qn' } else { '/passive' }

    # Dokany 2.x MSI refuses in-place upgrades over older Dokany 2.x MSIs with exit 1603
    # ("Dokan driver is already installed by another installer") and also aborts with 1603
    # whenever Services\dokan2\DeleteFlag=1 is pending a Windows reboot.
    if ($Driver -eq 'dokany') {
        $dokanSvcKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\dokan2'
        $testDokanPendingReboot = {
            if (Test-Path -LiteralPath $dokanSvcKey) {
                $df = (Get-ItemProperty -LiteralPath $dokanSvcKey -Name DeleteFlag -ErrorAction SilentlyContinue).DeleteFlag
                return ($null -ne $df -and [int]$df -ne 0)
            }
            return $false
        }
        if (& $testDokanPendingReboot) {
            Write-Warning "Windows reboot is still pending after a previous Dokany driver uninstall (Services\dokan2\DeleteFlag=1). Please reboot Windows first, then re-run Dokany 2.3.1 installation."
            exit 0
        }
        $uninstRoots = @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
        )
        $legacyEntries = @(Get-ItemProperty $uninstRoots -ErrorAction SilentlyContinue | Where-Object {
            ($_.DisplayName -match '^Dokan Library 2\.') -and ($_.DisplayVersion -ne '2.3.1.1000')
        })
        foreach ($entry in $legacyEntries) {
            $guid = ''
            if ($entry.PSChildName -match '\{[0-9A-Fa-f-]{36}\}') {
                $guid = $Matches[0]
            } elseif ($entry.UninstallString -match '\{[0-9A-Fa-f-]{36}\}') {
                $guid = $Matches[0]
            }
            if ([string]::IsNullOrWhiteSpace($guid)) { continue }
            Write-Host "Removing legacy $($entry.DisplayName) ($guid) before upgrading to Dokany 2.3.1..."
            $uProc = Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/x', $guid, $uiFlag, '/norestart') -PassThru
            if (-not $uProc.WaitForExit(180000)) {
                try { $uProc.Kill() } catch {}
                throw "legacy Dokany uninstall timed out after 180s"
            }
            if ($uProc.ExitCode -eq 3010 -or (& $testDokanPendingReboot)) {
                Write-Warning "Legacy $($entry.DisplayName) was uninstalled, and Windows requires a reboot to release the old dokan2 service before installing Dokany 2.3.1. Please reboot Windows and re-run installation."
                exit 0
            }
            if ($uProc.ExitCode -ne 0) {
                throw "legacy Dokany uninstall exited with code $($uProc.ExitCode)"
            }
        }
    }

    Write-Host "Installing $($spec.DisplayName) (verified SHA-256: $verifiedSha) ..."
    $proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/i', "`"$msiPath`"", $uiFlag, '/norestart') -PassThru
    if (-not $proc.WaitForExit(180000)) {
        try { $proc.Kill() } catch {}
        throw "msiexec timed out after 180s (another installer may be holding Windows Installer)"
    }
    if ($proc.ExitCode -ne 0 -and $proc.ExitCode -ne 3010) {
        if ($Driver -eq 'dokany' -and $proc.ExitCode -eq 1603) {
            throw "msiexec exited with code 1603 (an older Dokany driver from another installer is still present or pending reboot; uninstall 'Dokan Library' in Settings > Apps, reboot if prompted, and retry)"
        }
        throw "msiexec exited with code $($proc.ExitCode)"
    }
    if ($proc.ExitCode -eq 3010) {
        Write-Host "Installed $($spec.DisplayName) (exit=3010: Windows reboot required to activate driver)."
    } else {
        Write-Host "Installed $($spec.DisplayName) cleanly (exit=0)."
    }
} catch {
    Write-Warning "Failed to install $($spec.DisplayName) automatically (PlyFS core remains usable via WinFsp or built-in Windows ProjFS; WinFsp is the recommended zero-write primary driver). You can install it manually via: $($spec.WingetCmd). Error: $($_.Exception.Message)"
    exit 0
} finally {
    if (Test-Path -LiteralPath $tempWork) {
        Remove-Item -LiteralPath $tempWork -Recurse -Force -ErrorAction SilentlyContinue
    }
}
