[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?$')]
    [string] $Version,
    [string] $ZipPath = '',
    [string] $Sha256 = '',
    [string] $MacSha256 = '',
    [string] $LinuxIntelStaticSha256 = '',
    [string] $LinuxArmStaticSha256 = '',
    [string] $RepoOwner = 'plyfs',
    [string] $RepoName = 'plyfs',
    [string] $PackagingRoot = '',
    [string] $ReleaseDate = '',
    [switch]$CheckOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-Condition([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "包管理器清单处理失败: $Message" }
}

function Write-Utf8Lf([string]$Path, [string]$Content) {
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $normalized = ($Content -replace "`r`n", "`n")
    if (-not $normalized.EndsWith("`n")) { $normalized += "`n" }
    [IO.File]::WriteAllText($Path, $normalized, $utf8NoBom)
}

$repoRoot = (Resolve-Path -LiteralPath (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))).Path
if ([string]::IsNullOrWhiteSpace($PackagingRoot)) {
    $PackagingRoot = Join-Path $repoRoot 'packaging'
}
$pkgRoot = (Resolve-Path -LiteralPath $PackagingRoot).Path
if ([string]::IsNullOrWhiteSpace($ReleaseDate)) {
    $ReleaseDate = Get-Date -Format 'yyyy-MM-dd'
}

$wingetDir = Join-Path $pkgRoot 'winget'
$scoopPath = Join-Path (Join-Path $pkgRoot 'scoop') 'plyfs.json'
$brewPath = Join-Path (Join-Path $pkgRoot 'homebrew') 'plyfs.rb'
$versionYaml = Join-Path $wingetDir 'PlyFS.PlyFS.yaml'
$installerYaml = Join-Path $wingetDir 'PlyFS.PlyFS.installer.yaml'
$localeEnYaml = Join-Path $wingetDir 'PlyFS.PlyFS.locale.en-US.yaml'
$localeZhYaml = Join-Path $wingetDir 'PlyFS.PlyFS.locale.zh-CN.yaml'

foreach ($f in @($versionYaml, $installerYaml, $localeEnYaml, $localeZhYaml, $scoopPath, $brewPath)) {
    Assert-Condition (Test-Path -LiteralPath $f -PathType Leaf) "缺少包管理器清单文件: $f"
}

$expectedUrl = "https://github.com/$RepoOwner/$RepoName/releases/download/v$Version/plyfs-windows-x64-mit-$Version.zip"

$resolvedShaLower = ''
if (-not [string]::IsNullOrWhiteSpace($ZipPath)) {
    Assert-Condition (Test-Path -LiteralPath $ZipPath -PathType Leaf) "ZipPath 不存在: $ZipPath"
    $computed = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $sidecar = "$ZipPath.sha256"
    if (Test-Path -LiteralPath $sidecar -PathType Leaf) {
        $sidecarSha = ((Get-Content -LiteralPath $sidecar -Raw -Encoding UTF8).Trim() -split '\s+')[0].ToLowerInvariant()
        Assert-Condition ($sidecarSha -eq $computed) "ZIP 与 .sha256 sidecar 不一致: $computed vs $sidecarSha"
    }
    $resolvedShaLower = $computed
}
if (-not [string]::IsNullOrWhiteSpace($Sha256)) {
    Assert-Condition ($Sha256 -match '^[0-9A-Fa-f]{64}$') "Sha256 必须为 64 位十六进制字符串: $Sha256"
    $givenLower = $Sha256.ToLowerInvariant()
    if (-not [string]::IsNullOrWhiteSpace($resolvedShaLower)) {
        Assert-Condition ($resolvedShaLower -eq $givenLower) "传入的 -Sha256 与 -ZipPath 计算值不一致"
    } else {
        $resolvedShaLower = $givenLower
    }
}

if (-not $CheckOnly) {
    Assert-Condition (-not [string]::IsNullOrWhiteSpace($resolvedShaLower)) '更新模式必须提供 -ZipPath 或 -Sha256'
    $upperSha = $resolvedShaLower.ToUpperInvariant()

    foreach ($yml in @($versionYaml, $localeEnYaml, $localeZhYaml)) {
        $txt = Get-Content -LiteralPath $yml -Raw -Encoding UTF8
        Assert-Condition ($txt -match '(?m)^PackageVersion:\s*') "YAML 缺少 PackageVersion: $yml"
        $txt = [regex]::Replace($txt, '(?m)^PackageVersion:\s*.*$', "PackageVersion: $Version")
        Write-Utf8Lf $yml $txt
    }

    $instTxt = Get-Content -LiteralPath $installerYaml -Raw -Encoding UTF8
    $instTxt = [regex]::Replace($instTxt, '(?m)^PackageVersion:\s*.*$', "PackageVersion: $Version")
    $instTxt = [regex]::Replace($instTxt, '(?m)^ReleaseDate:\s*.*$', "ReleaseDate: $ReleaseDate")
    $instTxt = [regex]::Replace($instTxt, '(?m)^(\s*)InstallerUrl:\s*.*$', "`$1InstallerUrl: $expectedUrl")
    $instTxt = [regex]::Replace($instTxt, '(?m)^(\s*)InstallerSha256:\s*.*$', "`$1InstallerSha256: $upperSha")
    Write-Utf8Lf $installerYaml $instTxt

    $scoopObj = Get-Content -LiteralPath $scoopPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $scoopObj.version = $Version
    $scoopObj.homepage = "https://github.com/$RepoOwner/$RepoName"
    $scoopObj.architecture.'64bit'.url = $expectedUrl
    $scoopObj.architecture.'64bit'.hash = $resolvedShaLower
    $scoopJson = $scoopObj | ConvertTo-Json -Depth 8
    Write-Utf8Lf $scoopPath $scoopJson

    $brewTxt = Get-Content -LiteralPath $brewPath -Raw -Encoding UTF8
    $brewTxt = [regex]::Replace($brewTxt, '(?m)^(\s*version\s+)"[^"]+"', "`$1`"$Version`"")
    $brewTxt = [regex]::Replace($brewTxt, '(?m)^(\s*assert_match\s+)"plyfs [^"]+"', "`$1`"plyfs $Version`"")
    $macUrl = "https://github.com/$RepoOwner/$RepoName/releases/download/v$Version/plyfs-macos-mit-$Version-universal.tar.gz"
    $linuxIntelUrl = "https://github.com/$RepoOwner/$RepoName/releases/download/v$Version/plyfs-linux-mit-$Version-x86_64-static.tar.gz"
    $linuxArmUrl = "https://github.com/$RepoOwner/$RepoName/releases/download/v$Version/plyfs-linux-mit-$Version-aarch64-static.tar.gz"
    if (-not [string]::IsNullOrWhiteSpace($MacSha256)) {
        Assert-Condition ($MacSha256 -match '^[0-9A-Fa-f]{64}$') "MacSha256 必须为 64 位十六进制字符串"
        $brewTxt = [regex]::Replace($brewTxt, '(?ms)(url\s+)"[^"]*plyfs-macos-mit-[^"]*"(\s*version\s+"[^"]+"\s*sha256\s+)"[0-9A-Fa-f]{64}"', "`$1`"$macUrl`"`$2`"$($MacSha256.ToLowerInvariant())`"")
    }
    if (-not [string]::IsNullOrWhiteSpace($LinuxIntelStaticSha256)) {
        Assert-Condition ($LinuxIntelStaticSha256 -match '^[0-9A-Fa-f]{64}$') "LinuxIntelStaticSha256 必须为 64 位十六进制字符串"
        $brewTxt = [regex]::Replace($brewTxt, '(?ms)(on_intel\s+do\s+url\s+)"[^"]*"(\s+sha256\s+)"[0-9A-Fa-f]{64}"', "`$1`"$linuxIntelUrl`"`$2`"$($LinuxIntelStaticSha256.ToLowerInvariant())`"")
    }
    if (-not [string]::IsNullOrWhiteSpace($LinuxArmStaticSha256)) {
        Assert-Condition ($LinuxArmStaticSha256 -match '^[0-9A-Fa-f]{64}$') "LinuxArmStaticSha256 必须为 64 位十六进制字符串"
        $brewTxt = [regex]::Replace($brewTxt, '(?ms)(on_arm\s+do\s+url\s+)"[^"]*"(\s+sha256\s+)"[0-9A-Fa-f]{64}"', "`$1`"$linuxArmUrl`"`$2`"$($LinuxArmStaticSha256.ToLowerInvariant())`"")
    }
    Write-Utf8Lf $brewPath $brewTxt
    Write-Host "UPDATED: WinGet + Scoop + Homebrew ($Version, sha256=$resolvedShaLower)"
}

# 严格一致性校验（无论是更新后还是 -CheckOnly 模式均执行）
foreach ($yml in @($versionYaml, $installerYaml, $localeEnYaml, $localeZhYaml)) {
    $txt = Get-Content -LiteralPath $yml -Raw -Encoding UTF8
    Assert-Condition ($txt -match '(?m)^PackageIdentifier:\s*PlyFS\.PlyFS\s*$') "PackageIdentifier 不匹配: $yml"
    Assert-Condition ($txt -match "(?m)^PackageVersion:\s*$([regex]::Escape($Version))\s*$") "PackageVersion 与 $Version 不匹配: $yml"
}

$instCheck = Get-Content -LiteralPath $installerYaml -Raw -Encoding UTF8
Assert-Condition ($instCheck -notmatch 'REPLACE_WITH') "installer.yaml 仍含未替换占位符"
Assert-Condition ($instCheck -match "(?m)^\s*InstallerUrl:\s*$([regex]::Escape($expectedUrl))\s*$") "InstallerUrl 与预期不一致: $expectedUrl"
$shaMatch = [regex]::Match($instCheck, '(?m)^\s*InstallerSha256:\s*([0-9A-Fa-f]{64})\s*$')
Assert-Condition $shaMatch.Success "InstallerSha256 不是有效的 64 位 SHA-256"
$instShaLower = $shaMatch.Groups[1].Value.ToLowerInvariant()

$scoopCheck = Get-Content -LiteralPath $scoopPath -Raw -Encoding UTF8 | ConvertFrom-Json
Assert-Condition ($scoopCheck.version -eq $Version) "Scoop version 与 $Version 不匹配: $($scoopCheck.version)"
Assert-Condition ($scoopCheck.architecture.'64bit'.url -eq $expectedUrl) "Scoop 64bit.url 与预期不一致"
$scoopHash = [string]$scoopCheck.architecture.'64bit'.hash
Assert-Condition ($scoopHash -match '^[0-9A-Fa-f]{64}$') "Scoop 64bit.hash 不是有效的 64 位 SHA-256: $scoopHash"
Assert-Condition ($scoopHash.ToLowerInvariant() -eq $instShaLower) "Scoop hash 与 WinGet InstallerSha256 不一致"

if (-not [string]::IsNullOrWhiteSpace($resolvedShaLower)) {
    Assert-Condition ($instShaLower -eq $resolvedShaLower) "清单中的 SHA-256 与给定/计算值不一致"
}

$brewCheck = Get-Content -LiteralPath $brewPath -Raw -Encoding UTF8
Assert-Condition ($brewCheck -match "(?m)^\s*version\s+`"$([regex]::Escape($Version))`"") "Homebrew formula version 与 $Version 不匹配"
Assert-Condition ($brewCheck -match [regex]::Escape("https://github.com/$RepoOwner/$RepoName/releases/download/v$Version/plyfs-macos-mit-$Version-universal.tar.gz")) "Homebrew macOS URL 与 $Version 不匹配"
Assert-Condition ($brewCheck -match [regex]::Escape("https://github.com/$RepoOwner/$RepoName/releases/download/v$Version/plyfs-linux-mit-$Version-x86_64-static.tar.gz")) "Homebrew Linux x86_64 URL 与 $Version 不匹配"
Assert-Condition ($brewCheck -match [regex]::Escape("https://github.com/$RepoOwner/$RepoName/releases/download/v$Version/plyfs-linux-mit-$Version-aarch64-static.tar.gz")) "Homebrew Linux aarch64 URL 与 $Version 不匹配"

Write-Host "PASS: WinGet, Scoop & Homebrew manifests verified ($Version, sha256=$instShaLower)"
