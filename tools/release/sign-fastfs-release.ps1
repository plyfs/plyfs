[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $Prefix,
    [Parameter(Mandatory = $true)]
    [ValidateSet('full', 'mit-only')]
    [string] $PackageMode,
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$')]
    [string] $ProductVersion,
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9A-Fa-f]{40}$')]
    [string] $CertificateSha1Thumbprint,
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9A-Fa-f]{64}$')]
    [string] $SignerThumbprint,
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9A-Fa-f]{64}$')]
    [string] $SpkiSha256,
    [string] $Signtool = 'signtool',
    [string] $TimestampUrl = '',
    [string] $OutputManifest = '',
    [switch] $WithoutArcfmt,
    [switch] $DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$signingHelpers = Join-Path $repoRoot 'cmake\inject-only\signing-helpers.ps1'
if (-not (Test-Path -LiteralPath $signingHelpers -PathType Leaf)) {
    throw "缺少签名 pin 工具: $signingHelpers"
}
. $signingHelpers

function Resolve-Executable([string] $Value, [string] $Label) {
    if ([string]::IsNullOrWhiteSpace($Value)) { throw "$Label 不能为空" }
    if (Test-Path -LiteralPath $Value -PathType Leaf) {
        return (Resolve-Path -LiteralPath $Value).Path
    }
    $cmd = Get-Command $Value -ErrorAction SilentlyContinue
    if ($null -eq $cmd -or [string]::IsNullOrWhiteSpace($cmd.Source)) {
        throw "$Label 不存在或不在 PATH 中: $Value"
    }
    return $cmd.Source
}

function Assert-NonReparseRegularFile([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "缺少普通文件: $Path"
    }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSIsContainer -or (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
        throw "产物不能为目录或 reparse point: $Path"
    }
    return $item
}

if (-not (Test-Path -LiteralPath $Prefix -PathType Container)) {
    throw "安装目录不存在: $Prefix"
}
$prefixItem = Get-Item -LiteralPath $Prefix -Force
if (($prefixItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw "安装根目录不能是 reparse point: $Prefix"
}
$prefixRoot = (Resolve-Path -LiteralPath $prefixItem.FullName).Path.TrimEnd('\', '/')

$certSha1 = $CertificateSha1Thumbprint.ToUpperInvariant()
$signerPin = $SignerThumbprint.ToUpperInvariant()
$spkiPin = $SpkiSha256.ToUpperInvariant()
if ($certSha1 -match '^0+$' -or $signerPin -match '^0+$' -or $spkiPin -match '^0+$') {
    throw '证书选择 thumbprint、signer 或 SPKI pin 不能全为零'
}

$licManifestPath = Join-Path $prefixRoot 'licenses\package-licenses.json'
$null = Assert-NonReparseRegularFile $licManifestPath
$licManifest = Get-Content -LiteralPath $licManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json

$binDir = Join-Path $prefixRoot 'bin'
$pluginsDir = Join-Path $binDir 'plugins'

# 严格分集合：只签名项目自有 EXE/DLL 与插件 DLL；绝不重签第三方运行时 DLL（REL-3 §4.1）
$signTargets = New-Object System.Collections.ArrayList
foreach ($own in @($licManifest.own_bin_files)) {
    $p = Join-Path $binDir $own
    $null = Assert-NonReparseRegularFile $p
    [void]$signTargets.Add($p)
}

$expectedPlugins = @()
foreach ($p in @($licManifest.plugins)) {
    if ($p.mode -eq 'common' -or ($PackageMode -eq 'full' -and $p.mode -eq 'full-optional')) {
        $expectedPlugins += $p.dll
    }
}
$expectedPlugins = @($expectedPlugins | Sort-Object -Unique)
foreach ($plg in $expectedPlugins) {
    $p = Join-Path $pluginsDir $plg
    $null = Assert-NonReparseRegularFile $p
    [void]$signTargets.Add($p)
}
if ($PackageMode -eq 'full') {
    $dwarfsReaderPath = Join-Path $binDir 'dwarfs.dll'
    if (Test-Path -LiteralPath $dwarfsReaderPath -PathType Leaf) {
        $null = Assert-NonReparseRegularFile $dwarfsReaderPath
        [void]$signTargets.Add($dwarfsReaderPath)
    }
}

$excludedThirdParty = New-Object System.Collections.ArrayList
$signSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($t in $signTargets) { [void]$signSet.Add($t) }
$arcfmtOnlyRuntimeDlls = @(
    'libarchive-13.dll', 'libb2-1.dll', 'libbz2-1.dll',
    'libexpat-1.dll', 'libiconv-2.dll', 'liblz4.dll'
)
$runtimeDlls = @($licManifest.runtime_dlls | ForEach-Object { $_.dll })
if ((Test-Path -LiteralPath (Join-Path $binDir 'libz-1.dll') -PathType Leaf) -and
    ($runtimeDlls -notcontains 'libz-1.dll')) {
    $runtimeDlls += 'libz-1.dll'
}
foreach ($dll in $runtimeDlls) {
    if ($WithoutArcfmt -and ($arcfmtOnlyRuntimeDlls -contains $dll)) {
        continue
    }
    $p = Join-Path $binDir $dll
    $null = Assert-NonReparseRegularFile $p
    if ($signSet.Contains($p)) {
        throw "内部错误：第三方运行时 DLL 误入待签集合: $p"
    }
    [void]$excludedThirdParty.Add($p)
}

if ($DryRun) {
    $plan = [ordered]@{
        dry_run = $true
        prefix = $prefixRoot
        package_mode = $PackageMode
        product_version = $ProductVersion
        cert_sha1 = $certSha1
        sign_target_count = $signTargets.Count
        sign_targets = @($signTargets | ForEach-Object { $_.Substring($prefixRoot.Length + 1).Replace('\', '/') })
        excluded_third_party_count = $excludedThirdParty.Count
        excluded_third_party = @($excludedThirdParty | ForEach-Object { $_.Substring($prefixRoot.Length + 1).Replace('\', '/') })
        plugins_manifest_recompute_after_sign = $true
    }
    Write-Output ($plan | ConvertTo-Json -Depth 6)
    exit 0
}

$signtoolPath = Resolve-Executable $Signtool 'signtool'
$signArgs = @('sign', '/sha1', $certSha1, '/fd', 'SHA256')
if (-not [string]::IsNullOrWhiteSpace($TimestampUrl)) {
    $signArgs += @('/tr', $TimestampUrl, '/td', 'SHA256')
}

foreach ($target in $signTargets) {
    Write-Output "签名产品产物: $($target.Substring($prefixRoot.Length + 1))"
    & $signtoolPath @signArgs $target
    if ($LASTEXITCODE -ne 0) {
        throw "signtool sign 失败: $target (exit=$LASTEXITCODE)"
    }
    & $signtoolPath verify /pa /all /v $target
    if ($LASTEXITCODE -ne 0) {
        throw "signtool verify 失败: $target (exit=$LASTEXITCODE)"
    }
    Assert-SignerPins $target $certSha1 $signerPin $spkiPin
}

# 签名完成并验证后，再基于最终已签名插件 DLL 重算 plugins.manifest，保证 SHA-256 一致（REL-3 §4.2）
$pmLines = New-Object System.Collections.ArrayList
[void]$pmLines.Add('unionfs-plugin-manifest-v1')
foreach ($plg in $expectedPlugins) {
    $p = Join-Path $pluginsDir $plg
    $item = Get-Item -LiteralPath $p -Force
    $sha = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()
    [void]$pmLines.Add("$plg`t$($item.Length)`t$sha")
}
$pmPath = Join-Path $pluginsDir 'plugins.manifest'
$pmTmp = Join-Path $pluginsDir 'plugins.manifest.tmp'
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[IO.File]::WriteAllText($pmTmp, (($pmLines -join "`n") + "`n"), $utf8NoBom)
Move-Item -LiteralPath $pmTmp -Destination $pmPath -Force

$writeManifest = Join-Path $PSScriptRoot 'write-fastfs-release-manifest.ps1'
$verifyManifest = Join-Path $PSScriptRoot 'verify-fastfs-release-manifest.ps1'
$writeParams = @{
    Prefix = $prefixRoot
    PackageMode = $PackageMode
    ProductVersion = $ProductVersion
    RequireSigned = $true
    CertificateSha1Thumbprint = $certSha1
    SignerThumbprint = $signerPin
    SpkiSha256 = $spkiPin
}
if (-not [string]::IsNullOrWhiteSpace($OutputManifest)) {
    $writeParams['Output'] = $OutputManifest
}
& $writeManifest @writeParams

$verifyParams = @{
    Prefix = $prefixRoot
    RequireSigned = $true
    CertificateSha1Thumbprint = $certSha1
    SignerThumbprint = $signerPin
    SpkiSha256 = $spkiPin
}
if (-not [string]::IsNullOrWhiteSpace($OutputManifest)) {
    $verifyParams['ManifestPath'] = $OutputManifest
}
& $verifyManifest @verifyParams

Write-Output "PASS: REL-3 已完成产品签名、plugins.manifest 重算与 release-manifest 闭环校验 ($prefixRoot)"
