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
    [string] $Output = '',
    [switch] $WithoutArcfmt,
    [switch] $ExpectDwarfsSectionReader,
    [switch] $RequireSigned,
    [string] $CertificateSha1Thumbprint = '',
    [string] $SignerThumbprint = '',
    [string] $SpkiSha256 = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-Condition([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "REL-3 发布 manifest 失败: $Message" }
}

function Assert-NonReparseRegularFile([string]$Path) {
    Assert-Condition (Test-Path -LiteralPath $Path -PathType Leaf) "缺少普通文件: $Path"
    $item = Get-Item -LiteralPath $Path -Force
    Assert-Condition (-not $item.PSIsContainer) "不是普通文件: $Path"
    Assert-Condition (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) `
        "发布产物不能是 reparse point: $Path"
    return $item
}

function Get-LowerSha256([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

if (-not (Test-Path -LiteralPath $Prefix -PathType Container)) {
    throw "REL-3 发布 manifest 失败: Prefix 目录不存在: $Prefix"
}
$prefixItem = Get-Item -LiteralPath $Prefix -Force
Assert-Condition (($prefixItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) `
    "Prefix 不能是 reparse point: $Prefix"
$prefixRoot = (Resolve-Path -LiteralPath $prefixItem.FullName).Path.TrimEnd('\', '/')
$prefixWithSep = $prefixRoot + [IO.Path]::DirectorySeparatorChar

if ([string]::IsNullOrWhiteSpace($Output)) {
    $Output = Join-Path $prefixRoot 'release-manifest.json'
} elseif (-not [IO.Path]::IsPathRooted($Output)) {
    $Output = Join-Path $prefixRoot $Output
}
$outputFull = [IO.Path]::GetFullPath($Output)
Assert-Condition $outputFull.StartsWith($prefixWithSep, [StringComparison]::OrdinalIgnoreCase) `
    "输出 manifest 必须位于 Prefix 目录内: $outputFull"
if (Test-Path -LiteralPath $outputFull) {
    $outItem = Get-Item -LiteralPath $outputFull -Force
    Assert-Condition (($outItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) `
        "输出 manifest 不能是 reparse point: $outputFull"
}

$hasAnyPin = (-not [string]::IsNullOrWhiteSpace($CertificateSha1Thumbprint)) -or
             (-not [string]::IsNullOrWhiteSpace($SignerThumbprint)) -or
             (-not [string]::IsNullOrWhiteSpace($SpkiSha256))
if ($hasAnyPin) {
    Assert-Condition (
        ($CertificateSha1Thumbprint -match '^[0-9A-Fa-f]{40}$') -and
        ($SignerThumbprint -match '^[0-9A-Fa-f]{64}$') -and
        ($SpkiSha256 -match '^[0-9A-Fa-f]{64}$')
    ) '若提供证书 pin，必须同时提供合法的 CertificateSha1Thumbprint(40 hex)/SignerThumbprint(64 hex)/SpkiSha256(64 hex)'
    Assert-Condition (
        ($CertificateSha1Thumbprint -notmatch '^0+$') -and
        ($SignerThumbprint -notmatch '^0+$') -and
        ($SpkiSha256 -notmatch '^0+$')
    ) '证书 pin 不能全为零'
    $repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $signingHelpers = Join-Path $repoRoot 'cmake\inject-only\signing-helpers.ps1'
    if (-not (Test-Path -LiteralPath $signingHelpers -PathType Leaf)) {
        throw "缺少签名 pin 校验工具: $signingHelpers"
    }
    . $signingHelpers
}

$licManifestPath = Join-Path $prefixRoot 'licenses\package-licenses.json'
$null = Assert-NonReparseRegularFile $licManifestPath
$licManifest = Get-Content -LiteralPath $licManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
Assert-Condition ($licManifest.schema_version -eq 1) 'package-licenses.json schema_version 无效'

$binDir = Join-Path $prefixRoot 'bin'
$pluginsDir = Join-Path $binDir 'plugins'
Assert-Condition (Test-Path -LiteralPath $binDir -PathType Container) "缺少 bin 目录: $binDir"
Assert-Condition (Test-Path -LiteralPath $pluginsDir -PathType Container) "缺少 plugins 目录: $pluginsDir"

$expectedPlugins = @()
foreach ($p in @($licManifest.plugins)) {
    if ($p.mode -eq 'common') {
        $expectedPlugins += $p.dll
    } elseif ($PackageMode -eq 'full' -and $p.mode -eq 'full-optional') {
        $expectedPlugins += $p.dll
    }
}
$expectedPlugins = @($expectedPlugins | Sort-Object -Unique)

$pluginManifestPath = Join-Path $pluginsDir 'plugins.manifest'
$null = Assert-NonReparseRegularFile $pluginManifestPath
$pmLines = @((Get-Content -LiteralPath $pluginManifestPath -Raw -Encoding UTF8) -split '\r?\n' | Where-Object { $_ -ne '' })
Assert-Condition ($pmLines.Count -ge 1 -and $pmLines[0] -eq 'unionfs-plugin-manifest-v1') `
    "plugins.manifest 头部无效: $pluginManifestPath"

$pmRecords = @{}
for ($i = 1; $i -lt $pmLines.Count; ++$i) {
    $fields = $pmLines[$i] -split "`t"
    Assert-Condition ($fields.Count -ge 3) "plugins.manifest 记录格式错误: $($pmLines[$i])"
    $pmRecords[$fields[0]] = [ordered]@{
        size = [int64]$fields[1]
        sha256 = $fields[2].ToLowerInvariant()
    }
}
Assert-Condition ($pmRecords.Count -eq $expectedPlugins.Count) `
    "plugins.manifest 记录数与包型 $PackageMode 不匹配: 实际=$($pmRecords.Count)，期望=$($expectedPlugins.Count)"

$registeredRelPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$entries = New-Object System.Collections.ArrayList

function Add-FileEntry(
    [string]$RelPath,
    [string]$Category,
    [bool]$SignRequired,
    [string]$ResignPolicy,
    [bool]$IsPeVersioned
) {
    $normRel = $RelPath.Replace('\', '/')
    $fullPath = Join-Path $prefixRoot ($normRel.Replace('/', '\'))
    $item = Assert-NonReparseRegularFile $fullPath
    $size = [int64]$item.Length
    $sha256 = Get-LowerSha256 $fullPath

    $entry = [ordered]@{
        rel_path = $normRel
        category = $Category
        sign_required = $SignRequired
        resign_policy = $ResignPolicy
        size = $size
        sha256 = $sha256
    }

    if ($IsPeVersioned) {
        $ver = [Diagnostics.FileVersionInfo]::GetVersionInfo($fullPath).FileVersion
        Assert-Condition (-not [string]::IsNullOrWhiteSpace($ver)) "缺少 VERSIONINFO: $normRel"
        Assert-Condition ($ver.Trim() -eq $ProductVersion) `
            "VERSIONINFO 版本不匹配: $normRel，实际=$($ver.Trim())，期望=$ProductVersion"
        $entry['file_version'] = $ver.Trim()
    }
    if ($IsPeVersioned -or ($SignRequired -and ($normRel -like '*.exe' -or $normRel -like '*.dll'))) {
        $sig = Get-AuthenticodeSignature -LiteralPath $fullPath
        $sigStatus = $sig.Status.ToString()
        if ($RequireSigned) {
            Assert-Condition ($sigStatus -eq 'Valid') "产物未通过 Authenticode 验签: $normRel (status=$sigStatus)"
            if ($hasAnyPin) {
                Assert-SignerPins $fullPath $CertificateSha1Thumbprint $SignerThumbprint $SpkiSha256
            }
        }
        $entry['signature_status'] = $sigStatus
    }

    [void]$registeredRelPaths.Add($normRel)
    [void]$entries.Add($entry)
    return $entry
}

foreach ($ownName in @($licManifest.own_bin_files)) {
    $null = Add-FileEntry ("bin/$ownName") 'first_party_bin' $true 'sign' $true
}

foreach ($pluginName in $expectedPlugins) {
    Assert-Condition ($pmRecords.ContainsKey($pluginName)) "plugins.manifest 缺少插件: $pluginName"
    $entry = Add-FileEntry ("bin/plugins/$pluginName") 'plugin' $true 'sign' $true
    $pmRec = $pmRecords[$pluginName]
    Assert-Condition ($entry.size -eq $pmRec.size -and $entry.sha256 -eq $pmRec.sha256) `
        "plugins.manifest 与磁盘插件大小/SHA-256 不一致: $pluginName"
}

$null = Add-FileEntry 'bin/plugins/plugins.manifest' 'plugin_manifest' $true 'cover_by_release_signature' $false

if ($ExpectDwarfsSectionReader) {
    Assert-Condition ($PackageMode -eq 'full') '仅 full 包型允许登记 bin/dwarfs.dll（mit-only 严禁包含 GPL reader）'
    $null = Add-FileEntry 'bin/dwarfs.dll' 'optional_gpl_reader' $true 'sign' $false
}

$arcfmtOnlyRuntimeDlls = @(
    'libarchive-13.dll',
    'libb2-1.dll',
    'libexpat-1.dll',
    'libiconv-2.dll',
    'libbrotlidec.dll',
    'libbrotlicommon.dll'
)
foreach ($rt in @($licManifest.runtime_dlls)) {
    if ($WithoutArcfmt -and ($arcfmtOnlyRuntimeDlls -contains $rt.dll)) {
        continue
    }
    $rtDllName = $rt.dll
    if ($rtDllName -eq 'libcrypto-3-x64.dll' -and
        (-not (Test-Path -LiteralPath (Join-Path $binDir 'libcrypto-3-x64.dll') -PathType Leaf)) -and
        (Test-Path -LiteralPath (Join-Path $binDir 'libcrypto-4-x64.dll') -PathType Leaf)) {
        $rtDllName = 'libcrypto-4-x64.dll'
    }
    $null = Add-FileEntry ("bin/$rtDllName") 'third_party_runtime' $false 'do_not_resign' $false
}
# 新版 MSYS2 zlib 工具链同时产出 libz-1.dll（与 zlib1.dll 同属 mingw-w64-x86_64-zlib）
if ((Test-Path -LiteralPath (Join-Path $binDir 'libz-1.dll') -PathType Leaf) -and
    (-not $registeredRelPaths.Contains('bin/libz-1.dll'))) {
    $null = Add-FileEntry 'bin/libz-1.dll' 'third_party_runtime' $false 'do_not_resign' $false
}

foreach ($noticeRel in @('LICENSE', 'THIRD_PARTY_NOTICES.txt', 'licenses/package-licenses.json')) {
    $null = Add-FileEntry $noticeRel 'notice' $false 'hash_only' $false
}

# 反向扫描 bin/ 与 bin/plugins/，禁止未登记 PE 产物逃逸 manifest
foreach ($f in @(Get-ChildItem -LiteralPath $binDir -File | Where-Object { $_.Extension -in '.exe', '.dll' })) {
    $rel = "bin/$($f.Name)"
    Assert-Condition ($registeredRelPaths.Contains($rel)) "bin/ 含未登记 PE 文件: $rel"
}
foreach ($f in @(Get-ChildItem -LiteralPath $pluginsDir -File | Where-Object { $_.Extension -in '.exe', '.dll' })) {
    $rel = "bin/plugins/$($f.Name)"
    Assert-Condition ($registeredRelPaths.Contains($rel)) "bin/plugins/ 含未登记插件文件: $rel"
}

$sortedEntries = @($entries | Sort-Object -Property rel_path)
$manifestObj = [ordered]@{
    schema = 'fastfs-release-manifest-v1'
    package_mode = $PackageMode
    product_version = $ProductVersion
    signed_release = [bool]$RequireSigned
    dwarfs_section_reader = [bool]$ExpectDwarfsSectionReader
    manifest_signature_note = 'Non-PE manifests (plugins.manifest, release-manifest.json) require detached release signing or catalog coverage in the protected signing environment (REL-3 §4.2).'
    expected_plugins = @($expectedPlugins)
    files = $sortedEntries
}

$jsonText = $manifestObj | ConvertTo-Json -Depth 8
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[IO.File]::WriteAllText($outputFull, ($jsonText + "`n"), $utf8NoBom)
Write-Host "PASS: REL-3 生成发布 manifest ($outputFull, mode=$PackageMode, files=$($sortedEntries.Count), signed=$([bool]$RequireSigned))"
