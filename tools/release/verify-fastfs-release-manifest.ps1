[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $Prefix,
    [string] $ManifestPath = '',
    [switch] $RequireSigned,
    [string] $CertificateSha1Thumbprint = '',
    [string] $SignerThumbprint = '',
    [string] $SpkiSha256 = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-Condition([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "REL-3 manifest 校验失败: $Message" }
}

function Assert-NonReparseRegularFile([string]$Path) {
    Assert-Condition (Test-Path -LiteralPath $Path -PathType Leaf) "缺少普通文件: $Path"
    $item = Get-Item -LiteralPath $Path -Force
    Assert-Condition (-not $item.PSIsContainer) "不是普通文件: $Path"
    Assert-Condition (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) `
        "文件不能是 reparse point: $Path"
    return $item
}

if (-not (Test-Path -LiteralPath $Prefix -PathType Container)) {
    throw "REL-3 manifest 校验失败: Prefix 目录不存在: $Prefix"
}
$prefixItem = Get-Item -LiteralPath $Prefix -Force
Assert-Condition (($prefixItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) `
    "Prefix 不能是 reparse point: $Prefix"
$prefixRoot = (Resolve-Path -LiteralPath $prefixItem.FullName).Path.TrimEnd('\', '/')
$prefixWithSep = $prefixRoot + [IO.Path]::DirectorySeparatorChar

if ([string]::IsNullOrWhiteSpace($ManifestPath)) {
    $ManifestPath = Join-Path $prefixRoot 'release-manifest.json'
} elseif (-not [IO.Path]::IsPathRooted($ManifestPath)) {
    $ManifestPath = Join-Path $prefixRoot $ManifestPath
}
$null = Assert-NonReparseRegularFile $ManifestPath

$hasAnyPin = (-not [string]::IsNullOrWhiteSpace($CertificateSha1Thumbprint)) -or
             (-not [string]::IsNullOrWhiteSpace($SignerThumbprint)) -or
             (-not [string]::IsNullOrWhiteSpace($SpkiSha256))
if ($hasAnyPin) {
    Assert-Condition (
        ($CertificateSha1Thumbprint -match '^[0-9A-Fa-f]{40}$') -and
        ($SignerThumbprint -match '^[0-9A-Fa-f]{64}$') -and
        ($SpkiSha256 -match '^[0-9A-Fa-f]{64}$')
    ) '证书 pin 格式无效'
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

$manifest = Get-Content -LiteralPath $ManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
Assert-Condition ($manifest.schema -eq 'fastfs-release-manifest-v1') "schema 不匹配: $($manifest.schema)"
Assert-Condition ($manifest.package_mode -in @('full', 'mit-only')) "package_mode 无效: $($manifest.package_mode)"
Assert-Condition (-not [string]::IsNullOrWhiteSpace($manifest.product_version)) 'product_version 缺失'
if ($RequireSigned) {
    Assert-Condition ($manifest.signed_release -eq $true) '要求已签名包，但 manifest 标记 signed_release=false'
}

$registeredRelPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$manifestByRel = @{}
foreach ($entry in @($manifest.files)) {
    Assert-Condition (-not [string]::IsNullOrWhiteSpace($entry.rel_path)) '存在空 rel_path'
    $normRel = $entry.rel_path.Replace('\', '/')
    Assert-Condition (-not $normRel.StartsWith('/')) "rel_path 必须为相对路径: $normRel"
    $fullPath = [IO.Path]::GetFullPath((Join-Path $prefixRoot ($normRel.Replace('/', '\'))))
    Assert-Condition $fullPath.StartsWith($prefixWithSep, [StringComparison]::OrdinalIgnoreCase) `
        "rel_path 逃逸 Prefix: $normRel"
    Assert-Condition ($registeredRelPaths.Add($normRel)) "manifest 含重复条目: $normRel"

    $item = Assert-NonReparseRegularFile $fullPath
    $actualSize = [int64]$item.Length
    $actualSha = (Get-FileHash -LiteralPath $fullPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Assert-Condition ($actualSize -eq [int64]$entry.size) `
        "文件大小不匹配: $normRel (实际=$actualSize, manifest=$($entry.size))"
    Assert-Condition ($actualSha -eq $entry.sha256.ToLowerInvariant()) `
        "文件 SHA-256 不匹配: $normRel"

    if ($entry.category -eq 'third_party_runtime') {
        Assert-Condition ($entry.sign_required -eq $false -and $entry.resign_policy -eq 'do_not_resign') `
            "第三方运行时 DLL 必须标记不重签: $normRel"
    }
    if ($entry.category -eq 'optional_gpl_reader') {
        Assert-Condition ($manifest.package_mode -eq 'full') `
            "optional_gpl_reader 仅允许出现在 full 包型中: $normRel"
        Assert-Condition ($normRel -eq 'bin/dwarfs.dll') `
            "optional_gpl_reader 仅允许登记 bin/dwarfs.dll，实际: $normRel"
        Assert-Condition ($entry.sign_required -eq $true -and $entry.resign_policy -eq 'sign') `
            "bin/dwarfs.dll 必须标记自有构建签名分类 (sign_required=true, resign_policy=sign): $normRel"
    }

    if ($RequireSigned -and $entry.sign_required -and ($normRel -like '*.exe' -or $normRel -like '*.dll')) {
        $sig = Get-AuthenticodeSignature -LiteralPath $fullPath
        Assert-Condition ($sig.Status.ToString() -eq 'Valid') `
            "验签失败: $normRel (status=$($sig.Status))"
        if ($hasAnyPin) {
            Assert-SignerPins $fullPath $CertificateSha1Thumbprint $SignerThumbprint $SpkiSha256
        }
    }

    $manifestByRel[$normRel] = $entry
}

# 核对 plugins.manifest 与磁盘及 release-manifest 一致
Assert-Condition ($manifestByRel.ContainsKey('bin/plugins/plugins.manifest')) 'manifest 缺少 bin/plugins/plugins.manifest'
$pmPath = Join-Path $prefixRoot 'bin\plugins\plugins.manifest'
$pmLines = @((Get-Content -LiteralPath $pmPath -Raw -Encoding UTF8) -split '\r?\n' | Where-Object { $_ -ne '' })
Assert-Condition ($pmLines.Count -ge 1 -and $pmLines[0] -eq 'unionfs-plugin-manifest-v1') 'plugins.manifest 头部无效'
$expectedPlugins = @($manifest.expected_plugins)
$pmFound = @()
for ($i = 1; $i -lt $pmLines.Count; ++$i) {
    $fields = $pmLines[$i] -split "`t"
    Assert-Condition ($fields.Count -ge 3) "plugins.manifest 记录无效: $($pmLines[$i])"
    $pluginName = $fields[0]
    $rel = "bin/plugins/$pluginName"
    Assert-Condition ($manifestByRel.ContainsKey($rel)) "plugins.manifest 插件未在 release-manifest 中登记: $rel"
    $mRec = $manifestByRel[$rel]
    Assert-Condition ([int64]$fields[1] -eq [int64]$mRec.size -and $fields[2].ToLowerInvariant() -eq $mRec.sha256.ToLowerInvariant()) `
        "plugins.manifest 与 release-manifest 哈希不一致: $pluginName"
    $pmFound += $pluginName
}
Assert-Condition ($pmFound.Count -eq $expectedPlugins.Count) 'plugins.manifest 插件总数不匹配'

# 反向扫描 bin/ 与 bin/plugins/，严禁未登记 PE 文件
$binDir = Join-Path $prefixRoot 'bin'
$pluginsDir = Join-Path $binDir 'plugins'
foreach ($f in @(Get-ChildItem -LiteralPath $binDir -File | Where-Object { $_.Extension -in '.exe', '.dll' })) {
    $rel = "bin/$($f.Name)"
    Assert-Condition ($registeredRelPaths.Contains($rel)) "bin/ 含 manifest 外 PE 文件: $rel"
}
foreach ($f in @(Get-ChildItem -LiteralPath $pluginsDir -File | Where-Object { $_.Extension -in '.exe', '.dll' })) {
    $rel = "bin/plugins/$($f.Name)"
    Assert-Condition ($registeredRelPaths.Contains($rel)) "bin/plugins/ 含 manifest 外插件文件: $rel"
}

Write-Host "PASS: REL-3 manifest 校验通过 ($ManifestPath, mode=$($manifest.package_mode), files=$($manifestByRel.Count), RequireSigned=$([bool]$RequireSigned))"
