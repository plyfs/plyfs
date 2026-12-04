[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $FullPrefix,
    [Parameter(Mandatory = $true)]
    [string] $MitOnlyPrefix,
    [Parameter(Mandatory = $true)]
    [string] $WorkRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$writeScript = Join-Path $repoRoot 'tools\release\write-fastfs-release-manifest.ps1'
$verifyScript = Join-Path $repoRoot 'tools\release\verify-fastfs-release-manifest.ps1'
$signScript = Join-Path $repoRoot 'tools\release\sign-fastfs-release.ps1'
$manageScript = Join-Path $repoRoot 'tools\release\manage-fastfs-install.ps1'
$installVerifyScript = Join-Path $repoRoot 'tests\verify_fastfs_install.ps1'
$upgradeTestScript = Join-Path $repoRoot 'tests\test_fastfs_upgrade_rollback.ps1'

function Assert-Condition([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "REL-3 脚本回归失败: $Message" }
}

# 1. 校验所有 REL-2/REL-3 PowerShell 脚本语法
foreach ($psPath in @($writeScript, $verifyScript, $signScript, $manageScript, $installVerifyScript, $upgradeTestScript, $PSCommandPath)) {
    Assert-Condition (Test-Path -LiteralPath $psPath -PathType Leaf) "缺少脚本: $psPath"
    $tokens = $null
    $errors = $null
    [System.Management.Automation.Language.Parser]::ParseFile($psPath, [ref]$tokens, [ref]$errors) | Out-Null
    Assert-Condition ($errors.Count -eq 0) "PowerShell 语法错误 ($psPath): $((($errors | ForEach-Object { $_.Message })) -join '; ')"
}

if (Test-Path -LiteralPath $WorkRoot) {
    Remove-Item -LiteralPath $WorkRoot -Recurse -Force
}
New-Item -ItemType Directory -Path $WorkRoot -Force | Out-Null

$fullCopy = Join-Path $WorkRoot 'full-copy'
$mitCopy = Join-Path $WorkRoot 'mit-copy'
Copy-Item -LiteralPath $FullPrefix -Destination $fullCopy -Recurse -Force
Copy-Item -LiteralPath $MitOnlyPrefix -Destination $mitCopy -Recurse -Force

$fullVersion = [Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $fullCopy 'bin\plyfs.exe')).FileVersion.Trim()
$mitVersion = [Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $mitCopy 'bin\plyfs.exe')).FileVersion.Trim()

$fullHasDwarfsReader = Test-Path -LiteralPath (Join-Path $fullCopy 'bin\dwarfs.dll') -PathType Leaf

# 2. 正向生成并校验 full 与 mit-only manifest
$fullWriteArgs = @{
    Prefix = $fullCopy
    PackageMode = 'full'
    ProductVersion = $fullVersion
}
if ($fullHasDwarfsReader) { $fullWriteArgs['ExpectDwarfsSectionReader'] = $true }
& $writeScript @fullWriteArgs
& $verifyScript -Prefix $fullCopy

& $writeScript -Prefix $mitCopy -PackageMode mit-only -ProductVersion $mitVersion
& $verifyScript -Prefix $mitCopy

$fullManifest = Get-Content -LiteralPath (Join-Path $fullCopy 'release-manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$fullLicenses = Get-Content -LiteralPath (Join-Path $fullCopy 'licenses\package-licenses.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$expectedRuntimePaths = @($fullLicenses.runtime_dlls | ForEach-Object { "bin/$($_.dll)" })
if ((Test-Path -LiteralPath (Join-Path $fullCopy 'bin\libz-1.dll') -PathType Leaf) -and
    ($expectedRuntimePaths -notcontains 'bin/libz-1.dll')) {
    $expectedRuntimePaths += 'bin/libz-1.dll'
}
$runtimeEntries = @($fullManifest.files | Where-Object { $_.category -eq 'third_party_runtime' })
$runtimePaths = @($runtimeEntries | ForEach-Object { $_.rel_path })
$runtimeDifference = @(Compare-Object -ReferenceObject $expectedRuntimePaths -DifferenceObject $runtimePaths)
Assert-Condition ($runtimeDifference.Count -eq 0) "第三方运行时 DLL 清单不匹配: $($runtimeDifference -join ', ')"
foreach ($rt in $runtimeEntries) {
    Assert-Condition ($rt.sign_required -eq $false -and $rt.resign_policy -eq 'do_not_resign') `
        "第三方 DLL 标记错误: $($rt.rel_path)"
}

# 3. Dry-Run 签名与引脚校验
$validSha1 = '1111111111111111111111111111111111111111'
$validPin = '2222222222222222222222222222222222222222222222222222222222222222'
$dryJson = (& $signScript -Prefix $fullCopy -PackageMode full -ProductVersion $fullVersion `
    -CertificateSha1Thumbprint $validSha1 -SignerThumbprint $validPin -SpkiSha256 $validPin -DryRun | Out-String)
$dryObj = $dryJson | ConvertFrom-Json
$ownBinCount = @($fullLicenses.own_bin_files).Count
$expectedFullSignCount = $ownBinCount + @($fullManifest.expected_plugins).Count + $(if ($fullHasDwarfsReader) { 1 } else { 0 })
Assert-Condition ($dryObj.sign_target_count -eq $expectedFullSignCount) "full 待签 PE 数应为 $expectedFullSignCount ($ownBinCount 自有+$(@($fullManifest.expected_plugins).Count)插件+$(if ($fullHasDwarfsReader) { 1 } else { 0 })reader)，实际=$($dryObj.sign_target_count)"
Assert-Condition ($dryObj.excluded_third_party_count -eq $expectedRuntimePaths.Count) `
    "排除不重签的第三方 DLL 应为 $($expectedRuntimePaths.Count)，实际=$($dryObj.excluded_third_party_count)"

$zeroPinFailed = $false
try {
    & $signScript -Prefix $fullCopy -PackageMode full -ProductVersion $fullVersion `
        -CertificateSha1Thumbprint ('0' * 40) -SignerThumbprint $validPin -SpkiSha256 $validPin -DryRun 2>$null | Out-Null
} catch {
    $zeroPinFailed = $true
}
Assert-Condition $zeroPinFailed '全零 thumbprint pin 必须被拒绝'

# 4. 负向拒止：未签名包传 -RequireSigned / 篡改文件字节 / 混入未登记 DLL
$requireSignedFailed = $false
try {
    & $verifyScript -Prefix $fullCopy -RequireSigned 2>$null | Out-Null
} catch {
    $requireSignedFailed = $true
}
Assert-Condition $requireSignedFailed '未签名包通过了 -RequireSigned'

$tamperCopy = Join-Path $WorkRoot 'tamper-copy'
Copy-Item -LiteralPath $mitCopy -Destination $tamperCopy -Recurse -Force
$ctlPath = Join-Path $tamperCopy 'bin\plyfs.exe'
$bytes = [IO.File]::ReadAllBytes($ctlPath)
$bytes[$bytes.Length - 1] = $bytes[$bytes.Length - 1] -bxor 0xFF
[IO.File]::WriteAllBytes($ctlPath, $bytes)
$tamperFailed = $false
try {
    & $verifyScript -Prefix $tamperCopy 2>$null | Out-Null
} catch {
    $tamperFailed = $true
}
Assert-Condition $tamperFailed '篡改 plyfs.exe 字节后 manifest 校验未失败'

$extraCopy = Join-Path $WorkRoot 'extra-copy'
Copy-Item -LiteralPath $mitCopy -Destination $extraCopy -Recurse -Force
[IO.File]::WriteAllBytes((Join-Path $extraCopy 'bin\rogue-extra.dll'), [byte[]]@(1, 2, 3, 4))
$extraFailed = $false
try {
    & $verifyScript -Prefix $extraCopy 2>$null | Out-Null
} catch {
    $extraFailed = $true
}
Assert-Condition $extraFailed '混入未登记 DLL 后 manifest 校验未失败'

$mitReaderFailed = $false
try {
    & $writeScript -Prefix $mitCopy -PackageMode mit-only -ProductVersion $mitVersion -ExpectDwarfsSectionReader 2>$null | Out-Null
} catch {
    $mitReaderFailed = $true
}
Assert-Condition $mitReaderFailed 'mit-only 包型允许 -ExpectDwarfsSectionReader 必须被拒绝'

Write-Host "PASS: REL-3 发布 manifest 与签名脚本回归全部通过 ($WorkRoot)"
