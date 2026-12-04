[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $V1Prefix,
    [Parameter(Mandatory = $true)]
    [string] $V2Prefix,
    [Parameter(Mandatory = $true)]
    [string] $WorkRoot,
    [string] $ProbeSource = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$writeScript = Join-Path $repoRoot 'tools\release\write-fastfs-release-manifest.ps1'
$manageScript = Join-Path $repoRoot 'tools\release\manage-fastfs-install.ps1'

function Assert-Condition([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "REL-2 升级/回退/卸载回归失败: $Message" }
}

if (Test-Path -LiteralPath $WorkRoot) {
    Remove-Item -LiteralPath $WorkRoot -Recurse -Force
}
New-Item -ItemType Directory -Path $WorkRoot -Force | Out-Null

$v1Stage = Join-Path $WorkRoot 'stage-v1'
$v2Stage = Join-Path $WorkRoot 'stage-v2'
$v2BadStage = Join-Path $WorkRoot 'stage-v2-tampered'
Copy-Item -LiteralPath $V1Prefix -Destination $v1Stage -Recurse -Force
Copy-Item -LiteralPath $V2Prefix -Destination $v2Stage -Recurse -Force
$v1Version = [Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $v1Stage 'bin\plyfs.exe')).FileVersion.Trim()
$v2Version = [Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $v2Stage 'bin\plyfs.exe')).FileVersion.Trim()
& $writeScript -Prefix $v1Stage -PackageMode mit-only -ProductVersion $v1Version | Out-Null
& $writeScript -Prefix $v2Stage -PackageMode full -ProductVersion $v2Version | Out-Null

Copy-Item -LiteralPath $v2Stage -Destination $v2BadStage -Recurse -Force
$tamperTarget = Join-Path $v2BadStage 'bin\plugins\winfsp-frontend.dll'
$b = [IO.File]::ReadAllBytes($tamperTarget)
$b[0] = $b[0] -bxor 0x55
[IO.File]::WriteAllBytes($tamperTarget, $b)

$targetDir = Join-Path $WorkRoot 'installed-product'
$fakeData = Join-Path $WorkRoot 'fake-ProgramData-FastFS'
$fakeCache = Join-Path $WorkRoot 'fake-LocalAppData-cache'
$userData = Join-Path $WorkRoot 'user-archive-data'
New-Item -ItemType Directory -Path $fakeData, $fakeCache, $userData -Force | Out-Null
Set-Content -LiteralPath (Join-Path $fakeData 'service-state.dat') -Value 'keep-state' -Encoding ASCII
Set-Content -LiteralPath (Join-Path $fakeCache 'idx-entry.aridx') -Value 'cached-index' -Encoding ASCII
Set-Content -LiteralPath (Join-Path $userData 'game.squashfs') -Value 'user-precious-data' -Encoding ASCII

# 1. 首次 install V1 (mit-only)
& $manageScript -Action install -TargetDir $targetDir -SourcePrefix $v1Stage -ProbeSource $ProbeSource -SkipServiceControl
$m1 = Get-Content -LiteralPath (Join-Path $targetDir 'release-manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json
Assert-Condition ($m1.package_mode -eq 'mit-only') '安装后应为 mit-only'
Assert-Condition (-not (Test-Path -LiteralPath (Join-Path $targetDir 'bin\plugins\winfsp-frontend.dll'))) 'V1 不应含 winfsp-frontend.dll'

# 2. 先验后装：篡改的 V2 在写盘前必须拒绝，target 保持完好 V1
$badUpgradeRejected = $false
try {
    & $manageScript -Action upgrade -TargetDir $targetDir -SourcePrefix $v2BadStage -ProbeSource $ProbeSource -SkipServiceControl 2>$null
} catch {
    $badUpgradeRejected = $true
}
Assert-Condition $badUpgradeRejected '先验后装未拦截篡改的 V2 包'
$mAfterBad = Get-Content -LiteralPath (Join-Path $targetDir 'release-manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json
Assert-Condition ($mAfterBad.package_mode -eq 'mit-only') '被拒后目标不应被覆盖'

# 3. 升级后校验失败触发自动回退 -> target 自动退回 V1
$autoRollbackTriggered = $false
try {
    & $manageScript -Action upgrade -TargetDir $targetDir -SourcePrefix $v2Stage -ProbeSource $ProbeSource -SkipServiceControl -InjectPostCheckFailure 2>$null
} catch {
    $autoRollbackTriggered = $true
}
Assert-Condition $autoRollbackTriggered '注入后置失败未报错'
$mAutoRb = Get-Content -LiteralPath (Join-Path $targetDir 'release-manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json
Assert-Condition ($mAutoRb.package_mode -eq 'mit-only') '失败后未自动回退至 V1 mit-only'
Assert-Condition (-not (Test-Path -LiteralPath (Join-Path $targetDir 'bin\plugins\winfsp-frontend.dll'))) '自动回退后仍残留 V2 插件'

# 4. 正常升级到 V2 (full)
& $manageScript -Action upgrade -TargetDir $targetDir -SourcePrefix $v2Stage -ProbeSource $ProbeSource -SkipServiceControl
$m2 = Get-Content -LiteralPath (Join-Path $targetDir 'release-manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json
Assert-Condition ($m2.package_mode -eq 'full') '升级后应为 full'
Assert-Condition (Test-Path -LiteralPath (Join-Path $targetDir 'bin\plugins\winfsp-frontend.dll')) '升级后缺少 winfsp-frontend.dll'
Assert-Condition (Test-Path -LiteralPath (Join-Path $targetDir '.previous\release-manifest.json')) '升级后缺少 .previous 备份'

# 5. 显式 rollback 回退至 V1 (mit-only)
& $manageScript -Action rollback -TargetDir $targetDir -ProbeSource $ProbeSource -SkipServiceControl
$mRb = Get-Content -LiteralPath (Join-Path $targetDir 'release-manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json
Assert-Condition ($mRb.package_mode -eq 'mit-only') '回退后应恢复 mit-only'
Assert-Condition (-not (Test-Path -LiteralPath (Join-Path $targetDir '.previous'))) '回退后应清理 .previous'
Assert-Condition (-not (Test-Path -LiteralPath (Join-Path $targetDir 'licenses\plugins'))) '回退至 mit-only 后不应残留可选插件许可'

# 6. 默认卸载：保留 DataDir / CacheDir / UserData
& $manageScript -Action uninstall -TargetDir $targetDir -DataDir $fakeData -CacheDir $fakeCache -SkipServiceControl
Assert-Condition (-not (Test-Path -LiteralPath (Join-Path $targetDir 'bin'))) '卸载后应删除 bin/'
Assert-Condition (Test-Path -LiteralPath (Join-Path $fakeData 'service-state.dat')) '默认卸载误删 DataDir'
Assert-Condition (Test-Path -LiteralPath (Join-Path $fakeCache 'idx-entry.aridx')) '默认卸载误删 CacheDir'
Assert-Condition (Test-Path -LiteralPath (Join-Path $userData 'game.squashfs')) '默认卸载绝不可触碰用户数据'

# 7. 复装 V1 验证缺 -ConfirmPurge 拒绝清理，带 -ConfirmPurge 清理 DataDir+CacheDir 但保留 UserData
& $manageScript -Action install -TargetDir $targetDir -SourcePrefix $v1Stage -ProbeSource $ProbeSource -SkipServiceControl
$purgeDenied = $false
try {
    & $manageScript -Action uninstall -TargetDir $targetDir -DataDir $fakeData -CacheDir $fakeCache -PurgeData -SkipServiceControl 2>$null
} catch {
    $purgeDenied = $true
}
Assert-Condition $purgeDenied '未传 -ConfirmPurge 时 -PurgeData 必须被拒绝'

& $manageScript -Action uninstall -TargetDir $targetDir -DataDir $fakeData -CacheDir $fakeCache -PurgeData -PurgeCache -ConfirmPurge -SkipServiceControl
Assert-Condition (-not (Test-Path -LiteralPath $fakeData)) '显式 -PurgeData -ConfirmPurge 未删除 DataDir'
Assert-Condition (-not (Test-Path -LiteralPath $fakeCache)) '显式 -PurgeCache -ConfirmPurge 未删除 CacheDir'
Assert-Condition (Test-Path -LiteralPath (Join-Path $userData 'game.squashfs')) '清理卸载后用户数据必须完好保留'

Write-Host "PASS: REL-2 隔离安装/先验后装/自动回退/显式回退/卸载回归全部通过 ($WorkRoot)"
