[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('install', 'upgrade', 'rollback', 'uninstall')]
    [string] $Action,
    [Parameter(Mandatory = $true)]
    [string] $TargetDir,
    [string] $SourcePrefix = '',
    [string] $ProbeSource = '',
    [string] $DataDir = '',
    [string] $CacheDir = '',
    [string] $ServiceName = 'PlyFS',
    [switch] $SkipServiceControl,
    [switch] $PurgeData,
    [switch] $PurgeCache,
    [switch] $ConfirmPurge,
    [switch] $RequireSigned,
    [switch] $InjectPostCheckFailure
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$verifyManifestScript = Join-Path $PSScriptRoot 'verify-fastfs-release-manifest.ps1'
$verifyInstallScript = Join-Path $repoRoot 'tests\verify_fastfs_install.ps1'
if (-not (Test-Path -LiteralPath $verifyManifestScript -PathType Leaf)) {
    throw "缺少 REL-3 manifest 校验脚本: $verifyManifestScript"
}
if (-not (Test-Path -LiteralPath $verifyInstallScript -PathType Leaf)) {
    throw "缺少安装闭包校验脚本: $verifyInstallScript"
}

function Assert-Condition([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "REL-2 部署管理失败: $Message" }
}

function Assert-SafeDirectoryPath([string]$Path, [string]$Label) {
    Assert-Condition (-not [string]::IsNullOrWhiteSpace($Path)) "$Label 路径不能为空"
    Assert-Condition (-not $Path.StartsWith('\\')) "拒绝 UNC 路径作为 $Label`: $Path"
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
    $root = [IO.Path]::GetPathRoot($full).TrimEnd('\', '/')
    Assert-Condition ($full -ne $root -and $full.Length -gt 3) "严禁对盘符根执行 $Label`: $full"

    $forbidden = @()
    foreach ($envVar in @('SystemRoot', 'WINDIR', 'ProgramFiles', 'ProgramFiles(x86)', 'ProgramData', 'USERPROFILE')) {
        $val = [Environment]::GetEnvironmentVariable($envVar)
        if (-not [string]::IsNullOrWhiteSpace($val)) {
            $forbidden += [IO.Path]::GetFullPath($val).TrimEnd('\', '/')
        }
    }
    $forbidden += [IO.Path]::GetFullPath("$($root)\Users").TrimEnd('\', '/')
    foreach ($f in $forbidden) {
        Assert-Condition (-not [string]::Equals($full, $f, [StringComparison]::OrdinalIgnoreCase)) `
            "严禁直接操作受保护系统/根用户目录 ($Label): $full"
    }

    if (Test-Path -LiteralPath $full) {
        $item = Get-Item -LiteralPath $full -Force
        Assert-Condition $item.PSIsContainer "$Label 必须是目录: $full"
        Assert-Condition (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) `
            "$Label 不能是 reparse point: $full"
    }
    return $full
}

function Assert-NoReparseRecursive([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    Assert-Condition (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) `
        "路径不能包含 reparse point: $Path"
    if ($item.PSIsContainer) {
        foreach ($child in @(Get-ChildItem -LiteralPath $Path -Force)) {
            Assert-NoReparseRecursive $child.FullName
        }
    }
}

$managedSubdirs = @('bin', 'licenses')
$managedFiles = @('LICENSE', 'THIRD_PARTY_NOTICES.txt', 'release-manifest.json')

function Copy-ManagedPayload([string]$SrcDir, [string]$DstDir) {
    if (-not (Test-Path -LiteralPath $DstDir -PathType Container)) {
        New-Item -ItemType Directory -Path $DstDir -Force | Out-Null
    }
    foreach ($d in $managedSubdirs) {
        $src = Join-Path $SrcDir $d
        Assert-Condition (Test-Path -LiteralPath $src -PathType Container) "源目录缺少 $d`: $src"
        Assert-NoReparseRecursive $src
        Copy-Item -LiteralPath $src -Destination (Join-Path $DstDir $d) -Recurse -Force
    }
    foreach ($f in $managedFiles) {
        $src = Join-Path $SrcDir $f
        Assert-Condition (Test-Path -LiteralPath $src -PathType Leaf) "源目录缺少 $f`: $src"
        Assert-NoReparseRecursive $src
        Copy-Item -LiteralPath $src -Destination (Join-Path $DstDir $f) -Force
    }
}

function Remove-ManagedPayload([string]$Dir) {
    if (-not (Test-Path -LiteralPath $Dir -PathType Container)) { return }
    foreach ($d in $managedSubdirs) {
        $p = Join-Path $Dir $d
        if (Test-Path -LiteralPath $p) {
            Assert-NoReparseRecursive $p
            Remove-Item -LiteralPath $p -Recurse -Force
        }
    }
    foreach ($f in $managedFiles) {
        $p = Join-Path $Dir $f
        if (Test-Path -LiteralPath $p) {
            Assert-NoReparseRecursive $p
            Remove-Item -LiteralPath $p -Force
        }
    }
}

function Invoke-VerifyPrefix([string]$PrefixDir, [string]$Probe) {
    $verifyManifestArgs = @{
        Prefix = $PrefixDir
    }
    if ($RequireSigned) { $verifyManifestArgs['RequireSigned'] = $true }
    & $verifyManifestScript @verifyManifestArgs

    $manifest = Get-Content -LiteralPath (Join-Path $PrefixDir 'release-manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $expectedPlugins = @($manifest.expected_plugins)
    $verifyInstallArgs = @{
        Prefix = $PrefixDir
        ExpectedVersion = [string]$manifest.product_version
    }
    if (-not [string]::IsNullOrWhiteSpace($Probe)) {
        $verifyInstallArgs['ProbeSource'] = $Probe
    }
    if ($expectedPlugins -contains 'winfsp-frontend.dll') { $verifyInstallArgs['ExpectWinFsp'] = $true }
    if ($expectedPlugins -contains 'dokany-frontend.dll') { $verifyInstallArgs['ExpectDokan'] = $true }
    if ($expectedPlugins -contains 'dwarfs-backend.dll') { $verifyInstallArgs['ExpectDwarfs'] = $true }
    if (@($manifest.files | Where-Object { $_.rel_path -eq 'bin/dwarfs.dll' }).Count -gt 0) {
        $verifyInstallArgs['ExpectDwarfsSectionReader'] = $true
    }
    if ($expectedPlugins -contains 'ntfs-backend.dll') { $verifyInstallArgs['ExpectNtfs3g'] = $true }
    if ($expectedPlugins -contains 'fuse2fs-backend.dll') { $verifyInstallArgs['ExpectFuse2fs'] = $true }
    if ($RequireSigned) { $verifyInstallArgs['RequireSigned'] = $true }
    & $verifyInstallScript @verifyInstallArgs
}

function Get-ServiceStateSafe([string]$Name) {
    if ($SkipServiceControl) { return 'Skipped' }
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $svc) { return 'Missing' }
    return $svc.Status.ToString()
}

function Stop-ServiceIfRunning([string]$Name) {
    if ($SkipServiceControl) { return $false }
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $svc) { return $false }
    $wasRunning = ($svc.Status -eq [ServiceProcess.ServiceControllerStatus]::Running)
    if ($wasRunning) {
        Stop-Service -Name $Name -Force
        $svc.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(15))
    }
    return $wasRunning
}

function Start-ServiceIfNeeded([string]$Name, [bool]$ShouldStart) {
    if ($SkipServiceControl -or (-not $ShouldStart)) { return }
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -ne $svc) {
        Start-Service -Name $Name
        $svc.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(15))
    }
}

$targetRoot = Assert-SafeDirectoryPath $TargetDir 'TargetDir'
$previousDir = Join-Path $targetRoot '.previous'

switch ($Action) {
    'install' {
        $srcRoot = Assert-SafeDirectoryPath $SourcePrefix 'SourcePrefix'
        Assert-Condition (Test-Path -LiteralPath $srcRoot -PathType Container) "SourcePrefix 不存在: $srcRoot"
        $existingManifest = Join-Path $targetRoot 'release-manifest.json'
        $existingBin = Join-Path $targetRoot 'bin'
        Assert-Condition ((-not (Test-Path -LiteralPath $existingManifest)) -and (-not (Test-Path -LiteralPath $existingBin))) `
            "目标目录已存在安装，请使用 -Action upgrade: $targetRoot"

        # 先验后装（REL-2 §10 #3）：写盘前完成 manifest、文件哈希与闭环门禁检查
        Invoke-VerifyPrefix $srcRoot $ProbeSource

        try {
            Copy-ManagedPayload $srcRoot $targetRoot
            if ($InjectPostCheckFailure) {
                throw '测试注入: install 后置校验失败'
            }
            Invoke-VerifyPrefix $targetRoot $ProbeSource
        } catch {
            Remove-ManagedPayload $targetRoot
            throw "安装失败并已清理未完成载荷: $_"
        }
        Write-Host "PASS: REL-2 install 完成 ($targetRoot)"
    }

    'upgrade' {
        $srcRoot = Assert-SafeDirectoryPath $SourcePrefix 'SourcePrefix'
        Assert-Condition (Test-Path -LiteralPath $srcRoot -PathType Container) "SourcePrefix 不存在: $srcRoot"
        Assert-Condition (Test-Path -LiteralPath (Join-Path $targetRoot 'release-manifest.json') -PathType Leaf) `
            "目标目录尚未安装（缺少 release-manifest.json），请使用 -Action install: $targetRoot"

        # 写盘及停服前先校验源包（先验后装）
        Invoke-VerifyPrefix $srcRoot $ProbeSource

        $wasRunning = Stop-ServiceIfRunning $ServiceName
        if (Test-Path -LiteralPath $previousDir) {
            Assert-NoReparseRecursive $previousDir
            Remove-Item -LiteralPath $previousDir -Recurse -Force
        }
        Copy-ManagedPayload $targetRoot $previousDir

        try {
            Remove-ManagedPayload $targetRoot
            Copy-ManagedPayload $srcRoot $targetRoot
            if ($InjectPostCheckFailure) {
                throw '测试注入: upgrade 安装后校验失败'
            }
            Invoke-VerifyPrefix $targetRoot $ProbeSource
            Start-ServiceIfNeeded $ServiceName $wasRunning
        } catch {
            $upgradeErr = $_.Exception.Message
            Remove-ManagedPayload $targetRoot
            Copy-ManagedPayload $previousDir $targetRoot
            Invoke-VerifyPrefix $targetRoot $ProbeSource
            Start-ServiceIfNeeded $ServiceName $wasRunning
            throw "REL-2 upgrade 失败，已自动回退至 .previous 快照 ($targetRoot): $upgradeErr"
        }
        Write-Host "PASS: REL-2 upgrade 完成并已保留 .previous 回退点 ($targetRoot)"
    }

    'rollback' {
        Assert-Condition (Test-Path -LiteralPath (Join-Path $previousDir 'release-manifest.json') -PathType Leaf) `
            "缺少 .previous 回退快照: $previousDir"
        Invoke-VerifyPrefix $previousDir $ProbeSource

        $wasRunning = Stop-ServiceIfRunning $ServiceName
        Remove-ManagedPayload $targetRoot
        Copy-ManagedPayload $previousDir $targetRoot
        Invoke-VerifyPrefix $targetRoot $ProbeSource
        Assert-NoReparseRecursive $previousDir
        Remove-Item -LiteralPath $previousDir -Recurse -Force
        Start-ServiceIfNeeded $ServiceName $wasRunning
        Write-Host "PASS: REL-2 显式 rollback 完成 ($targetRoot)"
    }

    'uninstall' {
        if ($PurgeData -or $PurgeCache) {
            Assert-Condition ([bool]$ConfirmPurge) '指定 -PurgeData 或 -PurgeCache 时必须同时提供 -ConfirmPurge 二次确认'
        }
        $svcState = Get-ServiceStateSafe $ServiceName
        if ($svcState -ne 'Skipped' -and $svcState -ne 'Missing') {
            throw "检测到 SCM 服务 $ServiceName 仍存在（状态=$svcState）；卸载器不做隐式 SCM 注销，请先手工执行 plyfs-service.exe --uninstall"
        }

        Remove-ManagedPayload $targetRoot
        if (Test-Path -LiteralPath $previousDir) {
            Assert-NoReparseRecursive $previousDir
            Remove-Item -LiteralPath $previousDir -Recurse -Force
        }

        if ($PurgeData -and $ConfirmPurge -and (-not [string]::IsNullOrWhiteSpace($DataDir))) {
            $safeData = Assert-SafeDirectoryPath $DataDir 'DataDir'
            if (Test-Path -LiteralPath $safeData) {
                Assert-NoReparseRecursive $safeData
                Remove-Item -LiteralPath $safeData -Recurse -Force
            }
        }
        if ($PurgeCache -and $ConfirmPurge -and (-not [string]::IsNullOrWhiteSpace($CacheDir))) {
            $safeCache = Assert-SafeDirectoryPath $CacheDir 'CacheDir'
            if (Test-Path -LiteralPath $safeCache) {
                Assert-NoReparseRecursive $safeCache
                Remove-Item -LiteralPath $safeCache -Recurse -Force
            }
        }
        Write-Host "PASS: REL-2 uninstall 完成 ($targetRoot, PurgeData=$([bool]($PurgeData -and $ConfirmPurge)), PurgeCache=$([bool]($PurgeCache -and $ConfirmPurge)))"
    }
}
