[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Prefix,
    [string]$ProbeSource,
    [string]$ExpectedVersion = '0.4.0.0',
    [switch]$ExpectWinFsp,
    [switch]$ExpectDokan,
    [switch]$ExpectDwarfs,
    [switch]$ExpectNtfs3g,
    [switch]$ExpectFuse2fs,
    [switch]$ExpectDwarfsSectionReader,
    [string[]]$AllowedReaderRuntimeDlls = @(),
    [switch]$WithoutArcfmt,
    [switch]$RequireSigned,
    [switch]$RequireUpdateKeys
)

$ErrorActionPreference = 'Stop'

function Assert-Condition([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "FA06 安装闭包门禁失败: $Message" }
}

function Assert-RegularFile([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    Assert-Condition (-not $item.PSIsContainer) "不是普通文件: $Path"
    Assert-Condition (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) `
        "安装闭包中的文件不能是 reparse point: $Path"
}

function Assert-NonEmptyRegularFile([string]$Path) {
    Assert-RegularFile $Path
    $item = Get-Item -LiteralPath $Path -Force
    Assert-Condition ($item.Length -gt 0) "安装闭包中的文件不能为空: $Path"
}

function Assert-Version([string]$Path) {
    $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path).FileVersion
    Assert-Condition (-not [string]::IsNullOrWhiteSpace($version)) `
        "产物缺少 VERSIONINFO: $Path"
    Assert-Condition ($version.Trim() -eq $ExpectedVersion) `
        "版本不匹配: $Path，实际=$($version.Trim())，期望=$ExpectedVersion"
}

function Assert-Signed([string]$Path) {
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    Assert-Condition ($signature.Status.ToString() -eq 'Valid') `
        "正式签名门禁失败: $Path，状态=$($signature.Status)"
}

$prefixItem = Get-Item -LiteralPath $Prefix -Force
Assert-Condition $prefixItem.PSIsContainer "Prefix 不是目录: $Prefix"
Assert-Condition (($prefixItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) `
    "Prefix 不能是 reparse point: $Prefix"

$bin = Join-Path $prefixItem.FullName 'bin'
$expectedFiles = @(
    'plyfs.exe',
    'plyfs-sshfs.exe',
    'cowgit.exe',
    'git-cow.exe',
    'plyfs-rescue.exe',
    'plyfs-env.exe',
    'plyfs-svc.exe',
    'plyfs-service.exe',
    'plyfs-manager.exe',
    'plyfs-worker.exe',
    'plyfs-shell-command.dll',
    'plyfs-shell-open.exe',
    'plyfs-shell-register.exe',
    'plyfs-control-sdk.dll',
    'plyfs-sdk.dll',
    'plyfs.dll',
    'plyfs-overlay.dll',
    'libgcc_s_seh-1.dll',
    'libstdc++-6.dll',
    'libwinpthread-1.dll',
    'libbz2-1.dll',
    'liblzma-5.dll',
    'libzstd.dll',
    'zlib1.dll',
    'liblz4.dll',
    'libssh2-1.dll'
)
$opensslCryptoDll = if (Test-Path -LiteralPath (Join-Path $bin 'libcrypto-4-x64.dll') -PathType Leaf) {
    'libcrypto-4-x64.dll'
} else {
    'libcrypto-3-x64.dll'
}
$expectedFiles += $opensslCryptoDll
if (-not $WithoutArcfmt) {
    $expectedFiles += @(
        'libarchive-13.dll',
        'libb2-1.dll',
        'libexpat-1.dll',
        'libiconv-2.dll',
        'libbrotlidec.dll',
        'libbrotlicommon.dll'
    )
}
if ($ExpectDwarfsSectionReader) { $expectedFiles += 'dwarfs.dll' }
$versionedFiles = @(
    'plyfs.exe',
    'plyfs-sshfs.exe',
    'cowgit.exe',
    'git-cow.exe',
    'plyfs-rescue.exe',
    'plyfs-env.exe',
    'plyfs-svc.exe',
    'plyfs-service.exe',
    'plyfs-manager.exe',
    'plyfs-worker.exe',
    'plyfs-shell-command.dll',
    'plyfs-shell-open.exe',
    'plyfs-shell-register.exe',
    'plyfs-control-sdk.dll',
    'plyfs-sdk.dll',
    'plyfs.dll',
    'plyfs-overlay.dll'
)
foreach ($name in $expectedFiles) {
    $path = Join-Path $bin $name
    Assert-RegularFile $path
    if ($versionedFiles -contains $name) {
        Assert-Version $path
        if ($RequireSigned) {
            Assert-Signed $path
        }
    } elseif ($RequireSigned) {
        Assert-Signed $path
    }
}

$envToolsDir = Join-Path $prefixItem.FullName 'share\plyfs\tools'
foreach ($toolName in @('plyfs-env.py', 'plyfs_env_store.py', 'mkfs-tool.py')) {
    Assert-NonEmptyRegularFile (Join-Path $envToolsDir $toolName)
}

$legacyForbiddenBins = @(
    'fastfs-service.exe',
    'fastfs-manager.exe',
    'fastfs-mount.exe',
    'fastfsctl.exe',
    'fastfs-shell-command.dll',
    'fastfs-shell-open.exe',
    'fastfs-shell-register.exe',
    'dwarfs-union.exe',
    'fastfs-control-sdk.dll',
    'vfsbridge.dll',
    'unionfs-win.dll'
)
foreach ($legacyName in $legacyForbiddenBins) {
    Assert-Condition (-not (Test-Path -LiteralPath (Join-Path $bin $legacyName))) `
        "安装闭包含已淘汰的旧文件名: $legacyName"
}

$shellTestArtifacts = @(Get-ChildItem -LiteralPath $bin -File | Where-Object {
    $_.Name -like 'plyfs-shell-*-test.*' -or $_.Name -like 'fastfs-shell-*-test.*' -or $_.Name -like 'test_fastfs_shell*'
})
Assert-Condition ($shellTestArtifacts.Count -eq 0) '安装闭包含 Shell 测试宿主/故障 hook 产物'

$registrationTool = Join-Path $bin 'plyfs-shell-register.exe'
$registrationCheck = (& $registrationTool check --product-dir $bin 2>&1 | Out-String)
Assert-Condition ($LASTEXITCODE -eq 0) "Shell 注册工具只读包检查失败: $registrationCheck"
Assert-Condition ($registrationCheck -match 'PASS:') 'Shell 注册工具未报告只读包检查结果'

$expectedPlugins = @(
    'projfs-frontend.dll',
    'smb-frontend.dll',
    'archive-backend.dll',
    'squashfs-backend.dll',
    'git-backend.dll',
    'sftp-backend.dll',
    'fat-backend.dll',
    'ext2-backend.dll',
    'exfat-backend.dll',
    'iso-backend.dll',
    'erofs-backend.dll',
    'udf-backend.dll',
    'asar-backend.dll',
    'f2fs-backend.dll',
    'wim-backend.dll',
    'apfs-backend.dll',
    'btrfs-backend.dll',
    'xfs-backend.dll',
    'rclone-backend.dll'
)
if ($ExpectWinFsp) { $expectedPlugins += 'winfsp-frontend.dll' }
if ($ExpectDokan) { $expectedPlugins += 'dokany-frontend.dll' }
if ($ExpectDwarfs -or $ExpectDwarfsSectionReader) {
    $expectedPlugins += 'dwarfs-backend.dll'
}
if ($ExpectNtfs3g) { $expectedPlugins += 'ntfs-backend.dll' }
if ($ExpectFuse2fs) { $expectedPlugins += 'fuse2fs-backend.dll' }

$manifestPath = Join-Path (Join-Path $bin 'plugins') 'plugins.manifest'
Assert-RegularFile $manifestPath
$manifest = Get-Content -LiteralPath $manifestPath -Raw
$manifestLines = $manifest -split '\r?\n'
Assert-Condition ($manifestLines.Count -gt 0 -and $manifestLines[0] -eq 'unionfs-plugin-manifest-v1') `
    "插件 manifest 头部不匹配: $manifestPath"
foreach ($name in $expectedPlugins) {
    $path = Join-Path (Join-Path $bin 'plugins') $name
    Assert-RegularFile $path
    Assert-Version $path
    if ($RequireSigned) {
        Assert-Signed $path
    }
    Assert-Condition ($manifest -match "(?m)^$([regex]::Escape($name))\t") `
        "插件 manifest 未登记 $name"
}
$installedPluginNames = @(Get-ChildItem -LiteralPath (Join-Path $bin 'plugins') -Filter '*.dll' -File |
    ForEach-Object { $_.Name })
foreach ($name in $installedPluginNames) {
    Assert-Condition ($expectedPlugins -contains $name) "安装目录含 allowlist 外插件: $name"
}
$manifestPluginNames = @(
    $manifestLines |
        Where-Object { $_ -and $_ -ne 'unionfs-plugin-manifest-v1' } |
        ForEach-Object {
            $fields = $_ -split "`t"
            Assert-Condition ($fields.Count -ge 2) "插件 manifest 记录格式无效: $_"
            $fields[0]
        }
)
foreach ($name in $manifestPluginNames) {
    Assert-Condition ($expectedPlugins -contains $name) "manifest 含 allowlist 外插件: $name"
}
Assert-Condition ($manifestPluginNames.Count -eq $expectedPlugins.Count) `
    "插件 manifest 记录数不匹配: 实际=$($manifestPluginNames.Count)，期望=$($expectedPlugins.Count)"

$plyfsExe = Join-Path $bin 'plyfs.exe'
$plyfsHelp = (& $plyfsExe --help 2>&1 | Out-String)
$plyfsHelpExit = $LASTEXITCODE
Assert-Condition ($plyfsHelpExit -eq 0) "安装后的 plyfs.exe --help 返回 $plyfsHelpExit"
Assert-Condition ($plyfsHelp -match 'plyfs inspect') '安装后的 plyfs.exe 未发布 inspect 命令'
Assert-Condition ($plyfsHelp -match 'plyfs run') '安装后的 plyfs.exe 未发布 run 命令'

$plyfsVer = (& $plyfsExe --version 2>&1 | Out-String).Trim()
Assert-Condition ($LASTEXITCODE -eq 0 -and $plyfsVer -like 'plyfs *') "安装后的 plyfs.exe --version 异常: $plyfsVer"

if ($RequireUpdateKeys) {
    $updStatusRaw = (& $plyfsExe update --status --json 2>&1 | Out-String).Trim()
    Assert-Condition ($LASTEXITCODE -eq 0) "安装后的 plyfs.exe update --status --json 返回 ${LASTEXITCODE}: $updStatusRaw"
    $updObj = $updStatusRaw | ConvertFrom-Json
    Assert-Condition ($updObj.ok -eq $true -and [int]$updObj.trusted_key_count -ge 1) `
        "正式发布包未内置 Ed25519 更新验签公钥 (trusted_key_count=$($updObj.trusted_key_count)): $updStatusRaw"
}

$sshfsExe = Join-Path $bin 'plyfs-sshfs.exe'
$sshfsVer = (& $sshfsExe --version 2>&1 | Out-String).Trim()
Assert-Condition ($LASTEXITCODE -eq 0 -and $sshfsVer -like 'plyfs-sshfs *') "安装后的 plyfs-sshfs.exe --version 异常: $sshfsVer"

if (-not [string]::IsNullOrWhiteSpace($ProbeSource)) {
    $probe = (& $plyfsExe probe $ProbeSource --json 2>&1 | Out-String)
    $probeExit = $LASTEXITCODE
    Assert-Condition ($probeExit -eq 0) "安装后的 plyfs probe 返回 $probeExit：$probe"
    Assert-Condition ($probe -match '"ok":true') '安装后的 plyfs probe 未返回 ok=true'

    $plyfsInspect = (& $plyfsExe inspect $ProbeSource --json 2>&1 | Out-String)
    $plyfsInspectExit = $LASTEXITCODE
    Assert-Condition ($plyfsInspectExit -eq 0) "安装后的 plyfs inspect 返回 $plyfsInspectExit：$plyfsInspect"
    Assert-Condition ($plyfsInspect -match '"ok":true') '安装后的 plyfs inspect 未返回 ok=true'
}

# REL-4 许可与 notices 安装闭包校验（L-08）
$prefixRoot = $prefixItem.FullName
$rootLicensePath = Join-Path $prefixRoot 'LICENSE'
$noticesPath = Join-Path $prefixRoot 'THIRD_PARTY_NOTICES.txt'
$licManifestPath = Join-Path (Join-Path $prefixRoot 'licenses') 'package-licenses.json'
Assert-NonEmptyRegularFile $rootLicensePath
Assert-NonEmptyRegularFile $noticesPath
Assert-NonEmptyRegularFile $licManifestPath

$licManifest = Get-Content -LiteralPath $licManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
Assert-Condition ($licManifest.schema_version -eq 1) 'package-licenses.json schema_version 无效'

$allowedBinDlls = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($ownFile in $licManifest.own_bin_files) {
    if ($ownFile -like '*.dll') {
        [void]$allowedBinDlls.Add($ownFile)
    }
}
$arcfmtOnlyRuntimeDlls = @(
    'libarchive-13.dll', 'libb2-1.dll', 'libexpat-1.dll',
    'libiconv-2.dll', 'libbrotlidec.dll', 'libbrotlicommon.dll'
)
$arcfmtOnlyEmbeddedIds = @('rar5', 'blake2', 'ppmd7', 'zstd_decompress', 'bcj_filters', 'lizard')

if ($WithoutArcfmt) {
    foreach ($forbidden in @('libarchive-13.dll', 'libiconv-2.dll')) {
        Assert-Condition (-not (Test-Path -LiteralPath (Join-Path $bin $forbidden))) `
            "WithoutArcfmt 禁止 bin/ 中出现 $forbidden"
    }
}

foreach ($rt in $licManifest.runtime_dlls) {
    if ($WithoutArcfmt -and ($arcfmtOnlyRuntimeDlls -contains $rt.dll)) { continue }
    [void]$allowedBinDlls.Add($rt.dll)
    Assert-Condition ($rt.installed_licenses.Count -gt 0) "runtime DLL 缺少 installed_licenses: $($rt.dll)"
    foreach ($rel in $rt.installed_licenses) {
        Assert-NonEmptyRegularFile (Join-Path $prefixRoot $rel)
    }
}
foreach ($emb in $licManifest.static_embedded) {
    if ($WithoutArcfmt -and ($arcfmtOnlyEmbeddedIds -contains $emb.id)) { continue }
    Assert-Condition ($emb.installed_licenses.Count -gt 0) "static_embedded 缺少 installed_licenses: $($emb.id)"
    foreach ($rel in $emb.installed_licenses) {
        Assert-NonEmptyRegularFile (Join-Path $prefixRoot $rel)
    }
}

if (Test-Path -LiteralPath (Join-Path $bin 'libz-1.dll') -PathType Leaf) {
    [void]$allowedBinDlls.Add('libz-1.dll')
}
if (Test-Path -LiteralPath (Join-Path $bin 'libcrypto-4-x64.dll') -PathType Leaf) {
    [void]$allowedBinDlls.Add('libcrypto-4-x64.dll')
}
foreach ($adr005Dll in @('plyfs_vstream.dll', 'plyfs_cas.dll')) {
    $adr005Path = Join-Path $bin $adr005Dll
    if (Test-Path -LiteralPath $adr005Path -PathType Leaf) {
        Assert-RegularFile $adr005Path
        if ($RequireSigned) {
            Assert-Signed $adr005Path
        }
        [void]$allowedBinDlls.Add($adr005Dll)
    }
}
if ($ExpectDwarfsSectionReader) {
    [void]$allowedBinDlls.Add('dwarfs.dll')
    foreach ($extraReaderDll in @($AllowedReaderRuntimeDlls)) {
        if (-not [string]::IsNullOrWhiteSpace($extraReaderDll)) {
            [void]$allowedBinDlls.Add($extraReaderDll.Trim())
        }
    }
}
# 始终执行未知 DLL 反向扫描，绝不因启用 Dwarfs section reader 而跳过扫描。
$installedBinDlls = @(Get-ChildItem -LiteralPath $bin -Filter '*.dll' -File | ForEach-Object { $_.Name })
foreach ($dllName in $installedBinDlls) {
    Assert-Condition ($allowedBinDlls.Contains($dllName)) "bin/ 含未登记第三方 DLL: $dllName"
}

# PE 导入表闭包门禁：若本机有 objdump，校验 bin/*.exe、bin/*.dll、bin/plugins/*.dll
# 不缺失任何非系统第三方运行时 DLL（例如 MSYS2 切换 zlib1.dll -> libz-1.dll）。
$objdumpCmd = Get-Command 'objdump.exe' -ErrorAction SilentlyContinue
if (-not $objdumpCmd) {
    $objdumpCmd = Get-Command 'objdump' -ErrorAction SilentlyContinue
}
if ($objdumpCmd) {
    $presentBinDlls = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($f in @(Get-ChildItem -LiteralPath $bin -Filter '*.dll' -File)) {
        [void]$presentBinDlls.Add($f.Name)
    }
    $allowedExternalDlls = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($ext in @(
        'kernel32.dll','user32.dll','advapi32.dll','msvcrt.dll','ntdll.dll',
        'bcrypt.dll','shell32.dll','ole32.dll','shlwapi.dll','rpcrt4.dll',
        'ws2_32.dll','winhttp.dll','crypt32.dll','secur32.dll','projectedfslib.dll',
        'ucrtbase.dll','comctl32.dll','gdi32.dll','oleaut32.dll','version.dll','xmllite.dll',
        'propsys.dll','netapi32.dll','userenv.dll','wtsapi32.dll','iphlpapi.dll',
        'mpr.dll','ktmw32.dll','psapi.dll','rstrtmgr.dll','dokan2.dll','winfsp-x64.dll','dwarfs.dll'
    )) { [void]$allowedExternalDlls.Add($ext) }

    $peTargets = @()
    $peTargets += @(Get-ChildItem -LiteralPath $bin -File | Where-Object { $_.Extension -in '.exe', '.dll' })
    $peTargets += @(Get-ChildItem -LiteralPath (Join-Path $bin 'plugins') -Filter '*.dll' -File)
    foreach ($pe in $peTargets) {
        $imports = & $objdumpCmd.Source -p $pe.FullName 2>$null | Select-String 'DLL Name:' | ForEach-Object {
            ($_ -replace '.*DLL Name:\s*', '').Trim()
        }
        foreach ($imp in $imports) {
            if ([string]::IsNullOrWhiteSpace($imp)) { continue }
            if ($imp -like 'api-ms-*' -or $imp -like 'ext-ms-*') { continue }
            if ($allowedExternalDlls.Contains($imp) -or $presentBinDlls.Contains($imp)) { continue }
            Assert-Condition $false "PE 运行时依赖缺失: $($pe.Name) 需要 $imp，但 bin/ 中未包含该 DLL"
        }
    }
}

$noticesText = Get-Content -LiteralPath $noticesPath -Raw -Encoding UTF8
$expectedAnchors = if ($WithoutArcfmt) {
    @('Package Mode :', 'GCC-exception-3.1', 'archive-basic', 'libiconv-2.dll is NOT bundled', 'does NOT constitute legal advice')
} else {
    @('Package Mode :', 'GCC-exception-3.1', 'libiconv-2.dll', 'LGPL-2.1', 'does NOT constitute legal advice')
}
foreach ($anchor in $expectedAnchors) {
    Assert-Condition ($noticesText.Contains($anchor)) "THIRD_PARTY_NOTICES.txt 缺少关键锚点: $anchor"
}

$pluginsLicDir = Join-Path (Join-Path $prefixRoot 'licenses') 'plugins'
if ($ExpectWinFsp -or $ExpectDokan -or $ExpectDwarfs -or $ExpectDwarfsSectionReader) {
    Assert-Condition ($noticesText.Contains('Package Mode : full')) '预期 full 包型但 notices 未标注 full'
}

if ($ExpectWinFsp) {
    Assert-NonEmptyRegularFile (Join-Path $pluginsLicDir 'winfsp-NOTICE.txt')
    Assert-NonEmptyRegularFile (Join-Path $pluginsLicDir 'winfsp-License.txt')
    Assert-Condition ($noticesText.Contains('winfsp-frontend.dll')) 'notices 缺少 winfsp-frontend.dll'
} else {
    Assert-Condition (-not (Test-Path -LiteralPath (Join-Path $pluginsLicDir 'winfsp-NOTICE.txt'))) '未预期 WinFsp 时禁止存在 winfsp-NOTICE.txt'
    Assert-Condition (-not (Test-Path -LiteralPath (Join-Path $pluginsLicDir 'winfsp-License.txt'))) '未预期 WinFsp 时禁止存在 winfsp-License.txt'
}

if ($ExpectDokan) {
    Assert-NonEmptyRegularFile (Join-Path $pluginsLicDir 'dokany-NOTICE.txt')
    Assert-NonEmptyRegularFile (Join-Path $pluginsLicDir 'dokany-LGPL-3.0.txt')
    Assert-Condition ($noticesText.Contains('dokany-frontend.dll')) 'notices 缺少 dokany-frontend.dll'
} else {
    Assert-Condition (-not (Test-Path -LiteralPath (Join-Path $pluginsLicDir 'dokany-NOTICE.txt'))) '未预期 Dokan 时禁止存在 dokany-NOTICE.txt'
    Assert-Condition (-not (Test-Path -LiteralPath (Join-Path $pluginsLicDir 'dokany-LGPL-3.0.txt'))) '未预期 Dokan 时禁止存在 dokany-LGPL-3.0.txt'
}

if ($ExpectDwarfs -or $ExpectDwarfsSectionReader) {
    Assert-NonEmptyRegularFile (Join-Path $pluginsLicDir 'dwarfs-NOTICE.txt')
    Assert-Condition ($noticesText.Contains('dwarfs-backend.dll')) 'notices 缺少 dwarfs-backend.dll'
    if ($ExpectDwarfsSectionReader) {
        Assert-NonEmptyRegularFile (Join-Path $pluginsLicDir 'dwarfs-GPL-3.0.txt')
        Assert-Condition ($noticesText.Contains('bin/dwarfs.dll')) 'notices 缺少 bin/dwarfs.dll'
        Assert-Condition ($noticesText.Contains('GPL-3.0-or-later')) 'notices 缺少 GPL-3.0-or-later 声明'
    } else {
        Assert-Condition (-not (Test-Path -LiteralPath (Join-Path $pluginsLicDir 'dwarfs-GPL-3.0.txt'))) '未打包 dwarfs.dll 时禁止存在 dwarfs-GPL-3.0.txt'
    }
} else {
    Assert-Condition (-not (Test-Path -LiteralPath (Join-Path $pluginsLicDir 'dwarfs-NOTICE.txt'))) '未预期 Dwarfs 时禁止存在 dwarfs-NOTICE.txt'
    Assert-Condition (-not (Test-Path -LiteralPath (Join-Path $pluginsLicDir 'dwarfs-GPL-3.0.txt'))) '未预期 Dwarfs 时禁止存在 dwarfs-GPL-3.0.txt'
}

if ($ExpectNtfs3g) {
    Assert-NonEmptyRegularFile (Join-Path $pluginsLicDir 'ntfs3g-GPL-2.0.txt')
} else {
    Assert-Condition (-not (Test-Path -LiteralPath (Join-Path $pluginsLicDir 'ntfs3g-GPL-2.0.txt'))) '未预期 ntfs-3g 时禁止存在 ntfs3g-GPL-2.0.txt'
}

if ($ExpectFuse2fs) {
    Assert-NonEmptyRegularFile (Join-Path $pluginsLicDir 'e2fsprogs-NOTICE.txt')
} else {
    Assert-Condition (-not (Test-Path -LiteralPath (Join-Path $pluginsLicDir 'e2fsprogs-NOTICE.txt'))) '未预期 fuse2fs 时禁止存在 e2fsprogs-NOTICE.txt'
}

Write-Host "PASS: FA06/REL-4 安装闭包与许可门禁 ($($prefixItem.FullName))"
