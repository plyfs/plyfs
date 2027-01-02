[CmdletBinding()]
param(
    [string] $MitBuildDir = '',
    [string] $MitInstallPrefix = '',
    [string] $FullBuildDir = '',
    [string] $OutDir = '',
    [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?(-[0-9A-Za-z.-]+)?$')]
    [string] $Version = '0.7.0',
    [string] $FullInstallPrefix = '',
    [string] $WinFspRoot = 'C:\Program Files (x86)\WinFsp',
    [switch] $WithArcfmt,
    [switch] $WithoutArcfmt,
    [switch] $MitOnly,
    [switch] $FullOnly,
    [switch] $ExpectDwarfsSectionReader,
    [string] $DwarfsSectionReaderDll = '',
    [string] $PluginsGplRoot = '',
    [switch] $RequireSigned,
    [switch] $RequireUpdateKeys
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$excludeArcfmt = -not $WithArcfmt.IsPresent -or $WithoutArcfmt.IsPresent
$bundleDwarfsReader = $ExpectDwarfsSectionReader.IsPresent -or (-not [string]::IsNullOrWhiteSpace($DwarfsSectionReaderDll))

function Assert-Condition([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "Wave-1 Windows 打包失败: $Message" }
}

function Get-LowerSha256([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Write-Sha256Sidecar([string]$FilePath) {
    $sha = Get-LowerSha256 $FilePath
    $name = [IO.Path]::GetFileName($FilePath)
    $sidecar = "$FilePath.sha256"
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    [IO.File]::WriteAllText($sidecar, "$sha *$name`n", $utf8)
    return $sha
}

function Compress-DirectoryDeterministic([string]$SourceDir, [string]$ZipPath) {
    if (Test-Path -LiteralPath $ZipPath) {
        Remove-Item -LiteralPath $ZipPath -Force
    }
    $pyScript = @'
import pathlib, sys, zipfile
src = pathlib.Path(sys.argv[1]).resolve()
dst = pathlib.Path(sys.argv[2]).resolve()
dst.parent.mkdir(parents=True, exist_ok=True)
with zipfile.ZipFile(dst, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
    for p in sorted(src.rglob("*")):
        if p.is_file():
            zf.write(p, p.relative_to(src).as_posix())
'@
    $pyScript | python - $SourceDir $ZipPath
    Assert-Condition ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $ZipPath -PathType Leaf)) "生成 ZIP 失败: $ZipPath"
}

function Compress-DirectoryTarXzDeterministic([string]$SourceDir, [string]$TarXzPath) {
    if (Test-Path -LiteralPath $TarXzPath) {
        Remove-Item -LiteralPath $TarXzPath -Force
    }
    $pyScript = @'
import lzma, pathlib, sys, tarfile
src = pathlib.Path(sys.argv[1]).resolve()
dst = pathlib.Path(sys.argv[2]).resolve()
dst.parent.mkdir(parents=True, exist_ok=True)
filters = [
    {"id": lzma.FILTER_X86},
    {"id": lzma.FILTER_LZMA2, "preset": 9 | lzma.PRESET_EXTREME},
]
with lzma.open(dst, "wb", format=lzma.FORMAT_XZ, filters=filters) as xzf:
    with tarfile.open(fileobj=xzf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for p in sorted(src.rglob("*")):
            if p.is_file():
                info = tf.gettarinfo(str(p), arcname=p.relative_to(src).as_posix())
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                info.mtime = 0
                with p.open("rb") as f:
                    tf.addfile(info, f)
'@
    $pyScript | python - $SourceDir $TarXzPath
    Assert-Condition ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $TarXzPath -PathType Leaf)) "生成 TAR.XZ 失败: $TarXzPath"
}

function Find-SevenZipExecutable() {
    $cmd = Get-Command '7z.exe' -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($candidate in @('C:\Program Files\7-Zip\7z.exe', 'C:\Program Files (x86)\7-Zip\7z.exe')) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
    }
    return ''
}

function Compress-Directory7zIfAvailable([string]$SourceDir, [string]$ArchivePath) {
    $sevenZip = Find-SevenZipExecutable
    if ([string]::IsNullOrWhiteSpace($sevenZip)) {
        return $false
    }
    if (Test-Path -LiteralPath $ArchivePath) {
        Remove-Item -LiteralPath $ArchivePath -Force
    }
    Push-Location -LiteralPath $SourceDir
    try {
        & $sevenZip a -t7z -mx=9 -ms=on -mmt=on $ArchivePath '*' | Out-Null
        Assert-Condition ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $ArchivePath -PathType Leaf)) "生成 7Z 失败: $ArchivePath"
    } finally {
        Pop-Location
    }
    return $true
}

$repoRoot = (Resolve-Path -LiteralPath (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))).Path
if ([string]::IsNullOrWhiteSpace($PluginsGplRoot)) {
    $siblingPluginsGpl = Join-Path (Split-Path -Parent $repoRoot) 'plyfs-plugins-gpl'
    if (Test-Path -LiteralPath $siblingPluginsGpl -PathType Container) {
        $PluginsGplRoot = (Resolve-Path -LiteralPath $siblingPluginsGpl).Path
    } else {
        $PluginsGplRoot = $repoRoot
    }
} else {
    $PluginsGplRoot = (Resolve-Path -LiteralPath $PluginsGplRoot).Path
}
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $repoRoot 'build\dist-wave1'
}
$outRoot = [IO.Path]::GetFullPath($OutDir)
New-Item -ItemType Directory -Force -Path $outRoot | Out-Null

if ([string]::IsNullOrWhiteSpace($FullBuildDir)) {
    $FullBuildDir = Join-Path $repoRoot 'build'
}

$baseVersion = ($Version -split '-', 2)[0]
$peVersion = if ($baseVersion -match '^[0-9]+\.[0-9]+\.[0-9]+$') { "$baseVersion.0" } else { $baseVersion }
$mitZipPath = ''
$mitZipSha = ''
$gplZipPath = ''
$gplZipSha = ''

# ==============================================================================
# 1. 纯 MIT 主包（plyfs-windows-x64-mit-<Version>.zip）
# ==============================================================================
if (-not $FullOnly) {
    $mitStage = $null
    $createdMitStage = $false
    if (-not [string]::IsNullOrWhiteSpace($MitInstallPrefix)) {
        Assert-Condition (Test-Path -LiteralPath $MitInstallPrefix -PathType Container) "MitInstallPrefix 不存在: $MitInstallPrefix"
        $mitStage = (Resolve-Path -LiteralPath $MitInstallPrefix).Path
    } elseif (-not [string]::IsNullOrWhiteSpace($MitBuildDir)) {
        Assert-Condition (Test-Path -LiteralPath $MitBuildDir -PathType Container) "MitBuildDir 不存在: $MitBuildDir"
        $mitStage = Join-Path $outRoot 'stage-mit'
        if (Test-Path -LiteralPath $mitStage) {
            Remove-Item -LiteralPath $mitStage -Recurse -Force
        }
        & cmake --install $MitBuildDir --prefix $mitStage
        Assert-Condition ($LASTEXITCODE -eq 0) "cmake --install $MitBuildDir 失败"
        $createdMitStage = $true
    } else {
        throw "请至少提供 -MitBuildDir、-MitInstallPrefix 或 -FullOnly。"
    }

    $probeSource = Join-Path $repoRoot 'tests\fixtures\archive-random\test.squashfs'
    $verifyParams = @{
        Prefix = $mitStage
        ExpectedVersion = $peVersion
        WithoutArcfmt = [bool]$excludeArcfmt
    }
    if (Test-Path -LiteralPath $probeSource -PathType Leaf) {
        $verifyParams['ProbeSource'] = $probeSource
    }
    if ($RequireSigned) {
        $verifyParams['RequireSigned'] = $true
    }
    if ($RequireUpdateKeys) {
        $verifyParams['RequireUpdateKeys'] = $true
    }
    & (Join-Path $repoRoot 'tests\verify_fastfs_install.ps1') @verifyParams
    Assert-Condition ($LASTEXITCODE -eq 0) "verify_fastfs_install.ps1 校验 MIT 安装前缀失败"

    $writeManifestParams = @{
        Prefix = $mitStage
        PackageMode = 'mit-only'
        ProductVersion = $peVersion
    }
    if ($excludeArcfmt) { $writeManifestParams['WithoutArcfmt'] = $true }
    if ($RequireSigned) { $writeManifestParams['RequireSigned'] = $true }
    & (Join-Path $repoRoot 'tools\release\write-fastfs-release-manifest.ps1') @writeManifestParams
    Assert-Condition ($LASTEXITCODE -eq 0) "write-fastfs-release-manifest.ps1 失败"

    $verifyManifestParams = @{ Prefix = $mitStage }
    if ($RequireSigned) { $verifyManifestParams['RequireSigned'] = $true }
    & (Join-Path $repoRoot 'tools\release\verify-fastfs-release-manifest.ps1') @verifyManifestParams
    Assert-Condition ($LASTEXITCODE -eq 0) "verify-fastfs-release-manifest.ps1 失败"

    $mitZipPath = Join-Path $outRoot "plyfs-windows-x64-mit-$Version.zip"
    Compress-DirectoryDeterministic $mitStage $mitZipPath
    $mitZipSha = Write-Sha256Sidecar $mitZipPath
    Write-Host "PASS: Wave-1 MIT ZIP = $mitZipPath ($mitZipSha)"

    $mit7zPath = Join-Path $outRoot "plyfs-windows-x64-mit-$Version.7z"
    if (Compress-Directory7zIfAvailable $mitStage $mit7zPath) {
        $mit7zSha = Write-Sha256Sidecar $mit7zPath
        Write-Host "PASS: Wave-1 MIT 7Z  = $mit7zPath ($mit7zSha)"
    }

    if ($createdMitStage -and (Test-Path -LiteralPath $mitStage)) {
        Remove-Item -LiteralPath $mitStage -Recurse -Force
    }

    if ($MitOnly) {
        exit 0
    }
}

# ==============================================================================
# 2. Copyleft 插件合集包（plyfs-plugins-gpl-windows-x64-<Version>.zip）
# ==============================================================================
Assert-Condition (Test-Path -LiteralPath $FullBuildDir -PathType Container) "FullBuildDir 不存在: $FullBuildDir"
$gplStage = Join-Path $outRoot 'stage-gpl'
if (Test-Path -LiteralPath $gplStage) {
    Remove-Item -LiteralPath $gplStage -Recurse -Force
}
$gplPluginsDir = Join-Path $gplStage 'plugins'
$gplLicDir = Join-Path $gplStage 'licenses'
New-Item -ItemType Directory -Force -Path $gplPluginsDir, $gplLicDir | Out-Null

$gplSpecs = @(
    @{
        Dll = 'winfsp-frontend.dll'
        Spdx = 'GPL-3.0-only WITH WinFsp-FLOSS-exception OR Commercial'
        ExternalPrereq = 'WinFsp v2.0+ runtime driver/DLL (not bundled)'
        Licenses = @(
            @{ Name = 'winfsp-NOTICE.txt'; Candidates = @((Join-Path $PluginsGplRoot 'third_party\licenses\winfsp-NOTICE.txt'), (Join-Path $repoRoot 'third_party\licenses\winfsp-NOTICE.txt')) },
            @{ Name = 'winfsp-License.txt'; Candidates = @((Join-Path $WinFspRoot 'License.txt')) }
        )
    },
    @{
        Dll = 'dokany-frontend.dll'
        Spdx = 'LGPL-3.0-or-later'
        ExternalPrereq = 'Dokany 2.x driver and dokan2.dll (not bundled; user-replaceable LGPL)'
        Licenses = @(
            @{ Name = 'dokany-NOTICE.txt'; Candidates = @((Join-Path $PluginsGplRoot 'third_party\licenses\dokany-NOTICE.txt'), (Join-Path $repoRoot 'third_party\licenses\dokany-NOTICE.txt')) },
            @{ Name = 'dokany-LGPL-3.0.txt'; Candidates = @((Join-Path $PluginsGplRoot 'third_party\licenses\dokany-LGPL-3.0.txt'), (Join-Path $repoRoot 'third_party\licenses\dokany-LGPL-3.0.txt')) }
        )
    },
    @{
        Dll = 'dwarfs-backend.dll'
        Spdx = 'MIT bridge + GPL-3.0-or-later dwarfs.dll'
        ExternalPrereq = $(if ($bundleDwarfsReader) { 'Bundled bin/dwarfs.dll (static MSVC x64 reader; zero third-party runtime DLLs)' } else { 'dwarfs.dll built from upstream dwarfs / libdwarfs (not bundled)' })
        Licenses = @(
            @{ Name = 'dwarfs-NOTICE.txt'; Candidates = @((Join-Path $PluginsGplRoot 'third_party\licenses\dwarfs-NOTICE.txt'), (Join-Path $repoRoot 'third_party\licenses\dwarfs-NOTICE.txt')) }
        )
    },
    @{
        Dll = 'ntfs-backend.dll'
        Spdx = 'GPL-2.0-or-later'
        ExternalPrereq = 'None (wraps static ntfs-3g 2022.10.3 inside isolated plugin DLL)'
        Licenses = @(
            @{ Name = 'ntfs3g-GPL-2.0.txt'; Candidates = @((Join-Path $PluginsGplRoot 'third_party\licenses\ntfs3g-GPL-2.0.txt'), (Join-Path $repoRoot 'third_party\licenses\ntfs3g-GPL-2.0.txt')) }
        )
    },
    @{
        Dll = 'fuse2fs-backend.dll'
        Spdx = 'GPL-2.0-or-later'
        ExternalPrereq = 'None (wraps static e2fsprogs fuse2fs v1.47.4 inside isolated plugin DLL)'
        Licenses = @(
            @{ Name = 'e2fsprogs-NOTICE.txt'; Candidates = @((Join-Path $PluginsGplRoot 'third_party\licenses\e2fsprogs-NOTICE.txt'), (Join-Path $repoRoot 'third_party\licenses\e2fsprogs-NOTICE.txt')) }
        )
    }
)

Copy-Item -LiteralPath (Join-Path $repoRoot 'LICENSE') -Destination (Join-Path $gplStage 'LICENSE') -Force

$bundledPlugins = New-Object System.Collections.ArrayList
foreach ($spec in $gplSpecs) {
    $candidates = @(
        (Join-Path (Join-Path $FullBuildDir 'plugins') $spec.Dll),
        (Join-Path $FullBuildDir $spec.Dll)
    )
    $srcDll = $candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    if ($null -eq $srcDll) {
        continue
    }
    $dstDll = Join-Path $gplPluginsDir $spec.Dll
    Copy-Item -LiteralPath $srcDll -Destination $dstDll -Force
    $item = Get-Item -LiteralPath $dstDll -Force

    $copiedLicNames = New-Object System.Collections.ArrayList
    foreach ($lic in $spec.Licenses) {
        $licSrc = $lic.Candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
        if ($null -ne $licSrc) {
            Copy-Item -LiteralPath $licSrc -Destination (Join-Path $gplLicDir $lic.Name) -Force
            [void]$copiedLicNames.Add("licenses/$($lic.Name)")
        }
    }

    [void]$bundledPlugins.Add([ordered]@{
        dll = $spec.Dll
        rel_path = "plugins/$($spec.Dll)"
        spdx = $spec.Spdx
        size = [int64]$item.Length
        sha256 = (Get-LowerSha256 $dstDll)
        requires_external_runtime = $spec.ExternalPrereq
        licenses = @($copiedLicNames)
    })
}

Assert-Condition ($bundledPlugins.Count -ge 1) "FullBuildDir 中未发现任何 copyleft 可选插件 DLL: $FullBuildDir"

$bundledReaderInfo = $null
if ($bundleDwarfsReader) {
    $readerCandidates = @()
    if (-not [string]::IsNullOrWhiteSpace($DwarfsSectionReaderDll)) {
        $readerCandidates += $DwarfsSectionReaderDll
    }
    if (-not [string]::IsNullOrWhiteSpace($FullInstallPrefix)) {
        $readerCandidates += (Join-Path $FullInstallPrefix 'bin\dwarfs.dll')
    }
    $readerSrc = $readerCandidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    Assert-Condition ($null -ne $readerSrc) '启用 ExpectDwarfsSectionReader 但未找到 dwarfs.dll'
    $gplBinDir = Join-Path $gplStage 'bin'
    New-Item -ItemType Directory -Path $gplBinDir -Force | Out-Null
    $gplReaderDst = Join-Path $gplBinDir 'dwarfs.dll'
    Copy-Item -LiteralPath $readerSrc -Destination $gplReaderDst -Force
    $readerItem = Get-Item -LiteralPath $gplReaderDst -Force
    $gplLicSrc = @(
        (Join-Path $PluginsGplRoot 'third_party\licenses\dwarfs-GPL-3.0.txt'),
        (Join-Path $repoRoot 'third_party\licenses\dwarfs-GPL-3.0.txt')
    ) | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    Assert-Condition ($null -ne $gplLicSrc) "缺少 DwarFS GPL-3.0 许可文本 (PluginsGplRoot=$PluginsGplRoot, repoRoot=$repoRoot)"
    Copy-Item -LiteralPath $gplLicSrc -Destination (Join-Path $gplLicDir 'dwarfs-GPL-3.0.txt') -Force
    $bundledReaderInfo = [ordered]@{
        dll = 'dwarfs.dll'
        rel_path = 'bin/dwarfs.dll'
        spdx = 'GPL-3.0-or-later'
        size = [int64]$readerItem.Length
        sha256 = (Get-LowerSha256 $gplReaderDst)
        upstream_source = 'https://github.com/mhx/dwarfs (v0.15.6, commit a566e54d37c323d725fa16574f74218eccf7fa4d)'
        licenses = @('licenses/dwarfs-NOTICE.txt', 'licenses/dwarfs-GPL-3.0.txt')
    }
}

$readmeLines = @(
    "plyfs-plugins-gpl (Windows x64 Copyleft Optional Plugin Pack v$Version)"
    "========================================================================"
    ""
    "This archive distributes optional GPL / LGPL frontend and backend plugins"
    "kept physically separated from the core MIT package."
    ""
    "Installation:"
    "  - Recommended: Download plyfs-windows-x64-full-gpl-$Version.zip (complete GPL-enabled runtime + matching plugins.manifest), or check the GPL plugins option in plyfs-setup-$Version-x64.exe."
    "  - Note: Pure-MIT plyfs.exe enforces compile-time license policy and refuses copyleft DLLs copied manually into a pure-MIT install."
    "  - External host prerequisites for these plugins:"
)
foreach ($p in $bundledPlugins) {
    $readmeLines += "     - $($p.dll) [$($p.spdx)] -> $($p.requires_external_runtime)"
}
$readmeLines += @(
    ""
    "License texts are located under licenses\. Review upstream obligations before redistribution."
)
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[IO.File]::WriteAllText((Join-Path $gplStage 'README.txt'), (($readmeLines -join "`n") + "`n"), $utf8NoBom)

$gplManifestObj = [ordered]@{
    schema = 'fastfs-gpl-plugin-pack-v1'
    product_version = $peVersion
    plugins = @($bundledPlugins)
}
if ($null -ne $bundledReaderInfo) {
    $gplManifestObj['section_reader'] = $bundledReaderInfo
}
[IO.File]::WriteAllText(
    (Join-Path $gplStage 'gpl-plugins-manifest.json'),
    (($gplManifestObj | ConvertTo-Json -Depth 6) + "`n"),
    $utf8NoBom
)

$gplZipPath = Join-Path $outRoot "plyfs-plugins-gpl-windows-x64-$Version.zip"
Compress-DirectoryDeterministic $gplStage $gplZipPath
$gplZipSha = Write-Sha256Sidecar $gplZipPath
$gpl7zPath = Join-Path $outRoot "plyfs-plugins-gpl-windows-x64-$Version.7z"
$gpl7zSha = ''
if (Compress-Directory7zIfAvailable $gplStage $gpl7zPath) {
    $gpl7zSha = Write-Sha256Sidecar $gpl7zPath
}
Remove-Item -LiteralPath $gplStage -Recurse -Force

if (-not [string]::IsNullOrWhiteSpace($mitZipPath)) {
    Write-Host "PASS: Wave-1 MIT ZIP = $mitZipPath ($mitZipSha)"
}
Write-Host "PASS: Wave-1 GPL ZIP = $gplZipPath ($gplZipSha, plugins=$($bundledPlugins.Count))"
if (-not [string]::IsNullOrWhiteSpace($gpl7zSha)) {
    Write-Host "PASS: Wave-1 GPL 7Z  = $gpl7zPath ($gpl7zSha, plugins=$($bundledPlugins.Count))"
}

if (-not [string]::IsNullOrWhiteSpace($FullInstallPrefix)) {
    Assert-Condition (Test-Path -LiteralPath $FullInstallPrefix -PathType Container) "FullInstallPrefix 不存在: $FullInstallPrefix"
    $fullStage = (Resolve-Path -LiteralPath $FullInstallPrefix).Path
    $fullVerifyParams = @{
        Prefix = $fullStage
        ExpectedVersion = $peVersion
        ExpectWinFsp = $true
        ExpectDokan = $true
        ExpectDwarfs = $true
        ExpectNtfs3g = $true
        ExpectFuse2fs = $true
    }
    if ($bundleDwarfsReader) { $fullVerifyParams['ExpectDwarfsSectionReader'] = $true }
    if ($excludeArcfmt) { $fullVerifyParams['WithoutArcfmt'] = $true }
    if ($RequireSigned) { $fullVerifyParams['RequireSigned'] = $true }
    if ($RequireUpdateKeys) { $fullVerifyParams['RequireUpdateKeys'] = $true }
    & (Join-Path $repoRoot 'tests\verify_fastfs_install.ps1') @fullVerifyParams
    Assert-Condition ($LASTEXITCODE -eq 0) "verify_fastfs_install.ps1 校验 Full 安装前缀失败"

    $fullWriteParams = @{
        Prefix = $fullStage
        PackageMode = 'full'
        ProductVersion = $peVersion
    }
    if ($bundleDwarfsReader) { $fullWriteParams['ExpectDwarfsSectionReader'] = $true }
    if ($excludeArcfmt) { $fullWriteParams['WithoutArcfmt'] = $true }
    if ($RequireSigned) { $fullWriteParams['RequireSigned'] = $true }
    & (Join-Path $repoRoot 'tools\release\write-fastfs-release-manifest.ps1') @fullWriteParams
    Assert-Condition ($LASTEXITCODE -eq 0) "Full write-fastfs-release-manifest.ps1 失败"

    $fullVerifyManifestParams = @{ Prefix = $fullStage }
    if ($RequireSigned) { $fullVerifyManifestParams['RequireSigned'] = $true }
    & (Join-Path $repoRoot 'tools\release\verify-fastfs-release-manifest.ps1') @fullVerifyManifestParams
    Assert-Condition ($LASTEXITCODE -eq 0) "Full verify-fastfs-release-manifest.ps1 失败"

    $fullZipPath = Join-Path $outRoot "plyfs-windows-x64-full-gpl-$Version.zip"
    Compress-DirectoryDeterministic $fullStage $fullZipPath
    $fullZipSha = Write-Sha256Sidecar $fullZipPath
    Write-Host "PASS: Wave-1 Full-GPL ZIP    = $fullZipPath ($fullZipSha)"

    $fullTarXzPath = Join-Path $outRoot "plyfs-windows-x64-full-gpl-$Version.tar.xz"
    Compress-DirectoryTarXzDeterministic $fullStage $fullTarXzPath
    $fullTarXzSha = Write-Sha256Sidecar $fullTarXzPath
    Write-Host "PASS: Wave-1 Full-GPL TAR.XZ = $fullTarXzPath ($fullTarXzSha)"

    $full7zPath = Join-Path $outRoot "plyfs-windows-x64-full-gpl-$Version.7z"
    if (Compress-Directory7zIfAvailable $fullStage $full7zPath) {
        $full7zSha = Write-Sha256Sidecar $full7zPath
        Write-Host "PASS: Wave-1 Full-GPL 7Z     = $full7zPath ($full7zSha)"
    }
}
