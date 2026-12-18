<#
.SYNOPSIS
    Configure current PowerShell session for zero-modification builds of upstream
    Linux FUSE3/FUSE2 projects against PlyFS (`plyfs-sdk`).

.DESCRIPTION
    Exports PKG_CONFIG_PATH, CMAKE_PREFIX_PATH, and PATH (for runtime DLLs and
    MSYS2 MinGW64 tools) from either an installed PlyFS SDK prefix or a local
    build directory (`cmake --install build --prefix <prefix>`).

.EXAMPLE
    . .\tools\plyfs-fuse-env.ps1 -Prefix C:\DevTools\plyfs-sdk
    pkg-config --cflags --libs fuse3
    gcc -std=c99 hello.c $(pkg-config --cflags --libs fuse3).Split() -o hello.exe
#>
param(
    [string]$Prefix = "",
    [string]$MinGwBin = "C:\DevTools\Tools\msys64\mingw64\bin",
    [switch]$StageFromBuild
)

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

if ($StageFromBuild) {
    $buildDir = Join-Path $repoRoot "build"
    if ([string]::IsNullOrWhiteSpace($Prefix)) {
        $Prefix = Join-Path $buildDir "sdk-stage"
    }
    New-Item -ItemType Directory -Force -Path `
        (Join-Path $Prefix "bin"), `
        (Join-Path $Prefix "bin\plugins"), `
        (Join-Path $Prefix "lib\pkgconfig"), `
        (Join-Path $Prefix "include\plyfs_fuse3"), `
        (Join-Path $Prefix "include\plyfs_linux_compat"), `
        (Join-Path $Prefix "include\vfsbridge"), `
        (Join-Path $Prefix "include\plyfs") | Out-Null

    foreach ($dll in @("plyfs-sdk.dll", "plyfs.dll", "plyfs-overlay.dll")) {
        $src = Join-Path $buildDir $dll
        if (Test-Path $src) { Copy-Item $src (Join-Path $Prefix "bin\") -Force }
    }
    $pluginsDir = Join-Path $buildDir "plugins"
    if (Test-Path $pluginsDir) {
        Copy-Item (Join-Path $pluginsDir "*") (Join-Path $Prefix "bin\plugins\") -Recurse -Force
    }
    foreach ($imp in @("libplyfs-sdk.dll.a", "libplyfs.dll.a")) {
        $src = Join-Path $buildDir $imp
        if (Test-Path $src) { Copy-Item $src (Join-Path $Prefix "lib\") -Force }
    }
    foreach ($pcFile in @("fuse3.pc", "fuse.pc")) {
        $src = Join-Path $buildDir $pcFile
        if (Test-Path $src) { Copy-Item $src (Join-Path $Prefix "lib\pkgconfig\") -Force }
    }
    Copy-Item (Join-Path $repoRoot "include\plyfs_fuse3\*") (Join-Path $Prefix "include\plyfs_fuse3\") -Recurse -Force
    if (Test-Path (Join-Path $repoRoot "include\plyfs_linux_compat")) {
        Copy-Item (Join-Path $repoRoot "include\plyfs_linux_compat\*") (Join-Path $Prefix "include\plyfs_linux_compat\") -Recurse -Force
    }
    foreach ($hdr in @("plyfs_vfs_c.h", "fuse_compat.h", "plyfs_c.h")) {
        $src = Join-Path $repoRoot "src\vfsbridge\$hdr"
        Copy-Item $src (Join-Path $Prefix "include\vfsbridge\") -Force
        Copy-Item $src (Join-Path $Prefix "include\plyfs\") -Force
    }
}

if ([string]::IsNullOrWhiteSpace($Prefix)) {
    $defaultStage = Join-Path $repoRoot "build\sdk-stage"
    if (Test-Path (Join-Path $defaultStage "lib\pkgconfig\fuse3.pc")) {
        $Prefix = $defaultStage
    } else {
        $Prefix = Join-Path $repoRoot "build"
    }
}

$Prefix = (Resolve-Path $Prefix -ErrorAction Stop).Path
$pkgDir = Join-Path $Prefix "lib\pkgconfig"
if (-not (Test-Path (Join-Path $pkgDir "fuse3.pc"))) {
    if (Test-Path (Join-Path $Prefix "fuse3.pc")) {
        $pkgDir = $Prefix
    } else {
        Write-Warning "fuse3.pc not found under '$Prefix'. Run: cmake --install build --prefix `"$repoRoot\build\sdk-stage`" --component Unspecified"
    }
}

$pkgDirUnix = $pkgDir -replace '\\', '/'
if ([string]::IsNullOrWhiteSpace($env:PKG_CONFIG_PATH)) {
    $env:PKG_CONFIG_PATH = $pkgDirUnix
} elseif ($env:PKG_CONFIG_PATH -notlike "*$pkgDirUnix*") {
    $env:PKG_CONFIG_PATH = "$pkgDirUnix;$env:PKG_CONFIG_PATH"
}

$prefixUnix = $Prefix -replace '\\', '/'
if ([string]::IsNullOrWhiteSpace($env:CMAKE_PREFIX_PATH)) {
    $env:CMAKE_PREFIX_PATH = $prefixUnix
} elseif ($env:CMAKE_PREFIX_PATH -notlike "*$prefixUnix*") {
    $env:CMAKE_PREFIX_PATH = "$prefixUnix;$env:CMAKE_PREFIX_PATH"
}

$binCandidates = @(
    (Join-Path $Prefix "bin"),
    $Prefix
)
if (Test-Path $MinGwBin) {
    $binCandidates += $MinGwBin
}
foreach ($d in $binCandidates) {
    if ((Test-Path $d) -and ($env:PATH -notlike "*$d*")) {
        $env:PATH = "$d;$env:PATH"
    }
}

Write-Host "[plyfs-fuse-env] Prefix          = $Prefix"
Write-Host "[plyfs-fuse-env] PKG_CONFIG_PATH = $env:PKG_CONFIG_PATH"
Write-Host "[plyfs-fuse-env] CMAKE_PREFIX    = $env:CMAKE_PREFIX_PATH"
$pc = Get-Command pkg-config -ErrorAction SilentlyContinue
if ($pc) {
    $ver = & pkg-config --modversion fuse3 2>$null
    if ($LASTEXITCODE -eq 0) {
        Write-Host "[plyfs-fuse-env] pkg-config fuse3 = $ver"
        Write-Host "[plyfs-fuse-env] fuse3 cflags     = $(& pkg-config --cflags fuse3)"
        Write-Host "[plyfs-fuse-env] fuse3 libs       = $(& pkg-config --libs fuse3)"
    }
}
