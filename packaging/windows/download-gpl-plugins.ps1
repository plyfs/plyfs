[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $InstallDir,
    [string] $Version = '0.1.2',
    [string] $RepoOwner = 'plyfs',
    [string] $RepoName = 'plyfs',
    [switch] $Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $Force) {
    $existingPlugin = Join-Path $InstallDir 'bin\plugins\winfsp-frontend.dll'
    $manifestPath = Join-Path $InstallDir 'release-manifest.json'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        $manifestPath = Join-Path $InstallDir 'RELEASE-MANIFEST.json'
    }
    if ((Test-Path -LiteralPath $existingPlugin -PathType Leaf) -and
        (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        $raw = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
        if ($raw -and ($raw -match [regex]::Escape($Version)) -and ($raw -match 'full-gpl|winfsp-frontend')) {
            Write-Host "Optional GPL/LGPL plugins for v$Version are already installed in $InstallDir; skipping download (pass -Force to re-download)."
            exit 0
        }
    }
}

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
Add-Type -AssemblyName System.IO.Compression.FileSystem

function Expand-TarXzWithBundledLibLzma {
    param(
        [Parameter(Mandatory = $true)][string] $LibLzmaDll,
        [Parameter(Mandatory = $true)][string] $XzFilePath,
        [Parameter(Mandatory = $true)][string] $DestDir
    )
    if (-not (Test-Path -LiteralPath $LibLzmaDll -PathType Leaf)) {
        throw "Bundled liblzma-5.dll not found: $LibLzmaDll"
    }
    $sysTar = Join-Path ([Environment]::GetFolderPath('System')) 'tar.exe'
    if (-not (Test-Path -LiteralPath $sysTar -PathType Leaf)) {
        throw "Windows built-in tar.exe not found: $sysTar"
    }
    if (-not ('PlyFsLzmaDecoder' -as [type])) {
        $csCode = @'
using System;
using System.IO;
using System.Runtime.InteropServices;

public static class PlyFsLzmaDecoder {
    private const uint LOAD_WITH_ALTERED_SEARCH_PATH = 0x00000008;
    private const uint LZMA_CONCATENATED = 0x08;
    private const uint LZMA_RUN = 0;
    private const uint LZMA_FINISH = 3;
    private const uint LZMA_OK = 0;
    private const uint LZMA_STREAM_END = 1;

    [StructLayout(LayoutKind.Sequential)]
    private struct LzmaStream {
        public IntPtr next_in;
        public UIntPtr avail_in;
        public ulong total_in;
        public IntPtr next_out;
        public UIntPtr avail_out;
        public ulong total_out;
        public IntPtr allocator;
        public IntPtr internal_state;
        public IntPtr reserved_ptr1;
        public IntPtr reserved_ptr2;
        public IntPtr reserved_ptr3;
        public IntPtr reserved_ptr4;
        public ulong seek_pos;
        public ulong reserved_int2;
        public UIntPtr reserved_int3;
        public UIntPtr reserved_int4;
        public uint reserved_enum1;
        public uint reserved_enum2;
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate uint LzmaStreamDecoderFn(ref LzmaStream strm, ulong memlimit, uint flags);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate uint LzmaCodeFn(ref LzmaStream strm, uint action);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void LzmaEndFn(ref LzmaStream strm);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr LoadLibraryExW(string lpLibFileName, IntPtr hFile, uint dwFlags);

    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FreeLibrary(IntPtr hModule);

    public static void DecompressFile(string dllPath, string srcXzPath, string dstRawPath) {
        IntPtr hMod = LoadLibraryExW(dllPath, IntPtr.Zero, LOAD_WITH_ALTERED_SEARCH_PATH);
        if (hMod == IntPtr.Zero) {
            throw new InvalidOperationException("LoadLibraryExW failed for " + dllPath + " (err=" + Marshal.GetLastWin32Error() + ")");
        }
        try {
            IntPtr pDec = GetProcAddress(hMod, "lzma_stream_decoder");
            IntPtr pCode = GetProcAddress(hMod, "lzma_code");
            IntPtr pEnd = GetProcAddress(hMod, "lzma_end");
            if (pDec == IntPtr.Zero || pCode == IntPtr.Zero || pEnd == IntPtr.Zero) {
                throw new InvalidOperationException("Required liblzma exports not found in " + dllPath);
            }
            var streamDecoder = (LzmaStreamDecoderFn)Marshal.GetDelegateForFunctionPointer(pDec, typeof(LzmaStreamDecoderFn));
            var lzmaCode = (LzmaCodeFn)Marshal.GetDelegateForFunctionPointer(pCode, typeof(LzmaCodeFn));
            var lzmaEnd = (LzmaEndFn)Marshal.GetDelegateForFunctionPointer(pEnd, typeof(LzmaEndFn));

            LzmaStream strm = new LzmaStream();
            uint ret = streamDecoder(ref strm, ulong.MaxValue, LZMA_CONCATENATED);
            if (ret != LZMA_OK) {
                throw new InvalidOperationException("lzma_stream_decoder failed (ret=" + ret + ")");
            }
            byte[] inBuf = new byte[131072];
            byte[] outBuf = new byte[262144];
            GCHandle inPin = GCHandle.Alloc(inBuf, GCHandleType.Pinned);
            GCHandle outPin = GCHandle.Alloc(outBuf, GCHandleType.Pinned);
            try {
                using (FileStream fin = File.OpenRead(srcXzPath))
                using (FileStream fout = File.Create(dstRawPath)) {
                    uint action = LZMA_RUN;
                    for (;;) {
                        if (strm.avail_in == UIntPtr.Zero && action == LZMA_RUN) {
                            int n = fin.Read(inBuf, 0, inBuf.Length);
                            if (n == 0) {
                                action = LZMA_FINISH;
                            } else {
                                strm.next_in = inPin.AddrOfPinnedObject();
                                strm.avail_in = (UIntPtr)n;
                            }
                        }
                        strm.next_out = outPin.AddrOfPinnedObject();
                        strm.avail_out = (UIntPtr)outBuf.Length;
                        ret = lzmaCode(ref strm, action);
                        int produced = outBuf.Length - (int)strm.avail_out.ToUInt64();
                        if (produced > 0) {
                            fout.Write(outBuf, 0, produced);
                        }
                        if (ret == LZMA_STREAM_END) {
                            break;
                        }
                        if (ret != LZMA_OK) {
                            throw new InvalidOperationException("lzma_code failed (ret=" + ret + ")");
                        }
                    }
                }
            } finally {
                inPin.Free();
                outPin.Free();
                lzmaEnd(ref strm);
            }
        } finally {
            FreeLibrary(hMod);
        }
    }
}
'@
        Add-Type -TypeDefinition $csCode -Language CSharp
    }
    $tarPath = "$XzFilePath.tar"
    try {
        [PlyFsLzmaDecoder]::DecompressFile($LibLzmaDll, $XzFilePath, $tarPath)
        New-Item -ItemType Directory -Force -Path $DestDir | Out-Null
        & $sysTar -xf $tarPath -C $DestDir
        if ($LASTEXITCODE -ne 0) {
            throw "Windows tar.exe extraction failed (exit=$LASTEXITCODE)"
        }
    } finally {
        if (Test-Path -LiteralPath $tarPath) {
            Remove-Item -LiteralPath $tarPath -Force -ErrorAction SilentlyContinue
        }
    }
}

function Download-AndVerifyAsset {
    param(
        [Parameter(Mandatory = $true)][string] $BaseUrl,
        [Parameter(Mandatory = $true)][string] $AssetName,
        [Parameter(Mandatory = $true)][string] $TempWorkDir
    )
    $assetPath = Join-Path $TempWorkDir $AssetName
    $shaPath = "$assetPath.sha256"
    Write-Host "Downloading optional Full GPL/LGPL plugin bundle ($AssetName) ..."
    Invoke-WebRequest -Uri "$BaseUrl/$AssetName" -OutFile $assetPath -UseBasicParsing -TimeoutSec 180
    Invoke-WebRequest -Uri "$BaseUrl/$AssetName.sha256" -OutFile $shaPath -UseBasicParsing -TimeoutSec 60

    $expectedHex = ((Get-Content -LiteralPath $shaPath -Raw -Encoding UTF8).Trim() -split '\s+')[0].ToLowerInvariant()
    $actualHex = (Get-FileHash -LiteralPath $assetPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($expectedHex -notmatch '^[0-9a-f]{64}$' -or $actualHex -ne $expectedHex) {
        throw "SHA-256 verification failed for $AssetName (expected=$expectedHex, actual=$actualHex)"
    }
    return @{ Path = $assetPath; Sha256 = $actualHex; Name = $AssetName }
}

$tempWork = Join-Path ([IO.Path]::GetTempPath()) ("plyfs-gpl-dl-" + [Guid]::NewGuid().ToString('N').Substring(0, 10))
New-Item -ItemType Directory -Force -Path $tempWork | Out-Null

try {
    # Pure-MIT plyfs.exe enforces UNIONFS_PACKAGE_MIT_ONLY at compile time;
    # opting into copyleft plugins upgrades bin\ + plugins\ + plugins.manifest
    # cleanly from the matching full-gpl release bundle (SHA-256 verified).
    # Prefer solid .tar.xz (~50% smaller, decompressed via bundled bin\liblzma-5.dll + Windows tar.exe),
    # with seamless fallback to .zip if .tar.xz is unavailable or extraction fails.
    $baseUrl = "https://github.com/$RepoOwner/$RepoName/releases/download/v$Version"
    $extractDir = Join-Path $tempWork 'extract'
    $actualHex = ''
    $libLzmaDll = Join-Path $InstallDir 'bin\liblzma-5.dll'
    $extractedOk = $false

    if (Test-Path -LiteralPath $libLzmaDll -PathType Leaf) {
        try {
            $tarXzName = "plyfs-windows-x64-full-gpl-$Version.tar.xz"
            $dl = Download-AndVerifyAsset -BaseUrl $baseUrl -AssetName $tarXzName -TempWorkDir $tempWork
            Expand-TarXzWithBundledLibLzma -LibLzmaDll $libLzmaDll -XzFilePath $dl.Path -DestDir $extractDir
            $actualHex = $dl.Sha256
            $extractedOk = $true
        } catch {
            Write-Host "Compact .tar.xz bundle unavailable or extraction failed ($($_.Exception.Message)); falling back to .zip ..."
            if (Test-Path -LiteralPath $extractDir) {
                Remove-Item -LiteralPath $extractDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }

    if (-not $extractedOk) {
        $zipName = "plyfs-windows-x64-full-gpl-$Version.zip"
        $dl = Download-AndVerifyAsset -BaseUrl $baseUrl -AssetName $zipName -TempWorkDir $tempWork
        [System.IO.Compression.ZipFile]::ExtractToDirectory($dl.Path, $extractDir)
        $actualHex = $dl.Sha256
    }

    $srcBin = Join-Path $extractDir 'bin'
    if (-not (Test-Path -LiteralPath $srcBin -PathType Container)) {
        $subDirs = @(Get-ChildItem -LiteralPath $extractDir -Directory)
        if ($subDirs.Count -eq 1 -and (Test-Path -LiteralPath (Join-Path $subDirs[0].FullName 'bin') -PathType Container)) {
            $extractDir = $subDirs[0].FullName
            $srcBin = Join-Path $extractDir 'bin'
        } else {
            throw "Unexpected archive layout in $zipName (missing bin\)"
        }
    }

    $wasRunning = $false
    $svc = Get-Service -Name 'PlyFS' -ErrorAction SilentlyContinue
    if ($null -ne $svc -and $svc.Status -ne 'Stopped') {
        $wasRunning = $true
        Write-Host "Stopping running PlyFS service before upgrading bin\ ..."
        Stop-Service -Name 'PlyFS' -Force -ErrorAction SilentlyContinue
        $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
    }

    try {
        Copy-Item -Path (Join-Path $srcBin '*') -Destination (Join-Path $InstallDir 'bin') -Recurse -Force

        $commonFiles = [Environment]::GetFolderPath('CommonProgramFiles')
        $stagedSvcDir = Join-Path $commonFiles 'PlyFS\service'
        if (Test-Path -LiteralPath (Join-Path $stagedSvcDir 'plyfs-service.exe') -PathType Leaf) {
            Write-Host "Syncing updated minimal service closure to $stagedSvcDir ..."
            & robocopy (Join-Path $InstallDir 'bin') $stagedSvcDir /MIR /XF plyfs.exe plyfs-manager.exe plyfs-control-sdk.dll plyfs-shell-command.dll plyfs-shell-open.exe plyfs-shell-register.exe /R:2 /W:1 /NFL /NDL /NJH /NJS /NP | Out-Null
            if ($LASTEXITCODE -gt 7) {
                throw "robocopy to $stagedSvcDir failed (exit=$LASTEXITCODE)"
            }
        }

        $srcLic = Join-Path $extractDir 'licenses'
        if (Test-Path -LiteralPath $srcLic -PathType Container) {
            $dstLic = Join-Path $InstallDir 'licenses'
            New-Item -ItemType Directory -Force -Path $dstLic | Out-Null
            Copy-Item -Path (Join-Path $srcLic '*') -Destination $dstLic -Recurse -Force
        }
        foreach ($notice in @('THIRD_PARTY_NOTICES.txt', 'release-manifest.json', 'release-manifest.json.sha256', 'RELEASE-MANIFEST.json', 'RELEASE-MANIFEST.json.sha256')) {
            $srcNotice = Join-Path $extractDir $notice
            if (Test-Path -LiteralPath $srcNotice -PathType Leaf) {
                Copy-Item -LiteralPath $srcNotice -Destination (Join-Path $InstallDir $notice) -Force
            }
        }
    } finally {
        if ($wasRunning) {
            Start-Service -Name 'PlyFS' -ErrorAction SilentlyContinue
        }
    }

    Write-Host "Installed optional GPL/LGPL plugins & updated plugins.manifest into $InstallDir (verified SHA-256: $actualHex)"
} catch {
    Write-Warning "Failed to install optional GPL/LGPL bundle (MIT core remains installed): $($_.Exception.Message)"
    exit 0
} finally {
    if (Test-Path -LiteralPath $tempWork) {
        Remove-Item -LiteralPath $tempWork -Recurse -Force -ErrorAction SilentlyContinue
    }
}
