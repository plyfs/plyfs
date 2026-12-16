[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $InstallDir,
    [string] $Version = '0.5.0-r1',
    [string] $RepoOwner = 'plyfs',
    [string] $RepoName = 'plyfs',
    [string] $MirrorPrefix = '',
    [switch] $NoMirror,
    [string] $LocalArchivePath = '',
    [string] $ExpectedSha256 = '',
    [string] $MirrorsJsonUrl = '',
    [switch] $Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

if (-not $Force -and [string]::IsNullOrWhiteSpace($LocalArchivePath)) {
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

function Normalize-MirrorPrefix([string]$Prefix) {
    if ([string]::IsNullOrWhiteSpace($Prefix)) { return '' }
    $p = $Prefix.Trim()
    if ($p -notmatch '^https://[^\s"''<>]{3,120}$') { return '' }
    if (-not $p.EndsWith('/')) { $p += '/' }
    return $p
}

function Get-DynamicMirrorPrefixes([string]$JsonUrl) {
    $result = @()
    if ([string]::IsNullOrWhiteSpace($JsonUrl)) { return $result }
    try {
        $req = [Net.HttpWebRequest]::Create($JsonUrl)
        $req.Method = 'GET'
        $req.Timeout = 2500
        $req.ReadWriteTimeout = 2500
        $req.UserAgent = 'PlyFS-Setup/0.5.0'
        $resp = $req.GetResponse()
        try {
            $reader = New-Object System.IO.StreamReader($resp.GetResponseStream(), [Text.Encoding]::UTF8)
            $raw = $reader.ReadToEnd()
            $reader.Close()
        } finally {
            $resp.Close()
        }
        $parsed = $raw | ConvertFrom-Json
        if ($null -ne $parsed -and $null -ne $parsed.github_mirrors) {
            foreach ($item in $parsed.github_mirrors) {
                $norm = Normalize-MirrorPrefix ([string]$item)
                if ($norm -and ($result -notcontains $norm)) {
                    $result += $norm
                    if ($result.Count -ge 6) { break }
                }
            }
        }
    } catch {
        # Dynamic mirror config is strictly optional.
    }
    return $result
}

function Get-CandidatePrefixes {
    param(
        [string] $CustomPrefix,
        [bool] $DisableMirror,
        [string] $ConfigUrl
    )
    $list = New-Object System.Collections.Generic.List[string]
    $addUnique = {
        param([string]$Val)
        if (-not $list.Contains($Val)) { $list.Add($Val) }
    }

    if ($DisableMirror) {
        & $addUnique ''
        return $list.ToArray()
    }

    $userMirror = Normalize-MirrorPrefix $CustomPrefix
    if ($userMirror) { & $addUnique $userMirror }

    $uiName = ''
    try { $uiName = [Globalization.CultureInfo]::CurrentUICulture.Name } catch {}
    $preferMirrorFirst = ($uiName -like 'zh-CN*' -or $uiName -like 'zh-Hans*')

    $dynamic = @(Get-DynamicMirrorPrefixes $ConfigUrl)
    $builtin = @(
        'https://gh-proxy.org/',
        'https://gh-proxy.com/',
        'https://gh.ddlc.top/',
        'https://hk.gh-proxy.com/',
        'https://ghfast.top/'
    )

    if (-not $preferMirrorFirst -and -not $userMirror) {
        & $addUnique ''
    }
    foreach ($m in $dynamic) { & $addUnique $m }
    foreach ($m in $builtin) { & $addUnique $m }
    & $addUnique ''
    return $list.ToArray()
}

function Download-FileFast {
    param(
        [Parameter(Mandatory = $true)][string] $Url,
        [Parameter(Mandatory = $true)][string] $OutPath,
        [int] $TimeoutMs = 20000
    )
    $req = [Net.HttpWebRequest]::Create($Url)
    $req.Method = 'GET'
    $req.Timeout = $TimeoutMs
    $req.ReadWriteTimeout = 30000
    $req.AllowAutoRedirect = $true
    $req.UserAgent = 'PlyFS-Setup/0.4.0'
    $resp = $req.GetResponse()
    try {
        $inStream = $resp.GetResponseStream()
        $outStream = [IO.File]::Create($OutPath)
        try {
            $buf = New-Object byte[] 65536
            while (($read = $inStream.Read($buf, 0, $buf.Length)) -gt 0) {
                $outStream.Write($buf, 0, $read)
            }
        } finally {
            $outStream.Close()
            $inStream.Close()
        }
    } finally {
        $resp.Close()
    }
}

function Fetch-TextFast {
    param(
        [Parameter(Mandatory = $true)][string] $Url,
        [int] $TimeoutMs = 6000
    )
    $req = [Net.HttpWebRequest]::Create($Url)
    $req.Method = 'GET'
    $req.Timeout = $TimeoutMs
    $req.ReadWriteTimeout = $TimeoutMs
    $req.AllowAutoRedirect = $true
    $req.UserAgent = 'PlyFS-Setup/0.4.0'
    $resp = $req.GetResponse()
    try {
        $reader = New-Object System.IO.StreamReader($resp.GetResponseStream(), [Text.Encoding]::UTF8)
        $text = $reader.ReadToEnd()
        $reader.Close()
        return $text
    } finally {
        $resp.Close()
    }
}

function Resolve-ExpectedSha256 {
    param(
        [Parameter(Mandatory = $true)][string] $CanonicalShaUrl,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string[]] $Prefixes,
        [string] $PinnedHex = ''
    )
    if ($PinnedHex -match '^[0-9a-fA-F]{64}$') {
        return $PinnedHex.ToLowerInvariant()
    }

    # Prefer authoritative direct GitHub for the tiny .sha256 checksum first (short timeout).
    try {
        $raw = Fetch-TextFast -Url $CanonicalShaUrl -TimeoutMs 4000
        $hex = (($raw.Trim()) -split '\s+')[0].ToLowerInvariant()
        if ($hex -match '^[0-9a-f]{64}$') {
            return $hex
        }
    } catch {
        # Direct GitHub unreachable; fall back to mirror lookup with cross-check when possible.
    }

    $foundHex = ''
    $foundCount = 0
    foreach ($p in $Prefixes) {
        if ([string]::IsNullOrEmpty($p)) { continue }
        try {
            $raw = Fetch-TextFast -Url "$p$CanonicalShaUrl" -TimeoutMs 6000
            $hex = (($raw.Trim()) -split '\s+')[0].ToLowerInvariant()
            if ($hex -match '^[0-9a-f]{64}$') {
                if ($foundHex -eq '') {
                    $foundHex = $hex
                    $foundCount = 1
                } elseif ($foundHex -eq $hex) {
                    $foundCount++
                    break
                } else {
                    throw "Inconsistent SHA-256 reported by mirrors ($foundHex vs $hex); refusing untrusted checksum"
                }
            }
        } catch {
            if ($_.Exception.Message -like 'Inconsistent SHA-256*') { throw }
        }
    }

    if ($foundHex -match '^[0-9a-f]{64}$') {
        return $foundHex
    }
    throw "Unable to retrieve valid SHA-256 checksum for $CanonicalShaUrl"
}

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
        [Parameter(Mandatory = $true)][string] $TempWorkDir,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string[]] $Prefixes,
        [string] $PinnedHex = ''
    )
    $canonicalUrl = "$BaseUrl/$AssetName"
    $expectedHex = Resolve-ExpectedSha256 -CanonicalShaUrl "$canonicalUrl.sha256" -Prefixes $Prefixes -PinnedHex $PinnedHex

    $assetPath = Join-Path $TempWorkDir $AssetName
    $lastErr = ''
    foreach ($p in $Prefixes) {
        $candidateUrl = if ($p) { "$p$canonicalUrl" } else { $canonicalUrl }
        $label = if ($p) { $p } else { 'github.com (direct)' }
        try {
            Write-Host "Downloading optional GPL/LGPL plugin bundle ($AssetName) via $label ..."
            if (Test-Path -LiteralPath $assetPath) {
                Remove-Item -LiteralPath $assetPath -Force -ErrorAction SilentlyContinue
            }
            Download-FileFast -Url $candidateUrl -OutPath $assetPath
            $actualHex = (Get-FileHash -LiteralPath $assetPath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actualHex -ne $expectedHex) {
                Remove-Item -LiteralPath $assetPath -Force -ErrorAction SilentlyContinue
                throw "SHA-256 verification failed (expected=$expectedHex, actual=$actualHex)"
            }
            return @{ Path = $assetPath; Sha256 = $actualHex; Name = $AssetName }
        } catch {
            $lastErr = "$label -> $($_.Exception.Message)"
            Write-Host "  source failed ($lastErr); trying next source..."
        }
    }
    throw "All download sources failed for $AssetName. Last error: $lastErr"
}

if ([string]::IsNullOrWhiteSpace($MirrorPrefix) -and -not [string]::IsNullOrWhiteSpace($env:PLYFS_MIRROR_PREFIX)) {
    $MirrorPrefix = $env:PLYFS_MIRROR_PREFIX
}
$disableMirrors = $NoMirror.IsPresent -or ($env:PLYFS_NO_MIRROR -eq '1')
if ([string]::IsNullOrWhiteSpace($MirrorsJsonUrl)) {
    $MirrorsJsonUrl = if (-not [string]::IsNullOrWhiteSpace($env:PLYFS_MIRRORS_URL)) {
        $env:PLYFS_MIRRORS_URL
    } else {
        'https://plyfs.github.io/mirrors.json'
    }
}

$tempWork = Join-Path ([IO.Path]::GetTempPath()) ("plyfs-gpl-dl-" + [Guid]::NewGuid().ToString('N').Substring(0, 10))
New-Item -ItemType Directory -Force -Path $tempWork | Out-Null

try {
    $extractDir = Join-Path $tempWork 'extract'
    $actualHex = ''
    $libLzmaDll = Join-Path $InstallDir 'bin\liblzma-5.dll'
    $extractedOk = $false

    if (-not [string]::IsNullOrWhiteSpace($LocalArchivePath)) {
        if (-not (Test-Path -LiteralPath $LocalArchivePath -PathType Leaf)) {
            throw "LocalArchivePath not found: $LocalArchivePath"
        }
        $actualHex = (Get-FileHash -LiteralPath $LocalArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($ExpectedSha256 -match '^[0-9a-fA-F]{64}$' -and $actualHex -ne $ExpectedSha256.ToLowerInvariant()) {
            throw "SHA-256 verification failed for local archive (expected=$ExpectedSha256, actual=$actualHex)"
        }
        if ($LocalArchivePath.ToLowerInvariant().EndsWith('.tar.xz')) {
            Expand-TarXzWithBundledLibLzma -LibLzmaDll $libLzmaDll -XzFilePath $LocalArchivePath -DestDir $extractDir
        } else {
            [System.IO.Compression.ZipFile]::ExtractToDirectory($LocalArchivePath, $extractDir)
        }
        $extractedOk = $true
    } else {
        # Pure-MIT plyfs.exe enforces UNIONFS_PACKAGE_MIT_ONLY at compile time;
        # opting into copyleft plugins upgrades bin\ + plugins\ + plugins.manifest
        # cleanly from the matching full-gpl release bundle (SHA-256 verified).
        $baseUrl = "https://github.com/$RepoOwner/$RepoName/releases/download/v$Version"
        $prefixes = Get-CandidatePrefixes -CustomPrefix $MirrorPrefix -DisableMirror $disableMirrors -ConfigUrl $MirrorsJsonUrl

        if (Test-Path -LiteralPath $libLzmaDll -PathType Leaf) {
            try {
                $tarXzName = "plyfs-windows-x64-full-gpl-$Version.tar.xz"
                $dl = Download-AndVerifyAsset -BaseUrl $baseUrl -AssetName $tarXzName -TempWorkDir $tempWork -Prefixes $prefixes -PinnedHex $ExpectedSha256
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
            $dl = Download-AndVerifyAsset -BaseUrl $baseUrl -AssetName $zipName -TempWorkDir $tempWork -Prefixes $prefixes -PinnedHex $ExpectedSha256
            [System.IO.Compression.ZipFile]::ExtractToDirectory($dl.Path, $extractDir)
            $actualHex = $dl.Sha256
        }
    }

    $srcBin = Join-Path $extractDir 'bin'
    if (-not (Test-Path -LiteralPath $srcBin -PathType Container)) {
        $subDirs = @(Get-ChildItem -LiteralPath $extractDir -Directory)
        if ($subDirs.Count -eq 1 -and (Test-Path -LiteralPath (Join-Path $subDirs[0].FullName 'bin') -PathType Container)) {
            $extractDir = $subDirs[0].FullName
            $srcBin = Join-Path $extractDir 'bin'
        } else {
            throw "Unexpected archive layout (missing bin\)"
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
            # Reproducible builds pin timestamps to 1970-01-01 (pre-DOS epoch), which causes
            # robocopy to skip existing same-size files even with /IS /IT. Clear destination
            # contents first (preserving directory ACL) so every file is copied fresh.
            Get-ChildItem -LiteralPath $stagedSvcDir -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction Stop
            & robocopy (Join-Path $InstallDir 'bin') $stagedSvcDir /MIR /IS /IT /XF plyfs.exe plyfs-manager.exe plyfs-control-sdk.dll plyfs-shell-command.dll plyfs-shell-open.exe plyfs-shell-register.exe *.plyfs-old.* /R:2 /W:1 /NFL /NDL /NJH /NJS /NP | Out-Null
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
