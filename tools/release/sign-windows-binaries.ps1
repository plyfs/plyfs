[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string[]] $Paths,
    [string] $TimestampUrl = 'http://timestamp.digicert.com',
    [switch] $RequireSigning
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$pfxB64 = $env:WINDOWS_SIGN_PFX_BASE64
$pfxPassword = $env:WINDOWS_SIGN_PFX_PASSWORD

if ([string]::IsNullOrWhiteSpace($pfxB64)) {
    if ($RequireSigning) {
        throw 'WINDOWS_SIGN_PFX_BASE64 is required when -RequireSigning is set.'
    }
    Write-Host '[sign] WINDOWS_SIGN_PFX_BASE64 not configured; skipping Authenticode signing.'
    exit 0
}

function Find-SignTool {
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $roots = @(
        'C:\Program Files (x86)\Windows Kits\10\bin',
        'C:\Program Files\Windows Kits\10\bin'
    )
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root -PathType Container)) { continue }
        $hit = Get-ChildItem -LiteralPath $root -Recurse -Filter 'signtool.exe' -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
            Sort-Object FullName -Descending |
            Select-Object -First 1
        if ($hit) { return $hit.FullName }
    }
    throw 'Unable to locate signtool.exe in PATH or Windows Kits 10.'
}

$targets = [System.Collections.Generic.List[string]]::new()
foreach ($p in $Paths) {
    if (-not (Test-Path -LiteralPath $p)) {
        Write-Warning "[sign] Skipping missing path: $p"
        continue
    }
    $item = Get-Item -LiteralPath $p
    if ($item.PSIsContainer) {
        Get-ChildItem -LiteralPath $item.FullName -Recurse -File |
            Where-Object { $_.Extension -in @('.exe', '.dll') } |
            ForEach-Object { $targets.Add($_.FullName) }
    } else {
        $targets.Add($item.FullName)
    }
}

if ($targets.Count -eq 0) {
    Write-Host '[sign] No .exe/.dll targets found to sign.'
    exit 0
}

$signTool = Find-SignTool
$tempRoot = if (-not [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$pfxPath = Join-Path $tempRoot ("plyfs-sign-" + [Guid]::NewGuid().ToString('N') + '.pfx')

try {
    $bytes = [Convert]::FromBase64String($pfxB64.Trim())
    [IO.File]::WriteAllBytes($pfxPath, $bytes)

    Write-Host "[sign] Signing $($targets.Count) binaries using $signTool ..."
    foreach ($file in $targets) {
        $args = @('sign', '/f', $pfxPath, '/fd', 'SHA256', '/tr', $TimestampUrl, '/td', 'SHA256', '/q')
        if (-not [string]::IsNullOrWhiteSpace($pfxPassword)) {
            $args += @('/p', $pfxPassword)
        }
        $args += $file
        & $signTool @args
        if ($LASTEXITCODE -ne 0) {
            throw "signtool failed (exit=$LASTEXITCODE) for $file"
        }
        $sig = Get-AuthenticodeSignature -FilePath $file
        if ($sig.Status -ne 'Valid') {
            throw "Authenticode signature verification failed for ${file}: $($sig.Status) ($($sig.StatusMessage))"
        }
    }
    Write-Host "[sign] Successfully signed and verified $($targets.Count) binaries."
} finally {
    if (Test-Path -LiteralPath $pfxPath) {
        Remove-Item -LiteralPath $pfxPath -Force -ErrorAction SilentlyContinue
    }
}
