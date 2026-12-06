#!/usr/bin/env pwsh
$ErrorActionPreference = 'Stop'
$scriptPath = Join-Path $PSScriptRoot 'mkfs-tool.py'
if (Get-Command py -ErrorAction SilentlyContinue) {
    & py -3 $scriptPath @args
} else {
    & python $scriptPath @args
}
exit $LASTEXITCODE
