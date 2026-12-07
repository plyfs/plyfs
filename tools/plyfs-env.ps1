#!/usr/bin/env pwsh
$ErrorActionPreference = 'Stop'
$script = Join-Path $PSScriptRoot 'plyfs-env.py'
& python $script @args
exit $LASTEXITCODE
