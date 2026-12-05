#Requires -Version 5.1
<#
.SYNOPSIS
    Detached interactive user-session launcher for PlyFS Windows installer.

.DESCRIPTION
    Inno Setup 6.4+ enables Windows RedirectionGuard (EnforceRedirectionTrust=1)
    on its own process tree, and Windows inherits that mitigation policy to direct
    child processes (including Run entries and ExecAsOriginalUser). If explorer.exe
    or plyfs-manager.exe inherits RedirectionGuard, accessing user-owned Dokan/ProjFS
    mount points fails with ERROR_UNTRUSTED_MOUNT_POINT (448 / 0xC00004BE).

    This script launches explorer.exe (on restart) or plyfs-manager.exe via a
    short-lived interactive Windows Task Scheduler task (TASK_LOGON_INTERACTIVE_TOKEN,
    TASK_RUNLEVEL_LUA, ExecutionTimeLimit=PT0S) so the process spawns under
    svchost.exe with the original interactive user's medium-integrity token and
    RedirectionTrust=0, then immediately deletes the temporary task.
#>
param(
    [switch]$RestartExplorer,
    [string]$LaunchExe = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'SilentlyContinue'

function Get-CurrentSessionId {
    try {
        return (Get-Process -Id $PID).SessionId
    } catch {
        return -1
    }
}

function Get-InteractiveUserSid {
    param([int]$SessionId)

    try {
        $procs = @(Get-CimInstance -ClassName Win32_Process -Filter "Name='explorer.exe'")
        if ($SessionId -ge 0) {
            $sameSession = @($procs | Where-Object { $_.SessionId -eq $SessionId })
            if ($sameSession.Count -gt 0) {
                $procs = $sameSession
            }
        }
        foreach ($p in $procs) {
            $res = Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid
            if ($null -ne $res -and $res.ReturnValue -eq 0 -and -not [string]::IsNullOrWhiteSpace($res.Sid)) {
                return [string]$res.Sid
            }
        }
    } catch {
    }

    try {
        return [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    } catch {
        return $null
    }
}

function Start-DetachedInteractiveProcess {
    param(
        [Parameter(Mandatory = $true)][string]$ExePath,
        [string]$OwnerSid = ''
    )

    if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) {
        return $false
    }

    $taskName = 'PlyFS-DetachedLaunch-' + ([Guid]::NewGuid().ToString('N').Substring(0, 12))
    $folder = $null
    try {
        $svc = New-Object -ComObject 'Schedule.Service'
        $svc.Connect()
        $folder = $svc.GetFolder('\')

        $td = $svc.NewTask(0)
        $td.RegistrationInfo.Description = 'PlyFS one-shot detached interactive launch'
        if (-not [string]::IsNullOrWhiteSpace($OwnerSid)) {
            $td.Principal.UserId = $OwnerSid
            $td.Principal.LogonType = 3 # TASK_LOGON_INTERACTIVE_TOKEN
        } else {
            $td.Principal.GroupId = 'S-1-5-32-545' # BUILTIN\Users
            $td.Principal.LogonType = 4 # TASK_LOGON_GROUP
        }
        $td.Principal.RunLevel = 0 # TASK_RUNLEVEL_LUA (standard non-elevated user)

        $td.Settings.Enabled = $true
        $td.Settings.AllowDemandStart = $true
        $td.Settings.StartWhenAvailable = $false
        $td.Settings.DisallowStartIfOnBatteries = $false
        $td.Settings.StopIfGoingOnBatteries = $false
        $td.Settings.ExecutionTimeLimit = 'PT0S' # Never auto-kill long-lived shell/manager

        $action = $td.Actions.Create(0) # TASK_ACTION_EXEC
        $action.Path = $ExePath
        $action.WorkingDirectory = Split-Path -Parent $ExePath

        # TASK_CREATE_OR_UPDATE = 6
        $logonType = if (-not [string]::IsNullOrWhiteSpace($OwnerSid)) { 3 } else { 4 }
        $reg = $folder.RegisterTaskDefinition($taskName, $td, 6, $null, $null, $logonType)
        $null = $reg.Run($null)
        Start-Sleep -Milliseconds 300
        $folder.DeleteTask($taskName, 0)
        return $true
    } catch {
        if ($null -ne $folder) {
            try { $folder.DeleteTask($taskName, 0) } catch { }
        }
        return $false
    }
}

$sessionId = Get-CurrentSessionId
$ownerSid = Get-InteractiveUserSid -SessionId $sessionId

if (-not [string]::IsNullOrWhiteSpace($LaunchExe)) {
    if (Test-Path -LiteralPath $LaunchExe -PathType Leaf) {
        if (-not (Start-DetachedInteractiveProcess -ExePath $LaunchExe -OwnerSid $ownerSid)) {
            Start-Process -FilePath $LaunchExe -WorkingDirectory (Split-Path -Parent $LaunchExe) -WindowStyle Hidden
        }
    }
    exit 0
}

# Default mode: restart explorer.exe cleanly without inheriting installer RedirectionGuard.
$explorers = @(Get-Process -Name 'explorer' -ErrorAction SilentlyContinue)
if ($sessionId -ge 0) {
    $sessionExplorers = @($explorers | Where-Object { $_.SessionId -eq $sessionId })
    if ($sessionExplorers.Count -gt 0) {
        $explorers = $sessionExplorers
    }
}
foreach ($p in $explorers) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch { }
}

# Wait briefly for Windows winlogon AutoRestartShell (which natively spawns explorer.exe
# with RedirectionTrust=0). If it did not auto-restart within 2.5s, launch via Task Scheduler.
$restarted = $false
for ($i = 0; $i -lt 10; $i++) {
    Start-Sleep -Milliseconds 250
    $cur = @(Get-Process -Name 'explorer' -ErrorAction SilentlyContinue)
    if ($sessionId -ge 0) {
        $cur = @($cur | Where-Object { $_.SessionId -eq $sessionId })
    }
    if ($cur.Count -gt 0) {
        $restarted = $true
        break
    }
}

if (-not $restarted) {
    $explorerExe = Join-Path $env:SystemRoot 'explorer.exe'
    if (-not (Start-DetachedInteractiveProcess -ExePath $explorerExe -OwnerSid $ownerSid)) {
        Start-Process -FilePath $explorerExe
    }
}

exit 0
