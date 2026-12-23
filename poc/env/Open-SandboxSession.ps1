<#
.SYNOPSIS
Gives a sandbox a sign-in session for a few seconds, and then sends it traffic from the host.

.DESCRIPTION
Started by Invoke-SandboxPoc.ps1 -PeerScript; runs without elevation and changes nothing on the host.
A headless sandbox has no sign-in session, and without one Windows never processes its Group Policy:
gpupdate waits for ever (measured 2026-12-24). When the PoC writes out\session-request.txt, this script
opens the window of the sandbox with "wsb connect", which creates the session. It closes the window as
soon as the PoC writes out\session-done.txt, at the latest after -WindowSeconds. The window is on the
desktop of the host for about two seconds.

It closes only the window that it opened. It never waits for "wsb connect" to return, because that may
not happen before the sandbox ends. Leaving the window open is no option: the desktop of the sandbox
crashes here, and after the end of the run Windows asks the user whether to connect again.

Afterwards it runs Send-PeerTraffic.ps1, which waits for a request of its own.

.NOTES
Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
SPDX-License-Identifier: GPL-3.0-only
#>

#Requires -Version 5.1

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Container })]
    [string]$RunFolder,

    [ValidateRange(2, 40)]
    [int]$WindowSeconds = 10,

    [ValidateRange(10, 3600)]
    [int]$MaxSeconds = 300
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$out = Join-Path $RunFolder 'out'
$log = Join-Path $out 'session-host.jsonl'
$requestFile = Join-Path $out 'session-request.txt'
$doneFile = Join-Path $out 'session-done.txt'

function Write-SessionEvent {
    param([Parameter(Mandatory)][string]$EventName, [hashtable]$Details = @{})
    $record = [ordered]@{
        ts        = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture)
        pid       = $PID
        component = 'session-host'
        event     = $EventName
        outcome   = 'ok'
        details   = $Details
    }
    ($record | ConvertTo-Json -Compress -Depth 4) | Add-Content -LiteralPath $log -Encoding ASCII
}

function Get-SandboxWindow {
    @(Get-Process -Name 'WindowsSandboxRemoteSession' -ErrorAction SilentlyContinue)
}

$deadline = (Get-Date).AddSeconds($MaxSeconds)
while (-not (Test-Path -LiteralPath $requestFile)) {
    if ((Get-Date) -gt $deadline) { exit 1 }
    Start-Sleep -Milliseconds 50
}

# Windows Sandbox allows one instance at a time, and the runner has started it.
$sandboxes = @((wsb list --raw | ConvertFrom-Json).WindowsSandboxEnvironments)
if ($sandboxes.Count -ne 1) { throw "expected one sandbox, found $($sandboxes.Count)" }
$known = @(Get-SandboxWindow | ForEach-Object { $_.Id })
$info = New-Object System.Diagnostics.ProcessStartInfo 'wsb.exe', "connect --id $($sandboxes[0].Id)"
$info.UseShellExecute = $false
$info.CreateNoWindow = $true
$connect = [System.Diagnostics.Process]::Start($info)
Write-SessionEvent -EventName 'session.opened' -Details @{ sandbox_id = $sandboxes[0].Id }

$limit = (Get-Date).AddSeconds($WindowSeconds)
while (-not (Test-Path -LiteralPath $doneFile) -and (Get-Date) -lt $limit) { Start-Sleep -Milliseconds 50 }
$windows = @(Get-SandboxWindow | Where-Object { $known -notcontains $_.Id })
foreach ($window in $windows) { Stop-Process -Id $window.Id }
if (-not $connect.HasExited) { Stop-Process -Id $connect.Id }
Write-SessionEvent -EventName 'session.closed' -Details @{ windows = $windows.Count; in_time = (Test-Path -LiteralPath $doneFile) }

& (Join-Path $PSScriptRoot 'Send-PeerTraffic.ps1') -RunFolder $RunFolder
exit $LASTEXITCODE
