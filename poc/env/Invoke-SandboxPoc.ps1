<#
.SYNOPSIS
Runs a proof-of-concept script as SYSTEM inside a fresh, headless Windows Sandbox and collects its results.

.DESCRIPTION
Runs on the host without elevation. Steps:
1. Refuses to start when any sandbox is already running: Windows Sandbox allows one instance at a time,
   and this script stops only the instance it starts.
2. Creates a run folder under -ResultRoot, copies the PoC script (as run.ps1) and -CopyPath files into it.
3. Starts a sandbox with that folder mapped read-write at C:\poc (no window is shown).
4. Runs C:\poc\run.ps1 -Phase 1 as SYSTEM with wsb exec. wsb exec returns only the exit code, so PoC
   scripts write their results to C:\poc\out, and the console output of each phase goes to
   C:\poc\out\console-phase<N>.txt.
5. With -Phases greater than 1: when a phase leaves C:\poc\out\restart-requested.txt, restarts the
   sandbox from inside (state survives such restarts since Windows 11 22H2), waits for it and for the
   mapped folder, and runs the next phase with -Phase N.
6. Stops the sandbox, which deletes all its state, and writes run.json with the run metadata.
With -PeerScript, that script runs on the host during the whole run, without elevation and with
-RunFolder as its only argument, to act as another computer in the sandbox's network. It is stopped
with the sandbox. The run folder keeps a copy of it; the original is what runs, because the sandbox
can write to the run folder.

Facts this relies on: wsb start, exec (--run-as System), list, stop (Microsoft Learn, Windows Sandbox
command line, verified 2026-12); headless start and SYSTEM execution measured on 2026-12-21.
Inside the sandbox Memory Integrity, Secure Boot, TPM, Microsoft Defender, and the Update Orchestrator
are not available, and svchost services are not split (measured 2026-12-21).

.EXAMPLE
.\Invoke-SandboxPoc.ps1 -PocScript .\sandbox\Get-SandboxProfile.ps1 -CopyPath ..\target\release\svc-inventory.exe

.NOTES
Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
SPDX-License-Identifier: GPL-3.0-only
#>

#Requires -Version 5.1

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$PocScript,

    [string[]]$CopyPath = @(),

    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$PeerScript,

    [string]$ResultRoot = (Join-Path $PSScriptRoot '..\out'),

    [ValidateRange(2048, 65536)]
    [int]$MemoryMB = 8192,

    [ValidateSet('Default', 'Enable', 'Disable')]
    [string]$Networking = 'Default',

    # How long to keep retrying while the sandbox boots; the PoC itself may run longer.
    [ValidateRange(30, 3600)]
    [int]$ReadyTimeoutSeconds = 300,

    [ValidateRange(1, 5)]
    [int]$Phases = 1
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Get-Command wsb -ErrorAction SilentlyContinue)) {
    throw 'wsb.exe not found: Windows Sandbox with its command line (Windows 11 24H2 or later) is required.'
}

$running = @((wsb list --raw | ConvertFrom-Json).WindowsSandboxEnvironments)
if ($running.Count -gt 0) {
    throw "A sandbox is already running ($($running.Id -join ', ')). Close it first; this script stops only its own."
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$runName = '{0}-{1}' -f $stamp, [System.IO.Path]::GetFileNameWithoutExtension($PocScript)
New-Item -ItemType Directory -Path $ResultRoot -Force | Out-Null
$runFolder = Join-Path (Resolve-Path -LiteralPath $ResultRoot).Path $runName
New-Item -ItemType Directory -Path (Join-Path $runFolder 'out') -Force | Out-Null
Copy-Item -LiteralPath $PocScript -Destination (Join-Path $runFolder 'run.ps1')
foreach ($item in $CopyPath) {
    Copy-Item -LiteralPath $item -Destination $runFolder
}

$hostFolder = [System.Security.SecurityElement]::Escape($runFolder)
$config = '<Configuration><MemoryInMB>{0}</MemoryInMB><Networking>{1}</Networking>' -f $MemoryMB, $Networking
$config += '<MappedFolders><MappedFolder><HostFolder>{0}</HostFolder>' -f $hostFolder
$config += '<SandboxFolder>C:\poc</SandboxFolder><ReadOnly>false</ReadOnly></MappedFolder></MappedFolders></Configuration>'

$started = Get-Date
$sandboxId = ((wsb start --config $config --raw) | ConvertFrom-Json).Id
if (-not $sandboxId) {
    throw 'wsb start returned no sandbox ID.'
}

function Invoke-GuestCommand {
    <# Runs a command as SYSTEM, retrying while the sandbox is not ready. Returns the guest exit code or $null. #>
    param([string]$Id, [string]$Command, [int]$TimeoutSeconds)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        $text = (wsb exec --id $Id -c $Command -r System 2>&1 | Out-String).Trim()
        $script:execOutput = $text
        if ($text -match 'Process exited with code: (-?\d+)') {
            return [int]$Matches[1]
        }
        # wsb itself failed, usually because the sandbox is still booting.
        Start-Sleep -Seconds 5
    } while ((Get-Date) -lt $deadline)
    $null
}

function Wait-GuestFolder {
    <# Waits until the mapped folder exists in the guest. After a restart, wsb exec works before the folder
       is mounted, and a phase started then ends with exit code 1 before its first line. Returns the
       number of checks that were needed, or $null after the timeout. #>
    param([string]$Id, [int]$TimeoutSeconds)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $check = 'cmd.exe /c if exist C:\poc\run.ps1 (exit 0) else (exit 3)'
    $count = 0
    do {
        $count++
        if ((Invoke-GuestCommand -Id $Id -Command $check -TimeoutSeconds $TimeoutSeconds) -eq 0) { return $count }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    $null
}

$guestExitCode = $null
$phaseExitCodes = @()
$folderChecks = @()
$script:execOutput = ''
$restartFile = Join-Path $runFolder 'out\restart-requested.txt'
$peer = $null
try {
    if ($PeerScript) {
        Copy-Item -LiteralPath $PeerScript -Destination $runFolder
        $peerPath = (Resolve-Path -LiteralPath $PeerScript).Path
        $peer = Start-Process -FilePath (Get-Process -Id $PID).Path -PassThru -WindowStyle Hidden `
            -ArgumentList '-NoProfile', '-File', "`"$peerPath`"", '-RunFolder', "`"$runFolder`"" `
            -RedirectStandardError (Join-Path $runFolder 'out\peer.err.txt')
    }
    for ($phase = 1; $phase -le $Phases; $phase++) {
        $command = "cmd.exe /c powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\poc\run.ps1 -Phase $phase"
        $command += " > C:\poc\out\console-phase$phase.txt 2>&1"
        $guestExitCode = $null
        $checks = Wait-GuestFolder -Id $sandboxId -TimeoutSeconds $ReadyTimeoutSeconds
        $folderChecks += $checks
        if ($null -eq $checks) { break }
        $guestExitCode = Invoke-GuestCommand -Id $sandboxId -Command $command -TimeoutSeconds $ReadyTimeoutSeconds
        $phaseExitCodes += $guestExitCode
        if ($null -eq $guestExitCode -or $phase -eq $Phases -or -not (Test-Path -LiteralPath $restartFile)) {
            break
        }
        Remove-Item -LiteralPath $restartFile
        wsb exec --id $sandboxId -c 'shutdown.exe /r /t 0' -r System 2>&1 | Out-Null
        # Give the guest time to go down before polling for the next phase.
        Start-Sleep -Seconds 20
    }
}
finally {
    wsb stop --id $sandboxId | Out-Null
    if ($peer -and -not $peer.HasExited) { Stop-Process -Id $peer.Id }
}
$execOutput = $script:execOutput

$run = [pscustomobject]@{
    poc_script      = (Resolve-Path -LiteralPath $PocScript).Path
    sandbox_id      = $sandboxId
    guest_exit_code = $guestExitCode
    phase_exit_codes = $phaseExitCodes
    folder_checks   = $folderChecks
    wsb_output      = $execOutput
    wsb_version     = (wsb --version | Out-String).Trim()
    host_build      = (Get-CimInstance -ClassName Win32_OperatingSystem).BuildNumber
    memory_mb       = $MemoryMB
    networking      = $Networking
    peer_script     = $PeerScript
    started         = $started.ToString('o')
    duration_s      = [int]((Get-Date) - $started).TotalSeconds
}
$run | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $runFolder 'run.json') -Encoding UTF8

if ($null -eq $guestExitCode) {
    throw "The PoC did not run within $ReadyTimeoutSeconds s. Last wsb output: $execOutput"
}
[pscustomobject]@{ RunFolder = $runFolder; GuestExitCode = $guestExitCode }
