<#
.SYNOPSIS
Shared helpers for PoC scripts that run inside Windows Sandbox as SYSTEM (Windows PowerShell 5.1).

.DESCRIPTION
Dot-source from a PoC script: . C:\poc\PocCommon.ps1
Writes events to C:\poc\out\poc.jsonl in the same JSON Lines schema as the Rust tools
(ts, seq, run_id, pid, component, event, outcome, details). wfp-lab.exe and lab-svc.exe log to
C:\poc\out as well. Phase events mark the time windows that Get-PocPhaseSummary evaluates.

.NOTES
Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
SPDX-License-Identifier: GPL-3.0-only
#>

#Requires -Version 5.1

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:PocOut = 'C:\poc\out'
$script:PocSeq = 0
$runIdFile = Join-Path $script:PocOut 'run_id.txt'
if (-not (Test-Path -LiteralPath $runIdFile)) {
    [guid]::NewGuid().ToString() | Set-Content -LiteralPath $runIdFile -Encoding ASCII
}
$env:WARDEN_POC_RUN_ID = (Get-Content -LiteralPath $runIdFile -TotalCount 1).Trim()
$env:WARDEN_POC_LOG = Join-Path $script:PocOut 'wfp-lab.jsonl'

function Get-PocTimestamp {
    (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture)
}

function Write-PocEvent {
    param(
        [Parameter(Mandatory)][string]$EventName,
        [Parameter(Mandatory)][string]$Outcome,
        [hashtable]$Details = @{}
    )
    $script:PocSeq++
    $record = [ordered]@{
        ts        = Get-PocTimestamp
        seq       = $script:PocSeq
        run_id    = $env:WARDEN_POC_RUN_ID
        pid       = $PID
        component = 'poc-script'
        event     = $EventName
        outcome   = $Outcome
        details   = $Details
    }
    ($record | ConvertTo-Json -Compress -Depth 8) | Add-Content -LiteralPath (Join-Path $script:PocOut 'poc.jsonl') -Encoding UTF8
}

function Write-PocPhase {
    param([Parameter(Mandatory)][string]$Name)
    Write-PocEvent -EventName 'phase' -Outcome 'start' -Details @{ name = $Name }
}

function Invoke-WfpLab {
    param([Parameter(Mandatory)][string[]]$Arguments)
    $output = & 'C:\poc\wfp-lab.exe' @Arguments 2>&1
    $code = $LASTEXITCODE
    $text = ($output | Out-String).Trim()
    $outcome = 'error'
    if ($code -eq 0) { $outcome = 'ok' }
    Write-PocEvent -EventName 'wfp-lab' -Outcome $outcome -Details @{ args = ($Arguments -join ' '); exit_code = $code; output = $text }
    [pscustomobject]@{ ExitCode = $code; Output = $text }
}

function Invoke-RequiredWfpLab {
    <# Runs wfp-lab and stops the PoC when the command fails; returns the output text. #>
    param([Parameter(Mandatory)][string[]]$Arguments)
    $result = Invoke-WfpLab -Arguments $Arguments
    if ($result.ExitCode -ne 0) { throw "wfp-lab $($Arguments -join ' ') failed with exit code $($result.ExitCode): $($result.Output)" }
    $result.Output
}

function Open-Collector {
    <# Starts `wfp-lab events` or `wfp-lab etw` and waits until it receives events. #>
    param([Parameter(Mandatory)][string]$Scenario, [Parameter(Mandatory)][string[]]$Arguments)
    $log = Join-Path $script:PocOut "collector-$Scenario.jsonl"
    $process = Start-Process -FilePath 'C:\poc\wfp-lab.exe' -PassThru -WindowStyle Hidden `
        -ArgumentList ($Arguments + @('--log', $log)) `
        -RedirectStandardOutput (Join-Path $script:PocOut "collector-$Scenario.json") `
        -RedirectStandardError (Join-Path $script:PocOut "collector-$Scenario.err.txt")
    # Reading the handle now keeps the exit code available after the process ends.
    $null = $process.Handle
    $deadline = (Get-Date).AddSeconds(15)
    while (-not ((Test-Path -LiteralPath $log) -and (Select-String -LiteralPath $log -Pattern '\.ready"' -Quiet))) {
        if ($process.HasExited -or (Get-Date) -gt $deadline) {
            throw "collector $Scenario did not start: $(Get-Content -LiteralPath (Join-Path $script:PocOut "collector-$Scenario.err.txt") -Raw)"
        }
        Start-Sleep -Milliseconds 50
    }
    $process
}

function Test-PocTcp {
    param(
        [Parameter(Mandatory)][string]$Address,
        [Parameter(Mandatory)][int]$Port,
        [string]$Label = 'script',
        [int]$TimeoutMs = 2000
    )
    $client = New-Object System.Net.Sockets.TcpClient
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $connected = $false
    $errorCode = $null
    $errorText = $null
    try {
        $task = $client.ConnectAsync($Address, $Port)
        if ($task.Wait($TimeoutMs)) {
            $connected = $client.Connected
        }
        else {
            $errorText = 'timeout'
        }
    }
    catch {
        $inner = $_.Exception
        while ($inner.InnerException) { $inner = $inner.InnerException }
        if ($inner -is [System.Net.Sockets.SocketException]) { $errorCode = $inner.NativeErrorCode }
        $errorText = $inner.Message
    }
    finally {
        $client.Dispose()
    }
    $outcome = 'failed'
    if ($connected) { $outcome = 'connected' }
    Write-PocEvent -EventName 'probe' -Outcome $outcome -Details @{
        label = $Label; target = "${Address}:$Port"; elapsed_ms = $watch.ElapsedMilliseconds
        error_code = $errorCode; error = $errorText
    }
    $connected
}

function Install-LabService {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][ValidateSet('own', 'shared')][string]$Mode,
        [string]$Target = '8.8.4.4:443',
        [int]$IntervalMs = 1000,
        [switch]$NoServiceSid,
        [ValidateSet('unrestricted', 'restricted')][string]$SidType = 'unrestricted',
        # Built-in account such as 'NT AUTHORITY\LocalService'; LocalSystem when not given.
        [string]$Account = 'LocalSystem',
        # Targets such as 'tcp:127.0.0.1:5503' or 'udp-open:[::1]:5503', probed instead of -Target.
        [string[]]$Probes = @(),
        # Port on which the service answers TCP and UDP, IPv4 and IPv6; 0 for none.
        [int]$ServePort = 0,
        # Servers such as 'http:127.0.0.1:5580' or 'dns:127.0.0.1:53' that the service runs.
        [string[]]$Responders = @(),
        [string]$LogFolder = $script:PocOut,
        [string]$Executable = 'C:\poc\lab-svc.exe'
    )
    $type = 'own'
    if ($Mode -eq 'shared') { $type = 'share' }
    $create = & sc.exe create $Name 'type=' $type 'binPath=' "$Executable $Mode" 'start=' 'demand' 'obj=' $Account 2>&1
    $createCode = $LASTEXITCODE
    $sidCode = $null
    if (-not $NoServiceSid) {
        & sc.exe sidtype $Name $SidType 2>&1 | Out-Null
        $sidCode = $LASTEXITCODE
    }
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name\Parameters"
    New-Item -Path $key -Force | Out-Null
    New-ItemProperty -Path $key -Name 'Target' -PropertyType String -Value $Target -Force | Out-Null
    New-ItemProperty -Path $key -Name 'IntervalMs' -PropertyType DWord -Value $IntervalMs -Force | Out-Null
    New-ItemProperty -Path $key -Name 'LogDir' -PropertyType String -Value $LogFolder -Force | Out-Null
    if ($Probes.Count -gt 0) {
        New-ItemProperty -Path $key -Name 'Probes' -PropertyType String -Value ($Probes -join ' ') -Force | Out-Null
    }
    if ($Responders.Count -gt 0) {
        New-ItemProperty -Path $key -Name 'Responders' -PropertyType String -Value ($Responders -join ' ') -Force | Out-Null
    }
    if ($ServePort -gt 0) {
        New-ItemProperty -Path $key -Name 'ServePort' -PropertyType DWord -Value $ServePort -Force | Out-Null
    }
    $outcome = 'error'
    if ($createCode -eq 0) { $outcome = 'ok' }
    Write-PocEvent -EventName 'service.install' -Outcome $outcome -Details @{
        name = $Name; mode = $Mode; target = $Target; sc_create_exit = $createCode; sc_create = (($create | Out-String).Trim())
        sc_sidtype_exit = $sidCode; probes = $Probes; serve_port = $ServePort; executable = $Executable
        account = $Account; sid_type = $SidType; responders = $Responders
    }
}

function Start-LabService {
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([int])]
    param([Parameter(Mandatory)][string]$Name)
    if (-not $PSCmdlet.ShouldProcess($Name, 'Start service')) { return 0 }
    Start-Service -Name $Name
    $deadline = (Get-Date).AddSeconds(20)
    do {
        $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'"
        if ($svc.State -eq 'Running' -and $svc.ProcessId -gt 0) { break }
        Start-Sleep -Milliseconds 250
    } while ((Get-Date) -lt $deadline)
    Write-PocEvent -EventName 'service.start' -Outcome $svc.State -Details @{ name = $Name; process_id = $svc.ProcessId }
    [int]$svc.ProcessId
}

function Stop-LabService {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string]$Name)
    if (-not $PSCmdlet.ShouldProcess($Name, 'Stop service')) { return }
    Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
    Write-PocEvent -EventName 'service.stop' -Outcome ((Get-Service -Name $Name).Status.ToString()) -Details @{ name = $Name }
}

function Write-LabToken {
    param([Parameter(Mandatory)][int]$ProcessId, [Parameter(Mandatory)][string]$Label)
    $result = Invoke-WfpLab -Arguments @('token', '--pid', "$ProcessId")
    if ($result.ExitCode -eq 0) {
        $token = $result.Output | ConvertFrom-Json
        $sids = @($token.service_sids | ForEach-Object { '{0} {1}' -f $_.account, $_.sid })
        Write-PocEvent -EventName 'token' -Outcome 'ok' -Details @{ label = $Label; process_id = $ProcessId; service_sids = $sids; group_count = $token.group_count }
        return $sids
    }
    @()
}

function ConvertFrom-PocTimestamp {
    param([Parameter(Mandatory)][string]$Text)
    [DateTimeOffset]::Parse($Text, [Globalization.CultureInfo]::InvariantCulture)
}

function Get-PocPhaseSummary {
    <# Counts probe outcomes per phase and source. Probes in the first GraceMs of a phase are skipped,
       because an attempt started before the phase boundary may complete after it. -WholeProbes instead
       skips exactly the probes that did not both start and end in the phase. -ExtraFile names further
       logs with probe events. #>
    param([int]$GraceMs = 1500, [switch]$WholeProbes, [string[]]$ExtraFile = @())
    $phases = @()
    foreach ($line in Get-Content -LiteralPath (Join-Path $script:PocOut 'poc.jsonl')) {
        $e = $line | ConvertFrom-Json
        if ($e.event -eq 'phase') { $phases += [pscustomobject]@{ Name = $e.details.name; Start = ConvertFrom-PocTimestamp $e.ts } }
    }
    $probes = @()
    $files = @(Get-ChildItem -LiteralPath $script:PocOut -Filter 'lab-svc-*.jsonl') + @(Get-Item -LiteralPath (Join-Path $script:PocOut 'poc.jsonl'))
    $files += @($ExtraFile | ForEach-Object { Get-Item -LiteralPath $_ })
    foreach ($file in $files) {
        foreach ($line in Get-Content -LiteralPath $file.FullName) {
            $e = $line | ConvertFrom-Json
            if ($e.event -ne 'probe') { continue }
            # lab-svc probes carry "service", script probes carry "label"; strict mode rejects missing members.
            if ($e.component -eq 'lab-svc') { $source = $e.details.service } else { $source = $e.details.label }
            $time = ConvertFrom-PocTimestamp $e.ts
            $started = $time
            if ($WholeProbes) { $started = $time.AddMilliseconds(-$e.details.elapsed_ms) }
            $probes += [pscustomobject]@{ Started = $started; Time = $time; Source = "$source -> $($e.details.target)"; Outcome = $e.outcome }
        }
    }
    $rows = @()
    for ($i = 0; $i -lt $phases.Count; $i++) {
        $start = $phases[$i].Start.AddMilliseconds($GraceMs)
        $end = [DateTimeOffset]::MaxValue
        if ($i + 1 -lt $phases.Count) { $end = $phases[$i + 1].Start }
        $inPhase = @($probes | Where-Object { $_.Started -ge $start -and $_.Time -lt $end })
        foreach ($group in ($inPhase | Group-Object Source)) {
            $rows += [pscustomobject]@{
                phase     = $phases[$i].Name
                source    = $group.Name
                connected = @($group.Group | Where-Object { $_.Outcome -eq 'connected' }).Count
                failed    = @($group.Group | Where-Object { $_.Outcome -eq 'failed' }).Count
            }
        }
    }
    $rows
}

function Get-PocCell {
    param([Parameter(Mandatory)]$Summary, [Parameter(Mandatory)][string]$Phase, [Parameter(Mandatory)][string]$Source)
    $row = @($Summary | Where-Object { $_.phase -eq $Phase -and $_.source -eq $Source })
    if ($row.Count -eq 0) { return 'none' }
    if ($row[0].connected -gt 0 -and $row[0].failed -eq 0) { return 'connected' }
    if ($row[0].failed -gt 0 -and $row[0].connected -eq 0) { return 'blocked' }
    'mixed'
}
