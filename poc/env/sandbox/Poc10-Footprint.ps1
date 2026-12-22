<#
.SYNOPSIS
PoC-10: what the smallest useful engine and tray program cost in Rust and in C++, under equal conditions.

.DESCRIPTION
Runs inside the sandbox as SYSTEM, so every program runs in session 0, where Windows services run.
Windows never draws there and there is no taskbar, so the window views are measured on a desktop by
Measure-DesktopFootprint.ps1.

1. Startup: each program alone, five times.
2. Five rounds. In each round both engines and both tray programs run at the same time for the same
   duration. Both engines receive the same events: 1,000 blocked connections per second until the
   history of 10,000 events is full. Memory is read before and after the load.

Pass means that the measurement is valid, not that a program is small enough: every program ended
normally, both did the same work, no event was lost, and the load reached its rate.

.EXAMPLE
.\poc\env\Invoke-SandboxPoc.ps1 -PocScript .\poc\env\sandbox\Poc10-Footprint.ps1 -CopyPath .\poc\target\release\skeleton-rs.exe, .\poc\target\skeleton-cpp\skeleton-cpp.exe, .\poc\target\release\wfp-lab.exe, .\poc\env\sandbox\PocCommon.ps1, .\poc\env\sandbox\FootprintCommon.ps1

.NOTES
Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
SPDX-License-Identifier: GPL-3.0-only
#>

#Requires -Version 5.1

[CmdletBinding()]
param([int]$Phase = 1)

. 'C:\poc\PocCommon.ps1'
. 'C:\poc\FootprintCommon.ps1'

$rounds = 5
$programSeconds = 17
$loadSeconds = 11
$loadRate = 1000
$historyLimit = 10000
$views = @('tray')
$paths = @{ rs = 'C:\poc\skeleton-rs.exe'; cpp = 'C:\poc\skeleton-cpp.exe' }

trap {
    Write-PocEvent -EventName 'poc.error' -Outcome 'error' -Details @{ phase = $Phase; message = "$_"; position = $_.InvocationInfo.PositionMessage }
    exit 1
}

function Invoke-RequiredWfpLab {
    <# Runs wfp-lab and stops the PoC when the command fails; returns the output text. #>
    param([Parameter(Mandatory)][string[]]$Arguments)
    $result = Invoke-WfpLab -Arguments $Arguments
    if ($result.ExitCode -ne 0) { throw "wfp-lab $($Arguments -join ' ') failed with exit code $($result.ExitCode): $($result.Output)" }
    $result.Output
}

function Get-BfeUsage {
    $process = Get-Process -Id $bfeProcessId
    [ordered]@{ private_kb = [math]::Round($process.PrivateMemorySize64 / 1KB); cpu_ms = [int]$process.TotalProcessorTime.TotalMilliseconds }
}

function Open-RoundProgram {
    <# Starts both engines and both tray programs. #>
    param([Parameter(Mandatory)][int]$Round)
    $common = '--seconds', "$programSeconds"
    foreach ($name in 'rs', 'cpp') {
        Start-FootprintProgram -Name "$name-engine" -Path $paths[$name] -Arguments (@('engine') + $common) `
            -Log (Join-Path $script:PocOut "round$Round-$name-engine.txt")
        foreach ($view in $views) {
            Start-FootprintProgram -Name "$name-$view" -Path $paths[$name] -Arguments (@('ui', '--view', $view) + $common) `
                -Log (Join-Path $script:PocOut "round$Round-$name-$view.txt")
        }
    }
}

function Measure-Round {
    param([Parameter(Mandatory)][int]$Round)
    Write-PocPhase -Name "round-$Round"
    $bfe = [ordered]@{ before = Get-BfeUsage }
    $programs = @(Open-RoundProgram -Round $Round)
    Wait-FootprintReady -Program $programs
    Start-Sleep -Milliseconds 2700
    $early = @($programs | ForEach-Object { Get-FootprintSample -Program $_ })
    $bfe['subscribed'] = Get-BfeUsage
    $load = Invoke-RequiredWfpLab -Arguments @('load', '--target', '8.8.4.4:443', '--rate', "$loadRate", '--seconds', "$loadSeconds", '--threads', '16') | ConvertFrom-Json
    Start-Sleep -Milliseconds 700
    $late = @($programs | ForEach-Object { Get-FootprintSample -Program $_ })
    $bfe['loaded'] = Get-BfeUsage
    $end = @{}
    foreach ($program in $programs) { $end[$program.Name] = Wait-FootprintEnd -Program $program }
    $result = [pscustomobject]@{ Early = $early; Late = $late; End = $end; Load = $load; Bfe = $bfe }
    Write-PocEvent -EventName 'round' -Outcome 'ok' -Details @{ round = $Round; early = $early; late = $late; end = $end; attempts = $load.attempts; bfe = $bfe }
    $result
}

function Test-Round {
    <# The checks of one round, by name. #>
    param([Parameter(Mandatory)]$Round)
    $checks = [ordered]@{ load_reached = $Round.Load.attempts -ge ($loadRate * $loadSeconds * 0.95) }
    foreach ($name in 'rs', 'cpp') {
        $engine = $Round.End["$name-engine"]
        $checks["${name}_every_event"] = $engine['received'] -ge $Round.Load.attempts -and $engine['dropped'] -eq 0
        $checks["${name}_history_full"] = $engine['kept'] -eq $historyLimit
    }
    $checks['same_services'] = $Round.End['rs-engine']['services'] -eq $Round.End['cpp-engine']['services'] -and $Round.End['rs-engine']['services'] -gt 0
    foreach ($view in $views) { $checks["same_work_$view"] = Test-SameWork -End $Round.End -View $view }
    $checks
}

Write-PocEvent -EventName 'poc.start' -Outcome 'ok' -Details @{ poc = 'PoC-10'; phase = $Phase }
$bfeProcessId = [int](Get-CimInstance -ClassName Win32_Service -Filter "Name='BFE'").ProcessId
Invoke-RequiredWfpLab -Arguments @('recover') | Out-Null
Invoke-RequiredWfpLab -Arguments @('setup') | Out-Null
Invoke-RequiredWfpLab -Arguments @('add', '--name', 'poc10-block', '--layer', 'connect4', '--action', 'block',
    '--remote-ip', '8.8.4.4', '--remote-port', '443', '--protocol', 'tcp') | Out-Null

Write-PocPhase -Name 'startup'
$startup = Measure-Startup -Path $paths -OutFolder $script:PocOut -View $views -Runs $rounds
$results = @(foreach ($round in 1..$rounds) { Measure-Round -Round $round })
Invoke-RequiredWfpLab -Arguments @('recover') | Out-Null

$failed = @()
foreach ($index in 0..($results.Count - 1)) {
    $checks = Test-Round -Round $results[$index]
    $failed += @($checks.Keys | Where-Object { -not $checks[$_] } | ForEach-Object { "round $($index + 1): $_" })
}
$early = @($results | ForEach-Object { $_.Early })
$late = @($results | ForEach-Object { $_.Late })
$pass = $failed.Count -eq 0
$result = [ordered]@{
    poc           = 'PoC-10'
    hypothesis    = 'Rust and C++ engines with the same Windows calls differ little in memory and CPU'
    pass          = $pass
    failed_checks = $failed
    environment   = [ordered]@{ session = (Get-Process -Id $PID).SessionId; build = [Environment]::OSVersion.Version.Build; processors = [Environment]::ProcessorCount }
    file_kb       = [ordered]@{ rs = [math]::Round((Get-Item $paths.rs).Length / 1KB, 1); cpp = [math]::Round((Get-Item $paths.cpp).Length / 1KB, 1) }
    startup       = $startup
    before_load   = Get-FootprintSummary -Sample $early
    after_load    = Get-FootprintSummary -Sample $late
    attempts      = @($results | ForEach-Object { $_.Load.attempts })
    engine_end    = @($results | ForEach-Object { [ordered]@{ rs = $_.End['rs-engine']; cpp = $_.End['cpp-engine'] } })
    bfe           = @($results | ForEach-Object { $_.Bfe })
}
$result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $script:PocOut 'summary.json') -Encoding UTF8
Write-PocEvent -EventName 'poc.end' -Outcome ($(if ($pass) { 'pass' } else { 'fail' })) -Details @{ poc = 'PoC-10'; failed_checks = $failed }
if ($pass) { exit 0 } else { exit 1 }
