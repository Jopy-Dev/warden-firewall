<#
.SYNOPSIS
PoC-06: what do WFP net events and TCP/IP trace events contain, how late do they arrive, and what does
receiving them cost?

.DESCRIPTION
Runs inside Windows Sandbox as SYSTEM (Invoke-SandboxPoc.ps1 with -CopyPath for wfp-lab.exe and
PocCommon.ps1). `wfp-lab load` makes connections at a fixed rate; `wfp-lab events` or `wfp-lab etw`
receives events at the same time. Blocked load goes to 8.8.4.4:443, which a filter blocks, and
allowed load goes to loopback, so the load never leaves the sandbox. Scenarios:

no-subscriber    1,000 blocked connections/s, nobody listening: the cost baseline
idle             subscriber, no load
blocked-1k       subscriber, 1,000 blocked connections/s; also a connection that Defender Firewall
                 blocks, and a filter added and deleted by another process
blocked-10k      subscriber, up to 10,000 blocked connections/s
slow-callback    each callback takes 2 ms or more, 1,000 blocked connections/s
allowed-1k       allowed-connection events switched on, 1,000 UDP flows/s on loopback
allowed-burst    the same at 2,500 flows/s; one flow causes several events
etw-connect      TCP/IP trace, 1,000 TCP connections/s on loopback, then 100 blocked ones
etw-bulk         TCP/IP trace, one loopback connection that transfers 500 MB
killed           subscriber killed while allowed-connection events are on: is the setting left on?

The verdict needs: a load that reached at least 90 % of 1,000 blocked connections/s; one event per
blocked connection, each naming the blocking filter and at most 2 s old, also at the higher rate; allowed-connection events; the event setting restored; and both
filter changes reported. CPU and memory are measurements without a pass limit: the memory baseline
they are compared with comes later. Writes out\summary.json; exit 0 on pass.

.NOTES
Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
SPDX-License-Identifier: GPL-3.0-only
#>

#Requires -Version 5.1

[CmdletBinding()]
param([int]$Phase = 1)

. 'C:\poc\PocCommon.ps1'

$blockedTarget = '8.8.4.4:443'
$ruleName = 'poc06-block'
$maxAgeUs = 2000000
$allowKeyword = 16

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

function Get-BfeUsage {
    $process = Get-Process -Id $bfeProcessId
    [ordered]@{
        cpu_ms        = [int]$process.TotalProcessorTime.TotalMilliseconds
        private_bytes = $process.PrivateMemorySize64
        handles       = $process.HandleCount
    }
}

function Invoke-Load {
    param([Parameter(Mandatory)][string[]]$Arguments)
    Invoke-RequiredWfpLab -Arguments (@('load') + $Arguments) | ConvertFrom-Json
}

function Measure-Scenario {
    <# Runs the load while the collector receives events; returns both reports and BFE's resource use. #>
    param([Parameter(Mandatory)][string]$Name, [string[]]$Collector = @(), [scriptblock]$Load = {})
    Write-PocPhase -Name $Name
    $before = Get-BfeUsage
    $process = $null
    if ($Collector.Count -gt 0) { $process = Open-Collector -Scenario $Name -Arguments $Collector }
    $loads = @(& $Load)
    $afterLoad = Get-BfeUsage
    $report = $null
    if ($process) {
        $process.WaitForExit()
        if ($process.ExitCode -ne 0) { throw "collector $Name exited with $($process.ExitCode)" }
        $report = Get-Content -LiteralPath (Join-Path $script:PocOut "collector-$Name.json") -Raw | ConvertFrom-Json
    }
    $result = [ordered]@{ loads = $loads; collector = $report; bfe_before = $before; bfe_after_load = $afterLoad; bfe_after = (Get-BfeUsage) }
    Write-PocEvent -EventName 'scenario' -Outcome 'ok' -Details @{ name = $Name; result = $result }
    $result
}

function Get-RuleSource {
    <# The drop events of the PoC block filter in a collector report. #>
    param([Parameter(Mandatory)]$Scenario)
    foreach ($source in $Scenario.collector.sources) {
        if ($source.type -eq 'drop' -and $source.filter.PSObject.Properties['name'] -and $source.filter.name -eq $ruleName) { $source }
    }
}

Write-PocEvent -EventName 'poc.start' -Outcome 'ok' -Details @{ poc = 'PoC-06'; phase = $Phase }
$bfeProcessId = [int](Get-CimInstance -ClassName Win32_Service -Filter "Name='BFE'").ProcessId
$bfeServices = @(Get-CimInstance -ClassName Win32_Service -Filter "ProcessId=$bfeProcessId" | ForEach-Object { $_.Name })

Invoke-RequiredWfpLab -Arguments @('recover') | Out-Null
Invoke-RequiredWfpLab -Arguments @('setup') | Out-Null
Invoke-RequiredWfpLab -Arguments @('add', '--name', $ruleName, '--layer', 'connect4', '--action', 'block',
    '--remote-ip', '8.8.4.4', '--remote-port', '443', '--protocol', 'tcp') | Out-Null
New-NetFirewallRule -Name 'poc06-defender' -DisplayName 'poc06-defender' -Direction Outbound -Action Block `
    -RemoteAddress '1.1.1.1' -RemotePort 80 -Protocol TCP | Out-Null

$blockedLoad = { Invoke-Load -Arguments @('--target', $blockedTarget, '--rate', '1000', '--seconds', '5', '--threads', '16') }
$scenarios = [ordered]@{}
$scenarios['no-subscriber'] = Measure-Scenario -Name 'no-subscriber' -Load $blockedLoad
$scenarios['idle'] = Measure-Scenario -Name 'idle' -Collector 'events', '--seconds', '3'
$scenarios['blocked-1k'] = Measure-Scenario -Name 'blocked-1k' -Collector 'events', '--seconds', '7' -Load {
    Test-PocTcp -Address '1.1.1.1' -Port 80 -Label 'defender-block' | Out-Null
    Invoke-RequiredWfpLab -Arguments @('add', '--name', 'poc06-change', '--layer', 'connect4', '--action', 'block', '--remote-ip', '192.0.2.1') | Out-Null
    Invoke-RequiredWfpLab -Arguments @('delete', '--name', 'poc06-change') | Out-Null
    & $blockedLoad
}
$scenarios['blocked-10k'] = Measure-Scenario -Name 'blocked-10k' -Collector 'events', '--seconds', '7' -Load {
    Invoke-Load -Arguments @('--target', $blockedTarget, '--rate', '10000', '--seconds', '5', '--threads', '64')
}
$scenarios['slow-callback'] = Measure-Scenario -Name 'slow-callback' -Collector 'events', '--seconds', '8', '--callback-delay-ms', '2' -Load $blockedLoad
$scenarios['allowed-1k'] = Measure-Scenario -Name 'allowed-1k' -Collector 'events', '--seconds', '7', '--keywords', "$allowKeyword" -Load {
    Invoke-Load -Arguments @('--target', '127.0.0.1:5506', '--rate', '1000', '--seconds', '5', '--udp', '--listen')
}
$scenarios['allowed-burst'] = Measure-Scenario -Name 'allowed-burst' -Collector 'events', '--seconds', '5', '--keywords', "$allowKeyword" -Load {
    Invoke-Load -Arguments @('--target', '127.0.0.1:5509', '--rate', '2500', '--seconds', '3', '--threads', '8', '--udp', '--listen')
}
$scenarios['etw-connect'] = Measure-Scenario -Name 'etw-connect' -Collector 'etw', '--seconds', '8' -Load {
    Invoke-Load -Arguments @('--target', '127.0.0.1:5507', '--rate', '1000', '--seconds', '4', '--listen')
    Invoke-Load -Arguments @('--target', $blockedTarget, '--rate', '100', '--seconds', '1')
}
$scenarios['etw-bulk'] = Measure-Scenario -Name 'etw-bulk' -Collector 'etw', '--seconds', '4' -Load {
    Invoke-Load -Arguments @('--target', '127.0.0.1:5508', '--listen', '--bulk-mb', '500')
}

# Last, because it leaves the system-wide event setting changed.
$killed = Open-Collector -Scenario 'killed' -Arguments 'events', '--seconds', '60', '--keywords', "$allowKeyword"
Stop-Process -Id $killed.Id -Force
$killed.WaitForExit()
$afterKill = Measure-Scenario -Name 'after-kill' -Collector 'events', '--seconds', '1'

$sublayers = Invoke-RequiredWfpLab -Arguments @('sublayers')
$defenderSource = $null
foreach ($source in $scenarios['blocked-1k'].collector.sources) {
    if ($source.type -eq 'drop' -and "$($source.first.endpoints)" -like '*-> 1.1.1.1:80') { $defenderSource = $source }
}
$defenderSublayer = $null
if ($defenderSource) {
    foreach ($sublayer in ($sublayers | ConvertFrom-Json)) {
        if ($sublayer.key -eq $defenderSource.filter.sublayer_key) { $defenderSublayer = $sublayer }
    }
}
Remove-NetFirewallRule -Name 'poc06-defender'
Invoke-RequiredWfpLab -Arguments @('recover') | Out-Null

$rule1k = Get-RuleSource -Scenario $scenarios['blocked-1k']
$rule10k = Get-RuleSource -Scenario $scenarios['blocked-10k']
$allowed = @($scenarios['allowed-1k'].collector.sources | ForEach-Object { $_ } | Where-Object { $_.type -eq 'allow' })
$changes = @($scenarios['blocked-1k'].collector.filter_changes | ForEach-Object { $_ })
$attempts1k = $scenarios['blocked-1k'].loads[0].attempts
$attempts10k = $scenarios['blocked-10k'].loads[0].attempts
$checks = [ordered]@{
    load_reached_1k          = $attempts1k -ge 4500
    every_block_reported_1k  = ($null -ne $rule1k) -and ($rule1k.count -eq $attempts1k)
    every_block_reported_10k = ($null -ne $rule10k) -and ($rule10k.count -eq $attempts10k)
    events_within_2s_1k      = ($null -ne $rule1k) -and ($rule1k.age_us.max -le $maxAgeUs)
    events_within_2s_10k     = ($null -ne $rule10k) -and ($rule10k.age_us.max -le $maxAgeUs)
    allowed_events_received  = $allowed.Count -gt 0
    event_setting_restored   = $scenarios['allowed-1k'].collector.keywords_at_end -eq $scenarios['allowed-1k'].collector.keywords_at_start
    filter_changes_reported  = @($changes | Where-Object { $_.change -eq 'add' }).Count -ge 1 -and @($changes | Where-Object { $_.change -eq 'delete' }).Count -ge 1
}
$pass = -not ($checks.Values -contains $false)

$result = [ordered]@{
    poc                       = 'PoC-06'
    hypothesis                = 'WFP reports every blocked connection with the blocking filter within 2 s at 1,000 connections/s, at a cost a resident monitor can afford'
    pass                      = $pass
    checks                    = $checks
    processors                = [Environment]::ProcessorCount
    bfe_process_services      = $bfeServices
    setting_after_kill        = $afterKill.collector.keywords_at_start
    defender_block            = $defenderSource
    defender_block_sublayer   = $defenderSublayer
    scenarios                 = $scenarios
}
$result | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $script:PocOut 'summary.json') -Encoding UTF8
Write-PocEvent -EventName 'poc.end' -Outcome ($(if ($pass) { 'pass' } else { 'fail' })) -Details @{ poc = 'PoC-06'; checks = $checks }
if ($pass) { exit 0 } else { exit 1 }
