<#
.SYNOPSIS
PoC-08: filter lifetimes: dynamic session filters when the owning process is killed; persistent and
static filters across a restart.

.DESCRIPTION
Runs inside Windows Sandbox as SYSTEM with Invoke-SandboxPoc.ps1 -Phases 2. Probes from this script's
process to T1 8.8.4.4:443, T2 1.1.1.1:443, and T3 1.1.1.1:80.
Phase 1:
- dyn-held: `wfp-lab hold` blocks T1 in a dynamic session (provider without a service name).
- dyn-killed: that process is terminated; measures how long until the filter is gone.
- persist-set: a persistent block for T2 and a static (neither persistent nor dynamic) block for T3,
  under a persistent provider and sublayer. Then requests a restart.
Phase 2 (after the restart):
- after-restart: which filters exist; T2 should stay blocked (persistent), T3 open (static gone).
- recovered: `wfp-lab recover` removes everything; T2 open again.
Writes out\summary.json in phase 2; exit 0 when every expectation matches.

.NOTES
Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
SPDX-License-Identifier: GPL-3.0-only
#>

#Requires -Version 5.1

[CmdletBinding()]
param([int]$Phase = 1)

. 'C:\poc\PocCommon.ps1'

$targets = [ordered]@{ T1 = @('8.8.4.4', 443); T2 = @('1.1.1.1', 443); T3 = @('1.1.1.1', 80) }
function Test-PocTargetSet {
    Start-Sleep -Seconds 2
    foreach ($round in 1, 2) {
        foreach ($name in $targets.Keys) {
            Test-PocTcp -Address $targets[$name][0] -Port $targets[$name][1] -Label $name | Out-Null
        }
        Start-Sleep -Milliseconds 500
    }
}

function Get-PocFilterNameList {
    $list = Invoke-WfpLab -Arguments @('list')
    if ($list.ExitCode -ne 0) { return @() }
    # Windows PowerShell 5.1 ConvertFrom-Json emits a JSON array as ONE object (not enumerated), so
    # wrapping it in @() hides the elements; the foreach statement enumerates it instead.
    $names = New-Object System.Collections.Generic.List[string]
    foreach ($item in ($list.Output | ConvertFrom-Json)) {
        if ($null -ne $item -and $item.PSObject.Properties['name']) { $names.Add([string]$item.name) }
    }
    , $names.ToArray()
}

$boot = (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
Write-PocEvent -EventName 'poc.start' -Outcome 'ok' -Details @{ poc = 'PoC-08'; phase = $Phase; last_boot_utc = $boot }

if ($Phase -eq 1) {
    Invoke-WfpLab -Arguments @('recover') | Out-Null

    $hold = Start-Process -FilePath 'C:\poc\wfp-lab.exe' -PassThru -WindowStyle Hidden -ArgumentList @(
        'hold', '--seconds', '300', '--name', 'p08-dynamic-T1', '--layer', 'connect4', '--action', 'block',
        '--remote-ip', '8.8.4.4', '--remote-port', '443', '--protocol', 'tcp')
    $deadline = (Get-Date).AddSeconds(15)
    do { Start-Sleep -Milliseconds 200 } while (-not ((Get-PocFilterNameList) -contains 'p08-dynamic-T1') -and (Get-Date) -lt $deadline)
    Write-PocEvent -EventName 'hold.started' -Outcome 'ok' -Details @{ process_id = $hold.Id; filters = (Get-PocFilterNameList) }
    Write-PocPhase -Name 'dyn-held'
    Test-PocTargetSet

    $watch = [Diagnostics.Stopwatch]::StartNew()
    Stop-Process -Id $hold.Id -Force
    $deadline = (Get-Date).AddSeconds(15)
    do { Start-Sleep -Milliseconds 50 } while (((Get-PocFilterNameList) -contains 'p08-dynamic-T1') -and (Get-Date) -lt $deadline)
    Write-PocEvent -EventName 'hold.killed' -Outcome 'ok' -Details @{
        process_id = $hold.Id; filter_gone_after_ms = $watch.ElapsedMilliseconds; filters = (Get-PocFilterNameList)
    }
    Write-PocPhase -Name 'dyn-killed'
    Test-PocTargetSet

    Invoke-WfpLab -Arguments @('recover') | Out-Null
    Invoke-WfpLab -Arguments @('setup', '--persistent') | Out-Null
    Invoke-WfpLab -Arguments @('add', '--name', 'p08-persistent-T2', '--layer', 'connect4', '--action', 'block',
        '--remote-ip', '1.1.1.1', '--remote-port', '443', '--protocol', 'tcp', '--persistent') | Out-Null
    Invoke-WfpLab -Arguments @('add', '--name', 'p08-static-T3', '--layer', 'connect4', '--action', 'block',
        '--remote-ip', '1.1.1.1', '--remote-port', '80', '--protocol', 'tcp') | Out-Null
    Write-PocPhase -Name 'persist-set'
    Test-PocTargetSet
    Write-PocEvent -EventName 'filters.before-restart' -Outcome 'ok' -Details @{ filters = (Get-PocFilterNameList) }

    'restart' | Set-Content -LiteralPath (Join-Path $script:PocOut 'restart-requested.txt') -Encoding ASCII
    Write-PocEvent -EventName 'restart.requested' -Outcome 'ok' -Details @{}
    exit 0
}

# Phase 2: after the restart.
$after = Get-PocFilterNameList
Write-PocEvent -EventName 'filters.after-restart' -Outcome 'ok' -Details @{ filters = $after }
Write-PocPhase -Name 'after-restart'
Test-PocTargetSet

Invoke-WfpLab -Arguments @('recover') | Out-Null
Write-PocPhase -Name 'recovered'
Test-PocTargetSet
Write-PocPhase -Name 'teardown'

$events = @(Get-Content -LiteralPath (Join-Path $script:PocOut 'poc.jsonl') | ForEach-Object { $_ | ConvertFrom-Json })
$boots = @($events | Where-Object { $_.event -eq 'poc.start' } | ForEach-Object { $_.details.last_boot_utc })
$killed = @($events | Where-Object { $_.event -eq 'hold.killed' })
$summary = @(Get-PocPhaseSummary)
$cells = [ordered]@{}
foreach ($p in 'dyn-held', 'dyn-killed', 'persist-set', 'after-restart', 'recovered') {
    $row = [ordered]@{}
    foreach ($t in $targets.Keys) { $row[$t] = Get-PocCell $summary $p "$t -> $($targets[$t][0]):$($targets[$t][1])" }
    $cells[$p] = $row
}
$expected = [ordered]@{
    'dyn-held'      = [ordered]@{ T1 = 'blocked'; T2 = 'connected'; T3 = 'connected' }
    'dyn-killed'    = [ordered]@{ T1 = 'connected'; T2 = 'connected'; T3 = 'connected' }
    'persist-set'   = [ordered]@{ T1 = 'connected'; T2 = 'blocked'; T3 = 'blocked' }
    'after-restart' = [ordered]@{ T1 = 'connected'; T2 = 'blocked'; T3 = 'connected' }
    'recovered'     = [ordered]@{ T1 = 'connected'; T2 = 'connected'; T3 = 'connected' }
}
$restarted = ($boots.Count -ge 2) -and ($boots[0] -ne $boots[-1])
$mismatches = @()
foreach ($p in $expected.Keys) {
    if (($cells[$p] | ConvertTo-Json -Compress) -ne ($expected[$p] | ConvertTo-Json -Compress)) { $mismatches += $p }
}
$pass = $restarted -and ($mismatches.Count -eq 0) -and ($after -contains 'p08-persistent-T2') -and -not ($after -contains 'p08-static-T3')

$result = [ordered]@{
    poc                    = 'PoC-08'
    hypothesis             = 'Dynamic-session filters vanish when the owning process is killed; persistent filters survive a restart; static filters do not'
    pass                   = $pass
    restarted              = $restarted
    boot_times_utc         = $boots
    dynamic_filter_gone_ms = $(if ($killed.Count) { $killed[0].details.filter_gone_after_ms } else { $null })
    filters_after_restart  = $after
    mismatches             = $mismatches
    observed               = $cells
    expected               = $expected
    counts                 = $summary
}
$result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $script:PocOut 'summary.json') -Encoding UTF8
Write-PocEvent -EventName 'poc.end' -Outcome ($(if ($pass) { 'pass' } else { 'fail' })) -Details @{ poc = 'PoC-08'; mismatches = $mismatches }
if ($pass) { exit 0 } else { exit 1 }
