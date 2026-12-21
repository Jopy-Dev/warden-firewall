<#
.SYNOPSIS
PoC-07: filter precedence inside warden's sublayer and against Windows Defender Firewall rules.

.DESCRIPTION
Runs inside Windows Sandbox as SYSTEM. Probes from this script's process to T1 8.8.4.4:443,
T2 1.1.1.1:443, and T3 1.1.1.1:80. Phases:
- baseline
- weights-permit-over-block: warden block T1 (weight 10) and permit T1 (weight 20): highest weight decides
- weights-block-only: the permit removed
- or-and: one filter with two remote addresses (same field: OR) and port 443 (other field: AND)
- wdf-block: a Defender Firewall outbound block rule for T1
- wdf-block-soft-permit: plus a warden soft permit for T1
- wdf-block-hard-permit: plus a warden hard permit (clear action right) for T1 instead (measured, no expectation)
- wdf-allow-warden-block: a Defender Firewall allow rule and a warden block for T2
Records every sublayer with its weight. Writes out\summary.json; exit 0 when every phase with an
expectation matches.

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

function Add-WardenFilter {
    param([string]$Name, [string]$Action, [string]$Address, [int]$Port, [string[]]$Extra = @())
    Invoke-WfpLab -Arguments (@('add', '--name', $Name, '--layer', 'connect4', '--action', $Action,
            '--remote-ip', $Address, '--remote-port', "$Port", '--protocol', 'tcp') + $Extra)
}

Write-PocEvent -EventName 'poc.start' -Outcome 'ok' -Details @{ poc = 'PoC-07'; phase = $Phase }
Invoke-WfpLab -Arguments @('recover') | Out-Null
$setup = Invoke-WfpLab -Arguments @('setup')
$sublayers = (Invoke-WfpLab -Arguments @('sublayers')).Output | ConvertFrom-Json

Write-PocPhase -Name 'baseline'
Test-PocTargetSet

Add-WardenFilter -Name 'p07-block-T1' -Action block -Address '8.8.4.4' -Port 443 -Extra @('--weight', '10') | Out-Null
Add-WardenFilter -Name 'p07-permit-T1' -Action permit -Address '8.8.4.4' -Port 443 -Extra @('--weight', '20') | Out-Null
Write-PocPhase -Name 'weights-permit-over-block'
Test-PocTargetSet

Invoke-WfpLab -Arguments @('delete', '--name', 'p07-permit-T1') | Out-Null
Write-PocPhase -Name 'weights-block-only'
Test-PocTargetSet
Invoke-WfpLab -Arguments @('delete', '--name', 'p07-block-T1') | Out-Null

Add-WardenFilter -Name 'p07-or-and' -Action block -Address '8.8.4.4,1.1.1.1' -Port 443 | Out-Null
Write-PocPhase -Name 'or-and'
Test-PocTargetSet
Invoke-WfpLab -Arguments @('delete', '--name', 'p07-or-and') | Out-Null

New-NetFirewallRule -DisplayName 'warden-poc-wdf-block-T1' -Direction Outbound -Action Block -Protocol TCP `
    -RemoteAddress '8.8.4.4' -RemotePort 443 -Profile Any | Out-Null
Write-PocEvent -EventName 'wdf.rule' -Outcome 'added' -Details @{ name = 'warden-poc-wdf-block-T1'; action = 'block'; target = '8.8.4.4:443' }
Write-PocPhase -Name 'wdf-block'
Test-PocTargetSet

Add-WardenFilter -Name 'p07-soft-permit-T1' -Action permit -Address '8.8.4.4' -Port 443 | Out-Null
Write-PocPhase -Name 'wdf-block-soft-permit'
Test-PocTargetSet
Invoke-WfpLab -Arguments @('delete', '--name', 'p07-soft-permit-T1') | Out-Null

Add-WardenFilter -Name 'p07-hard-permit-T1' -Action permit -Address '8.8.4.4' -Port 443 -Extra @('--hard') | Out-Null
Write-PocPhase -Name 'wdf-block-hard-permit'
Test-PocTargetSet
Invoke-WfpLab -Arguments @('delete', '--name', 'p07-hard-permit-T1') | Out-Null
Remove-NetFirewallRule -DisplayName 'warden-poc-wdf-block-T1'

New-NetFirewallRule -DisplayName 'warden-poc-wdf-allow-T2' -Direction Outbound -Action Allow -Protocol TCP `
    -RemoteAddress '1.1.1.1' -RemotePort 443 -Profile Any | Out-Null
Write-PocEvent -EventName 'wdf.rule' -Outcome 'added' -Details @{ name = 'warden-poc-wdf-allow-T2'; action = 'allow'; target = '1.1.1.1:443' }
Add-WardenFilter -Name 'p07-block-T2' -Action block -Address '1.1.1.1' -Port 443 | Out-Null
Write-PocPhase -Name 'wdf-allow-warden-block'
Test-PocTargetSet

Write-PocPhase -Name 'teardown'
Remove-NetFirewallRule -DisplayName 'warden-poc-wdf-allow-T2'
Invoke-WfpLab -Arguments @('recover') | Out-Null

$summary = @(Get-PocPhaseSummary)
$phaseNames = 'baseline', 'weights-permit-over-block', 'weights-block-only', 'or-and', 'wdf-block',
'wdf-block-soft-permit', 'wdf-block-hard-permit', 'wdf-allow-warden-block'
$cells = [ordered]@{}
foreach ($p in $phaseNames) {
    $row = [ordered]@{}
    foreach ($t in $targets.Keys) {
        $row[$t] = Get-PocCell $summary $p "$t -> $($targets[$t][0]):$($targets[$t][1])"
    }
    $cells[$p] = $row
}
$expected = [ordered]@{
    'baseline'                  = [ordered]@{ T1 = 'connected'; T2 = 'connected'; T3 = 'connected' }
    'weights-permit-over-block' = [ordered]@{ T1 = 'connected'; T2 = 'connected'; T3 = 'connected' }
    'weights-block-only'        = [ordered]@{ T1 = 'blocked'; T2 = 'connected'; T3 = 'connected' }
    'or-and'                    = [ordered]@{ T1 = 'blocked'; T2 = 'blocked'; T3 = 'connected' }
    'wdf-block'                 = [ordered]@{ T1 = 'blocked'; T2 = 'connected'; T3 = 'connected' }
    'wdf-block-soft-permit'     = [ordered]@{ T1 = 'blocked'; T2 = 'connected'; T3 = 'connected' }
    'wdf-allow-warden-block'    = [ordered]@{ T1 = 'connected'; T2 = 'blocked'; T3 = 'connected' }
}
$mismatches = @()
foreach ($p in $expected.Keys) {
    if (($cells[$p] | ConvertTo-Json -Compress) -ne ($expected[$p] | ConvertTo-Json -Compress)) { $mismatches += $p }
}
$pass = $mismatches.Count -eq 0

$result = [ordered]@{
    poc                 = 'PoC-07'
    hypothesis          = 'Highest weight decides inside a sublayer; same-field conditions OR, different fields AND; a soft permit does not override a Defender Firewall block; a warden block applies despite a Defender Firewall allow'
    pass                = $pass
    mismatches          = $mismatches
    observed            = $cells
    expected            = $expected
    measured_only       = 'wdf-block-hard-permit'
    warden_sublayer     = ($setup.Output | ConvertFrom-Json)
    sublayers           = @($sublayers | Sort-Object -Property weight -Descending)
    counts              = $summary
}
$result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $script:PocOut 'summary.json') -Encoding UTF8
Write-PocEvent -EventName 'poc.end' -Outcome ($(if ($pass) { 'pass' } else { 'fail' })) -Details @{ poc = 'PoC-07'; mismatches = $mismatches }
if ($pass) { exit 0 } else { exit 1 }
