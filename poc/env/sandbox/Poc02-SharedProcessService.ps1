<#
.SYNOPSIS
PoC-02: what does a service SID filter do when services share one process?

.DESCRIPTION
Runs inside Windows Sandbox as SYSTEM. WardenLabA and WardenLabB share one lab-svc.exe process;
WardenLabC runs alone as a control. All three connect to 8.8.4.4:443 every second. The script records
the shared process token (which service SIDs it holds), then blocks A's SID, releases, blocks B's SID,
and releases. Hypothesis: the token holds both SIDs, so blocking either
service blocks both co-hosted services, and the control is unaffected. Writes out\summary.json;
exit 0 when the observation matches the hypothesis. Either outcome is a valid measurement.

.NOTES
Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
SPDX-License-Identifier: GPL-3.0-only
#>

#Requires -Version 5.1

[CmdletBinding()]
param([int]$Phase = 1)

. 'C:\poc\PocCommon.ps1'

$target = '8.8.4.4'
$port = 443
Write-PocEvent -EventName 'poc.start' -Outcome 'ok' -Details @{ poc = 'PoC-02'; phase = $Phase }

Install-LabService -Name 'WardenLabA' -Mode shared -Target "${target}:$port"
Install-LabService -Name 'WardenLabB' -Mode shared -Target "${target}:$port"
Install-LabService -Name 'WardenLabC' -Mode own -Target "${target}:$port"
$pidA = Start-LabService -Name 'WardenLabA'
$pidB = Start-LabService -Name 'WardenLabB'
$pidC = Start-LabService -Name 'WardenLabC'
$sharedSids = Write-LabToken -ProcessId $pidA -Label 'shared A+B'
$controlSids = Write-LabToken -ProcessId $pidC -Label 'control C'

Invoke-WfpLab -Arguments @('setup') | Out-Null
$common = @('--layer', 'connect4', '--action', 'block', '--remote-ip', $target, '--remote-port', "$port", '--protocol', 'tcp')

Write-PocPhase -Name 'baseline'
Start-Sleep -Seconds 8

# The probes between two phases belong to neither of them.
Write-PocPhase -Name 'change'
$addA = Invoke-WfpLab -Arguments (@('add', '--name', 'poc02-block-A', '--service', 'WardenLabA') + $common)
Write-PocPhase -Name 'blocked-A'
Start-Sleep -Seconds 8

Write-PocPhase -Name 'change'
Invoke-WfpLab -Arguments @('delete', '--name', 'poc02-block-A') | Out-Null
Write-PocPhase -Name 'released-1'
Start-Sleep -Seconds 8

Write-PocPhase -Name 'change'
$addB = Invoke-WfpLab -Arguments (@('add', '--name', 'poc02-block-B', '--service', 'WardenLabB') + $common)
Write-PocPhase -Name 'blocked-B'
Start-Sleep -Seconds 8

Write-PocPhase -Name 'change'
Invoke-WfpLab -Arguments @('delete', '--name', 'poc02-block-B') | Out-Null
Write-PocPhase -Name 'released-2'
Start-Sleep -Seconds 8

Write-PocPhase -Name 'teardown'
foreach ($n in 'WardenLabA', 'WardenLabB', 'WardenLabC') { Stop-LabService -Name $n }
Invoke-WfpLab -Arguments @('recover') | Out-Null

$summary = @(Get-PocPhaseSummary)
$cells = [ordered]@{}
foreach ($p in 'baseline', 'blocked-A', 'released-1', 'blocked-B', 'released-2') {
    $cells[$p] = [ordered]@{
        A = (Get-PocCell $summary $p "WardenLabA -> ${target}:$port")
        B = (Get-PocCell $summary $p "WardenLabB -> ${target}:$port")
        C = (Get-PocCell $summary $p "WardenLabC -> ${target}:$port")
    }
}
$expected = [ordered]@{
    'baseline'   = [ordered]@{ A = 'connected'; B = 'connected'; C = 'connected' }
    'blocked-A'  = [ordered]@{ A = 'blocked'; B = 'blocked'; C = 'connected' }
    'released-1' = [ordered]@{ A = 'connected'; B = 'connected'; C = 'connected' }
    'blocked-B'  = [ordered]@{ A = 'blocked'; B = 'blocked'; C = 'connected' }
    'released-2' = [ordered]@{ A = 'connected'; B = 'connected'; C = 'connected' }
}
$shared = ($pidA -eq $pidB) -and ($pidA -ne $pidC)
$cellsMatch = ($cells | ConvertTo-Json -Compress) -eq ($expected | ConvertTo-Json -Compress)
$pass = $shared -and ($addA.ExitCode -eq 0) -and ($addB.ExitCode -eq 0) -and $cellsMatch

$result = [ordered]@{
    poc                 = 'PoC-02'
    hypothesis          = 'A service SID filter in a shared process affects every co-hosted service whose SID is in the token'
    pass                = $pass
    shared_process      = $shared
    process_ids         = @{ A = $pidA; B = $pidB; C = $pidC }
    shared_token_sids   = $sharedSids
    control_token_sids  = $controlSids
    observed            = $cells
    expected            = $expected
    counts              = $summary
}
$result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $script:PocOut 'summary.json') -Encoding UTF8
Write-PocEvent -EventName 'poc.end' -Outcome ($(if ($pass) { 'pass' } else { 'fail' })) -Details @{ poc = 'PoC-02' }
if ($pass) { exit 0 } else { exit 1 }
