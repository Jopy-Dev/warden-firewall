<#
.SYNOPSIS
PoC-01: does a WFP filter on one service SID block exactly that own-process service?

.DESCRIPTION
Runs inside Windows Sandbox as SYSTEM (Invoke-SandboxPoc.ps1 with -CopyPath for wfp-lab.exe,
lab-svc.exe, and PocCommon.ps1). Two test services, WardenLabA and WardenLabB, run in their own
processes with unrestricted service SIDs and connect to 8.8.4.4:443 every second. The script probes the
same target from its own process. Phases: baseline, A blocked by an ALE_USER_ID filter on A's service
SID, released. Writes out\summary.json; exit 0 when the observed behavior matches the hypothesis.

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
Write-PocEvent -EventName 'poc.start' -Outcome 'ok' -Details @{ poc = 'PoC-01'; phase = $Phase }

Install-LabService -Name 'WardenLabA' -Mode own -Target "${target}:$port"
Install-LabService -Name 'WardenLabB' -Mode own -Target "${target}:$port"
$pidA = Start-LabService -Name 'WardenLabA'
$pidB = Start-LabService -Name 'WardenLabB'
$sidsA = Write-LabToken -ProcessId $pidA -Label 'WardenLabA'
$sidsB = Write-LabToken -ProcessId $pidB -Label 'WardenLabB'

Invoke-WfpLab -Arguments @('setup') | Out-Null

Write-PocPhase -Name 'baseline'
Start-Sleep -Seconds 2
Test-PocTcp -Address $target -Port $port | Out-Null
Start-Sleep -Seconds 6

# The probes between two phases belong to neither of them.
Write-PocPhase -Name 'change'
$add = Invoke-WfpLab -Arguments @('add', '--name', 'poc01-block-A', '--layer', 'connect4', '--action', 'block',
    '--service', 'WardenLabA', '--remote-ip', $target, '--remote-port', "$port", '--protocol', 'tcp')
Write-PocPhase -Name 'blocked-A'
Start-Sleep -Seconds 2
Test-PocTcp -Address $target -Port $port | Out-Null
Start-Sleep -Seconds 6

Write-PocPhase -Name 'change'
Invoke-WfpLab -Arguments @('delete', '--name', 'poc01-block-A') | Out-Null
Write-PocPhase -Name 'released'
Start-Sleep -Seconds 2
Test-PocTcp -Address $target -Port $port | Out-Null
Start-Sleep -Seconds 6

Write-PocPhase -Name 'teardown'
Stop-LabService -Name 'WardenLabA'
Stop-LabService -Name 'WardenLabB'
Invoke-WfpLab -Arguments @('recover') | Out-Null
$remaining = Invoke-WfpLab -Arguments @('list')

$summary = @(Get-PocPhaseSummary)
$a = "WardenLabA -> ${target}:$port"
$b = "WardenLabB -> ${target}:$port"
$s = "script -> ${target}:$port"
$cells = [ordered]@{}
foreach ($p in 'baseline', 'blocked-A', 'released') {
    $cells[$p] = [ordered]@{ A = (Get-PocCell $summary $p $a); B = (Get-PocCell $summary $p $b); script = (Get-PocCell $summary $p $s) }
}
$expected = [ordered]@{
    'baseline'  = [ordered]@{ A = 'connected'; B = 'connected'; script = 'connected' }
    'blocked-A' = [ordered]@{ A = 'blocked'; B = 'connected'; script = 'connected' }
    'released'  = [ordered]@{ A = 'connected'; B = 'connected'; script = 'connected' }
}
$pass = ($pidA -ne $pidB) -and ($add.ExitCode -eq 0) -and (($cells | ConvertTo-Json -Compress) -eq ($expected | ConvertTo-Json -Compress))

$result = [ordered]@{
    poc            = 'PoC-01'
    hypothesis     = 'An ALE_USER_ID filter on a service SID blocks only that own-process service'
    pass           = $pass
    process_ids    = @{ A = $pidA; B = $pidB }
    service_sids_A = $sidsA
    service_sids_B = $sidsB
    observed       = $cells
    expected       = $expected
    counts         = $summary
    filters_left   = $remaining.Output
}
$result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $script:PocOut 'summary.json') -Encoding UTF8
Write-PocEvent -EventName 'poc.end' -Outcome ($(if ($pass) { 'pass' } else { 'fail' })) -Details @{ poc = 'PoC-01' }
if ($pass) { exit 0 } else { exit 1 }
