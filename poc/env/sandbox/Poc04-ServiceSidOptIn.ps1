<#
.SYNOPSIS
PoC-04: is giving a service without a service SID an unrestricted SID effective, safe, and exactly
reversible?

.DESCRIPTION
Runs inside Windows Sandbox as SYSTEM with Invoke-SandboxPoc.ps1 -Phases 3 and -CopyPath for
wfp-lab.exe, lab-svc.exe, svc-inventory.exe, and PocCommon.ps1. The SID type is changed with
`sc.exe sidtype` and read back with svc-inventory (QueryServiceConfig2W).

Test services, all created with SID type none: WardenLabA in its own process, WardenLabB and
WardenLabC in one shared process. A and B are opted in; C never is. While probing, block filters on
the service SIDs of A and B exist, so "blocked" means that the process token holds the SID.
Windows services: every installed own-process or share-process service with SID type none is opted in
as well, to see whether real services still start. Services hosted in lsass.exe are tested apart,
without a restart: in the run of 2026-12-23 all six failed to start with error 1290
(ERROR_INCOMPATIBLE_SERVICE_SID_TYPE) after the change, the Security Accounts Manager included.

Phase 1: the lsass.exe test (per stopped service: opt in, start, revert, start); the running-host
test (change B while the shared process already runs for C, then start B); then the probe windows
none (no SID), changed-running (SID set, process not restarted), changed-service-restart.
Phase 2, after a restart: changed-rebooted, released (filters deleted), then the revert to SID type
none, reverted-service-restart.
Phase 3, after a second restart: reverted-rebooted; compares the configuration with the original.

Microsoft Learn (SERVICE_SID_INFO, read 2026-12-23) says a change takes effect at the next system
start, so the two service-restart probes are measurements and do not decide the verdict.

The verdict needs: lsass.exe services that start again after the revert, filters without effect before the change and after the revert, filters effective
after the first restart, connectivity without filters, no Windows service that stops working, and a
registry configuration identical to the original. Writes out\summary.json in phase 3; exit 0 on pass.

.NOTES
Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
SPDX-License-Identifier: GPL-3.0-only
#>

#Requires -Version 5.1

[CmdletBinding()]
param([int]$Phase = 1)

. 'C:\poc\PocCommon.ps1'

$targetIp = '8.8.4.4'
$target = "${targetIp}:443"
$labServices = 'WardenLabA', 'WardenLabB', 'WardenLabC'
$optedInLab = 'WardenLabA', 'WardenLabB'
$probeSeconds = 3

trap {
    Write-PocEvent -EventName 'poc.error' -Outcome 'error' -Details @{ phase = $Phase; message = "$_"; position = $_.InvocationInfo.PositionMessage }
    exit 1
}

function Save-PocJson {
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)]$Value)
    $Value | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $script:PocOut $Name) -Encoding UTF8
}

function Read-PocJson {
    param([Parameter(Mandatory)][string]$Name)
    Get-Content -LiteralPath (Join-Path $script:PocOut $Name) -Raw | ConvertFrom-Json
}

function Get-SidTypeMap {
    <# Service name to SID type for every own-process and share-process service, read through the service API. #>
    $inventory = (& 'C:\poc\svc-inventory.exe' --json | Out-String) | ConvertFrom-Json
    $map = @{}
    foreach ($service in $inventory.services) {
        if ($service.kind -in 'own process', 'share process') { $map[$service.name] = $service.sid_type }
    }
    $map
}

function Get-ConfigSnapshot {
    <# Every value of the service key and its Security subkey as "path|name|kind|data" lines. #>
    param([Parameter(Mandatory)][string[]]$Name)
    $snapshot = [ordered]@{}
    foreach ($service in $Name) {
        $lines = New-Object System.Collections.Generic.List[string]
        foreach ($sub in '', '\Security') {
            $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SYSTEM\CurrentControlSet\Services\$service$sub")
            if ($null -eq $key) { continue }
            foreach ($valueName in ($key.GetValueNames() | Sort-Object)) {
                $kind = $key.GetValueKind($valueName)
                $data = $key.GetValue($valueName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                if ($kind -eq 'Binary') { $data = [BitConverter]::ToString($data) }
                $lines.Add(('{0}|{1}|{2}|{3}' -f $sub, $valueName, $kind, ($data -join ';')))
            }
            $key.Dispose()
        }
        $snapshot[$service] = $lines.ToArray()
    }
    $snapshot
}

function Compare-ConfigSnapshot {
    <# One line per registry value that was added, removed, or changed. #>
    param([Parameter(Mandatory)]$Before, [Parameter(Mandatory)]$After)
    foreach ($property in $Before.PSObject.Properties) {
        $old = @($property.Value)
        $new = @($After.PSObject.Properties[$property.Name].Value)
        foreach ($line in $old) { if ($new -cnotcontains $line) { "$($property.Name): removed $line" } }
        foreach ($line in $new) { if ($old -cnotcontains $line) { "$($property.Name): added $line" } }
    }
}

function Invoke-SidTypeChange {
    param([Parameter(Mandatory)][string[]]$Name, [Parameter(Mandatory)][ValidateSet('unrestricted', 'none')][string]$SidType)
    $failures = @()
    foreach ($service in $Name) {
        $text = (& sc.exe sidtype $service $SidType 2>&1 | Out-String).Trim()
        if ($LASTEXITCODE -ne 0) {
            $failures += $service
            Write-PocEvent -EventName 'sidtype.change' -Outcome 'error' -Details @{ name = $service; sid_type = $SidType; exit_code = $LASTEXITCODE; output = $text }
        }
    }
    Write-PocEvent -EventName 'sidtype.changed' -Outcome 'ok' -Details @{ sid_type = $SidType; requested = $Name.Count; failed = $failures }
    , $failures
}

function Invoke-ServiceStartRequest {
    <# Asks the SCM to start each service; the result is read later by Get-ServiceHealth. #>
    param([string[]]$Name = @())
    foreach ($service in $Name) {
        $watch = [Diagnostics.Stopwatch]::StartNew()
        & sc.exe start $service 2>&1 | Out-Null
        Write-PocEvent -EventName 'windows-service.start-request' -Outcome 'ok' -Details @{ name = $service; exit_code = $LASTEXITCODE; elapsed_ms = $watch.ElapsedMilliseconds }
    }
}

function Test-LsassService {
    <# For each stopped lsass.exe service: opt in, start, revert, start again. Returns the start exit codes. #>
    param([string[]]$Name = @())
    foreach ($service in $Name) {
        if ((Get-Service -Name $service).Status -ne 'Stopped') { continue }
        Invoke-SidTypeChange -Name $service -SidType unrestricted | Out-Null
        & sc.exe start $service 2>&1 | Out-Null
        $changedCode = $LASTEXITCODE
        Invoke-SidTypeChange -Name $service -SidType none | Out-Null
        & sc.exe start $service 2>&1 | Out-Null
        $result = [ordered]@{ name = $service; start_exit_with_sid = $changedCode; start_exit_after_revert = $LASTEXITCODE }
        Write-PocEvent -EventName 'lsass-service.test' -Outcome 'ok' -Details $result
        [pscustomobject]$result
    }
}

function Test-RunningHost {
    <# Changes the SID type of the stopped service B while its shared process runs for C, and returns
       the exit codes of starting B: after the change, after a restart of the process, after the revert. #>
    $codes = [ordered]@{}
    Start-Service -Name 'WardenLabC'
    foreach ($step in 'changed_host_running', 'changed_host_restarted', 'reverted_host_running') {
        switch ($step) {
            'changed_host_running' { Invoke-SidTypeChange -Name 'WardenLabB' -SidType unrestricted | Out-Null }
            'changed_host_restarted' { Stop-LabService -Name 'WardenLabC'; Start-Service -Name 'WardenLabC' }
            'reverted_host_running' { Invoke-SidTypeChange -Name 'WardenLabB' -SidType none | Out-Null }
        }
        & sc.exe start WardenLabB 2>&1 | Out-Null
        $codes[$step] = $LASTEXITCODE
        if ($codes[$step] -eq 0) { (Get-Service -Name 'WardenLabB').WaitForStatus('Running', '00:00:10') }
        Stop-LabService -Name 'WardenLabB'
    }
    Stop-LabService -Name 'WardenLabC'
    Write-PocEvent -EventName 'running-host.test' -Outcome 'ok' -Details $codes
    $codes
}

function Get-ServiceHealth {
    param([string[]]$Name = @())
    $health = [ordered]@{}
    foreach ($service in (Get-CimInstance -ClassName Win32_Service | Where-Object { $Name -contains $_.Name } | Sort-Object Name)) {
        $health[$service.Name] = [ordered]@{ state = $service.State; exit_code = $service.ExitCode; process_id = $service.ProcessId }
    }
    $health
}

function Compare-ServiceHealth {
    <# Services that ran before and no longer run, or that now report a different failure code. #>
    param([Parameter(Mandatory)]$Before, [Parameter(Mandatory)]$After)
    foreach ($property in $Before.PSObject.Properties) {
        $old = $property.Value
        $new = $After.PSObject.Properties[$property.Name].Value
        $stopped = $old.state -eq 'Running' -and $new.state -ne 'Running'
        $failed = $new.exit_code -ne 0 -and $new.exit_code -ne $old.exit_code
        if ($stopped -or $failed) {
            '{0}: {1}/{2} -> {3}/{4}' -f $property.Name, $old.state, $old.exit_code, $new.state, $new.exit_code
        }
    }
}

function Write-ScmProblem {
    <# Logs warnings and errors of the Service Control Manager since the last boot. #>
    param([Parameter(Mandatory)][datetime]$Since)
    $filter = @{ LogName = 'System'; ProviderName = 'Service Control Manager'; Level = 1, 2, 3; StartTime = $Since }
    foreach ($item in @(Get-WinEvent -FilterHashtable $filter -ErrorAction SilentlyContinue)) {
        Write-PocEvent -EventName 'scm.problem' -Outcome 'observed' -Details @{ id = $item.Id; time = $item.TimeCreated.ToUniversalTime().ToString('o'); message = $item.Message }
    }
}

function Write-LabTokenSet {
    <# Starts the test services in the given order and logs which service SIDs each process token holds. #>
    param([Parameter(Mandatory)][string]$Label, [string[]]$StartOrder = @())
    foreach ($service in $StartOrder) { Start-Service -Name $service }
    # One query for all three: each WMI service query takes about 1 s in the sandbox.
    $processIds = [ordered]@{}
    foreach ($service in (Get-CimInstance -ClassName Win32_Service -Filter "Name LIKE 'WardenLab%'" | Sort-Object Name)) {
        $processIds[$service.Name] = [int]$service.ProcessId
    }
    $sids = [ordered]@{}
    foreach ($service in $labServices) {
        $sids[$service] = @(Write-LabToken -ProcessId $processIds[$service] -Label "$Label $service" | ForEach-Object { ($_ -split ' S-1-')[0] })
    }
    Write-PocEvent -EventName 'lab.tokens' -Outcome 'ok' -Details @{
        label = $Label; start_order = ($StartOrder -join ','); process_ids = $processIds; service_sids = $sids
    }
}

function Restart-LabServiceSet {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string]$Label, [Parameter(Mandatory)][string[]]$StartOrder)
    if (-not $PSCmdlet.ShouldProcess($Label, 'Restart the test services')) { return }
    foreach ($service in $labServices) { Stop-LabService -Name $service }
    Write-LabTokenSet -Label $Label -StartOrder $StartOrder
}

function Add-LabBlockFilter {
    Invoke-WfpLab -Arguments @('recover') | Out-Null
    Invoke-WfpLab -Arguments @('setup') | Out-Null
    foreach ($service in $optedInLab) {
        Invoke-WfpLab -Arguments @('add', '--name', "poc04-block-$service", '--layer', 'connect4', '--action', 'block',
            '--service', $service, '--remote-ip', $targetIp, '--remote-port', '443', '--protocol', 'tcp') | Out-Null
    }
}

function Invoke-ProbeWindow {
    param([Parameter(Mandatory)][string]$Name)
    Write-PocPhase -Name $Name
    Start-Sleep -Seconds 2
    Test-PocTcp -Address $targetIp -Port 443 | Out-Null
    Start-Sleep -Seconds ($probeSeconds - 2)
    # Service restarts after this point must not count for the window.
    Write-PocPhase -Name "after-$Name"
}

function Request-SandboxRestart {
    'restart' | Set-Content -LiteralPath (Join-Path $script:PocOut 'restart-requested.txt') -Encoding ASCII
    Write-PocEvent -EventName 'restart.requested' -Outcome 'ok' -Details @{ after_phase = $Phase }
}

$bootTime = (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime
Write-PocEvent -EventName 'poc.start' -Outcome 'ok' -Details @{ poc = 'PoC-04'; phase = $Phase; last_boot_utc = $bootTime.ToUniversalTime().ToString('o') }

if ($Phase -eq 1) {
    Install-LabService -Name 'WardenLabA' -Mode own -Target $target -IntervalMs 250 -NoServiceSid
    Install-LabService -Name 'WardenLabB' -Mode shared -Target $target -IntervalMs 250 -NoServiceSid
    Install-LabService -Name 'WardenLabC' -Mode shared -Target $target -IntervalMs 250 -NoServiceSid

    $types = Get-SidTypeMap
    $withoutSid = @($types.Keys | Where-Object { $types[$_] -eq 'none' -and $labServices -notcontains $_ } | Sort-Object)
    $lsassServices = @($withoutSid | Where-Object { (Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$_").ImagePath -match '\\lsass\.exe' })
    $windowsServices = @($withoutSid | Where-Object { $lsassServices -notcontains $_ })
    Save-PocJson -Name 'windows-services.json' -Value ([ordered]@{ names = $windowsServices; lsass = $lsassServices })
    Save-PocJson -Name 'config-original.json' -Value (Get-ConfigSnapshot -Name ($labServices + $withoutSid))
    Write-PocEvent -EventName 'windows-services.selected' -Outcome 'ok' -Details @{ names = $windowsServices; lsass = $lsassServices }
    Save-PocJson -Name 'lsass-test.json' -Value ([ordered]@{ results = @(Test-LsassService -Name $lsassServices) })
    Save-PocJson -Name 'running-host.json' -Value (Test-RunningHost)
    Invoke-ServiceStartRequest -Name $windowsServices

    Add-LabBlockFilter
    Write-LabTokenSet -Label 'none' -StartOrder $labServices
    Invoke-ProbeWindow -Name 'none'

    Invoke-SidTypeChange -Name $optedInLab -SidType unrestricted | Out-Null
    Write-LabTokenSet -Label 'changed-running'
    Invoke-ProbeWindow -Name 'changed-running'

    # C, which keeps SID type none, starts the shared process.
    Restart-LabServiceSet -Label 'changed-service-restart' -StartOrder 'WardenLabA', 'WardenLabC', 'WardenLabB'
    Invoke-ProbeWindow -Name 'changed-service-restart'

    Save-PocJson -Name 'health-original.json' -Value (Get-ServiceHealth -Name $windowsServices)
    $refused = Invoke-SidTypeChange -Name $windowsServices -SidType unrestricted
    Save-PocJson -Name 'refused.json' -Value ([ordered]@{ names = $refused })
    Write-ScmProblem -Since $bootTime
    Request-SandboxRestart
    exit 0
}

$selection = Read-PocJson -Name 'windows-services.json'
$windowsServices = @($selection.names)
$refused = @((Read-PocJson -Name 'refused.json').names)
$allServices = $labServices + $windowsServices + @($selection.lsass)
Invoke-ServiceStartRequest -Name $windowsServices
Add-LabBlockFilter

if ($Phase -eq 2) {
    $types = Get-SidTypeMap
    $notApplied = @($optedInLab + $windowsServices | Where-Object { $refused -notcontains $_ -and $types[$_] -ne 'unrestricted' })
    # B, which has the new SID type, starts the shared process.
    Write-LabTokenSet -Label 'changed-rebooted' -StartOrder $labServices
    Invoke-ProbeWindow -Name 'changed-rebooted'
    foreach ($service in $optedInLab) { Invoke-WfpLab -Arguments @('delete', '--name', "poc04-block-$service") | Out-Null }
    Invoke-ProbeWindow -Name 'released'

    $health = Get-ServiceHealth -Name $windowsServices
    Save-PocJson -Name 'health-changed.json' -Value $health
    $withoutSid = @()
    foreach ($service in ($health.Keys | Where-Object { $health[$_].state -eq 'Running' -and $refused -notcontains $_ })) {
        $sids = @(Write-LabToken -ProcessId $health[$service].process_id -Label "windows $service")
        if (-not ($sids -match ('^NT SERVICE\\{0} ' -f [regex]::Escape($service)))) { $withoutSid += $service }
    }
    Save-PocJson -Name 'changed.json' -Value ([ordered]@{ not_applied = $notApplied; running_without_own_sid = $withoutSid })
    Write-ScmProblem -Since $bootTime

    $revertRefused = Invoke-SidTypeChange -Name ($optedInLab + @($windowsServices | Where-Object { $refused -notcontains $_ })) -SidType none
    Save-PocJson -Name 'revert-refused.json' -Value ([ordered]@{ names = $revertRefused })
    Add-LabBlockFilter
    Restart-LabServiceSet -Label 'reverted-service-restart' -StartOrder $labServices
    Invoke-ProbeWindow -Name 'reverted-service-restart'
    Request-SandboxRestart
    exit 0
}

# Phase 3: after the second restart.
$types = Get-SidTypeMap
$notReverted = @($allServices | Where-Object { $types[$_] -ne 'none' })
Write-LabTokenSet -Label 'reverted-rebooted' -StartOrder $labServices
Invoke-ProbeWindow -Name 'reverted-rebooted'
Save-PocJson -Name 'health-reverted.json' -Value (Get-ServiceHealth -Name $windowsServices)
Save-PocJson -Name 'config-reverted.json' -Value (Get-ConfigSnapshot -Name $allServices)
Write-ScmProblem -Since $bootTime
Invoke-WfpLab -Arguments @('recover') | Out-Null

$summary = @(Get-PocPhaseSummary -GraceMs 1000)
$cells = [ordered]@{}
$verdictWindows = [ordered]@{
    'none' = 'connected'; 'changed-running' = 'connected'; 'changed-rebooted' = 'blocked'
    'released' = 'connected'; 'reverted-rebooted' = 'connected'
}
$mismatches = @()
foreach ($window in 'none', 'changed-running', 'changed-service-restart', 'changed-rebooted', 'released', 'reverted-service-restart', 'reverted-rebooted') {
    $cells[$window] = [ordered]@{}
    foreach ($service in $labServices) {
        $cells[$window][$service] = Get-PocCell $summary $window "$service -> $target"
        if ($verdictWindows.Contains($window) -and $cells[$window][$service] -ne $verdictWindows[$window]) { $mismatches += "$window $service" }
    }
    $cells[$window]['script'] = Get-PocCell $summary $window "script -> $target"
    if ($cells[$window]['script'] -ne 'connected') { $mismatches += "$window script" }
}

$tokens = [ordered]@{}
$boots = @()
foreach ($line in Get-Content -LiteralPath (Join-Path $script:PocOut 'poc.jsonl')) {
    $e = $line | ConvertFrom-Json
    if ($e.event -eq 'lab.tokens') { $tokens[$e.details.label] = $e.details.service_sids }
    if ($e.event -eq 'poc.start') { $boots += $e.details.last_boot_utc }
}
$changed = Read-PocJson -Name 'changed.json'
$lsassResults = @((Read-PocJson -Name 'lsass-test.json').results)
$configDifferences = @(Compare-ConfigSnapshot -Before (Read-PocJson 'config-original.json') -After (Read-PocJson 'config-reverted.json'))
$brokenByChange = @(Compare-ServiceHealth -Before (Read-PocJson 'health-original.json') -After (Read-PocJson 'health-changed.json'))
$brokenAfterRevert = @(Compare-ServiceHealth -Before (Read-PocJson 'health-original.json') -After (Read-PocJson 'health-reverted.json'))

$checks = [ordered]@{
    restarted_twice          = @($boots | Select-Object -Unique).Count -eq 3
    filters_as_expected      = $mismatches.Count -eq 0
    lsass_start_after_revert = @($lsassResults | Where-Object { $_.start_exit_after_revert -ne 0 }).Count -eq 0
    change_applied           = @($changed.not_applied).Count -eq 0
    windows_services_work    = $brokenByChange.Count -eq 0
    sid_type_reverted        = $notReverted.Count -eq 0
    configuration_identical  = $configDifferences.Count -eq 0
}
$pass = -not ($checks.Values -contains $false)

Save-PocJson -Name 'summary.json' -Value ([ordered]@{
        poc                             = 'PoC-04'
        hypothesis                      = 'An unrestricted service SID can be added to a service without one; it takes effect after a restart, breaks no service, and reverts exactly'
        pass                            = $pass
        checks                          = $checks
        boot_times_utc                  = $boots
        mismatches                      = $mismatches
        observed                        = $cells
        token_service_sids              = $tokens
        lsass_services                  = $lsassResults
        running_host_start_exit_codes   = Read-PocJson -Name 'running-host.json'
        windows_services                = $windowsServices
        windows_services_refused        = $refused
        revert_refused                  = @((Read-PocJson -Name 'revert-refused.json').names)
        not_applied                     = @($changed.not_applied)
        running_without_own_sid         = @($changed.running_without_own_sid)
        not_reverted                    = $notReverted
        broken_by_change                = $brokenByChange
        different_after_revert          = $brokenAfterRevert
        configuration_differences_count = $configDifferences.Count
        # True when the revert left nothing but an explicit "none" that was absent before.
        only_sid_type_none_added        = @($configDifferences | Where-Object { $_ -notlike '*: added |ServiceSidType|DWord|0' }).Count -eq 0
        configuration_differences       = $configDifferences
        counts                          = $summary
    })
Write-PocEvent -EventName 'poc.end' -Outcome ($(if ($pass) { 'pass' } else { 'fail' })) -Details @{ poc = 'PoC-04'; checks = $checks }
if ($pass) { exit 0 } else { exit 1 }
