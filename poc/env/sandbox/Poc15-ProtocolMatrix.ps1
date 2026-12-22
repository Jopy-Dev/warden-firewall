<#
.SYNOPSIS
PoC-15: do service, application, and address filters block the same for TCP and UDP, IPv4 and IPv6,
outbound and inbound?

.DESCRIPTION
Runs inside Windows Sandbox as SYSTEM (Invoke-SandboxPoc.ps1 with -CopyPath for wfp-lab.exe,
lab-svc.exe, and PocCommon.ps1, and with -PeerScript Send-PeerTraffic.ps1). Three test services run in
their own processes: A is the target of the filters, B must never be affected, C is their partner. A
runs from its own copy of the program, so that an application filter can name it.

Every service A and B has 20 cells. "out" is traffic it starts: to C over loopback, and to a public
DNS server ("outside"). "in" is traffic it receives: from C over loopback, and from the host
("outside"). Loopback covers TCP and UDP, IPv4 and IPv6, each with a new flow per probe and with one
flow that stays open ("open"). "outside" covers TCP and UDP over IPv4 only: the sandbox has no IPv6
route, and the host has no IPv6 in the network of the sandbox.

Phases, each with the cells that must be blocked; all other cells must stay connected:
baseline            none
service-out         A's service SID, connect layers of both IP versions   all "A out" cells
service-out-v4      the same, only the IPv4 connect layer                 the IPv4 "A out" cells
service-in          A's service SID, accept layers                        all "A in" cells
app-out, app-in     the path of A's program                               as with the service SID
address-out-udp     UDP to C's loopback address and port, any program     UDP to C, of A and B
port-in-tcp         TCP to A's local port, any program                    all TCP "A in" cells
released            none
listen-existing     A's service SID, listen layers, while A listens       measured, no expectation
listen-restarted    the same after a restart of A                         all TCP "A in" cells

A filter blocks every probe, but the internet loses one now and then (5 of about 590 in the first
run). A cell of the public DNS server that must stay connected may therefore lose one probe in four;
the summary lists the losses. A blocked cell may never connect.

The verdict also needs: at least two probes per cell and phase; host and sandbox clocks at most 0.5 s
apart; and, for every blocking filter except the listen ones, a net event that names the filter, its
layer, each expected protocol, and both endpoints. Drop events without a filter ID are listed as
measured. Writes out\summary.json; exit 0 on pass.

.NOTES
Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
SPDX-License-Identifier: GPL-3.0-only
#>

#Requires -Version 5.1

[CmdletBinding()]
param([int]$Phase = 1)

. 'C:\poc\PocCommon.ps1'

$portA = 5501
$portB = 5502
$portC = 5503
$programA = 'C:\lab\lab-svc-a.exe'
$loopback = [ordered]@{ '4' = '127.0.0.1'; '6' = '[::1]' }
$phaseSeconds = 5
$collectorSeconds = 72
$maxClockOffsetMs = 500
$protocolNumber = @{ tcp = 6; udp = 17 }
$peerLog = Join-Path $script:PocOut 'peer.jsonl'

trap {
    Write-PocEvent -EventName 'poc.error' -Outcome 'error' -Details @{ phase = $Phase; message = "$_"; position = $_.InvocationInfo.PositionMessage }
    exit 1
}

function Get-LoopbackProbe {
    <# The eight loopback probes of one server port, as a table from cell suffix to target. #>
    param([Parameter(Mandatory)][int]$Port)
    $probes = [ordered]@{}
    foreach ($version in $loopback.Keys) {
        foreach ($protocol in 'tcp', 'udp') {
            $probes["$protocol$version"] = "${protocol}:$($loopback[$version]):$Port"
            $probes["$protocol$version open"] = "$protocol-open:$($loopback[$version]):$Port"
        }
    }
    $probes
}

function Get-CellSource {
    <# All cells, as a table from cell name to the probe source in the phase summary. #>
    $cells = [ordered]@{}
    foreach ($service in @(@('A', $portA), @('B', $portB))) {
        $name, $port = $service
        $toC = Get-LoopbackProbe -Port $portC
        foreach ($key in $toC.Keys) { $cells["$name out $key"] = "WardenLab$name -> $($toC[$key])" }
        foreach ($protocol in $outside.Keys) { $cells["$name out ${protocol}4 outside"] = "WardenLab$name -> $($outside[$protocol])" }
        $fromC = Get-LoopbackProbe -Port $port
        foreach ($key in $fromC.Keys) { $cells["$name in $key"] = "WardenLabC -> $($fromC[$key])" }
        foreach ($protocol in 'tcp', 'udp') { $cells["$name in ${protocol}4 outside"] = "peer -> ${protocol}:sandbox:$port" }
    }
    $cells
}

function Add-CaseFilter {
    param([Parameter(Mandatory)]$Case)
    foreach ($filter in $Case.Filters) {
        Invoke-RequiredWfpLab -Arguments (@('add', '--name', "p15-$($Case.Name)-$($filter[0])", '--action', 'block', '--layer') + $filter) | Out-Null
    }
}

function Clear-CaseFilter {
    param([Parameter(Mandatory)]$Case)
    foreach ($filter in $Case.Filters) {
        Invoke-RequiredWfpLab -Arguments @('delete', '--name', "p15-$($Case.Name)-$($filter[0])") | Out-Null
    }
}

function Wait-PeerEvent {
    param([Parameter(Mandatory)][string]$EventName, [int]$TimeoutSeconds = 20)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        if (Test-Path -LiteralPath $peerLog) {
            $line = Select-String -LiteralPath $peerLog -Pattern "`"event`":`"$EventName`"" | Select-Object -First 1
            if ($line) { return ($line.Line | ConvertFrom-Json) }
        }
        Start-Sleep -Milliseconds 100
    } while ((Get-Date) -lt $deadline)
    throw "no $EventName from the peer on the host within $TimeoutSeconds s; was -PeerScript given?"
}

function Test-FilterEvent {
    <# True when net events name this filter with its layer, both endpoints, and every expected protocol. #>
    param([Parameter(Mandatory)]$Report, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Layer, [Parameter(Mandatory)][string[]]$Protocol)
    $found = @{}
    foreach ($source in $Report.sources) {
        if ($source.type -ne 'drop' -or -not $source.filter.PSObject.Properties['name'] -or $source.filter.name -ne $Name) { continue }
        $isV6 = "$($source.first.endpoints)".StartsWith('[')
        if ($source.filter.layer -eq $Layer -and $source.first.endpoints -and $isV6 -eq $Layer.EndsWith('6')) { $found[[int]$source.protocol] = $true }
    }
    @($Protocol | Where-Object { -not $found.ContainsKey($protocolNumber[$_]) }).Count -eq 0
}

$outside = [ordered]@{ tcp = 'tcp:8.8.4.4:443'; udp = 'udp:8.8.4.4:53' }
$service = '--service', 'WardenLabA'
$app = '--app', $programA
$both = 'tcp', 'udp'
$toC = '--remote-port', "$portC", '--protocol', 'udp'
$portRule = '--local-port', "$portA", '--protocol', 'tcp'
$cases = @(
    @{ Name = 'baseline'; Filters = @(); Blocked = '^$'; Protocols = @() }
    @{ Name = 'service-out'; Filters = @((@('connect4') + $service), (@('connect6') + $service)); Blocked = '^A out '; Protocols = $both }
    @{ Name = 'service-out-v4'; Filters = @(, (@('connect4') + $service)); Blocked = '^A out (tcp|udp)4'; Protocols = $both }
    @{ Name = 'service-in'; Filters = @((@('accept4') + $service), (@('accept6') + $service)); Blocked = '^A in '; Protocols = $both }
    @{ Name = 'app-out'; Filters = @((@('connect4') + $app), (@('connect6') + $app)); Blocked = '^A out '; Protocols = $both }
    @{ Name = 'app-in'; Filters = @((@('accept4') + $app), (@('accept6') + $app)); Blocked = '^A in '; Protocols = $both }
    @{ Name = 'address-out-udp'; Filters = @((@('connect4', '--remote-ip', '127.0.0.1') + $toC), (@('connect6', '--remote-ip', '::1') + $toC)); Blocked = '^[AB] out udp[46]( open)?$'; Protocols = @('udp') }
    @{ Name = 'port-in-tcp'; Filters = @((@('accept4') + $portRule), (@('accept6') + $portRule)); Blocked = '^A in tcp'; Protocols = @('tcp') }
    @{ Name = 'released'; Filters = @(); Blocked = '^$'; Protocols = @() }
)
$listenCase = @{ Name = 'listen'; Filters = @((@('listen4') + $service), (@('listen6') + $service)) }

Write-PocEvent -EventName 'poc.start' -Outcome 'ok' -Details @{ poc = 'PoC-15'; phase = $Phase }
New-Item -ItemType Directory -Path (Split-Path -Parent $programA) -Force | Out-Null
Copy-Item -LiteralPath 'C:\poc\lab-svc.exe' -Destination $programA
foreach ($protocol in $both) {
    New-NetFirewallRule -DisplayName "warden-poc15-$protocol" -Direction Inbound -Action Allow -Protocol $protocol -LocalPort $portA, $portB -Profile Any | Out-Null
}
$probesOfA = @((Get-LoopbackProbe -Port $portC).Values) + @($outside.Values)
$probesOfC = @((Get-LoopbackProbe -Port $portA).Values) + @((Get-LoopbackProbe -Port $portB).Values)
Install-LabService -Name 'WardenLabA' -Mode own -Executable $programA -ServePort $portA -Probes $probesOfA -IntervalMs 400
Install-LabService -Name 'WardenLabB' -Mode own -ServePort $portB -Probes $probesOfA -IntervalMs 400
Install-LabService -Name 'WardenLabC' -Mode own -ServePort $portC -Probes $probesOfC -IntervalMs 400
$processIds = [ordered]@{}
foreach ($name in 'WardenLabC', 'WardenLabB', 'WardenLabA') { $processIds[$name] = Start-LabService -Name $name }

$address = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' })[0].IPAddress
$requestFile = Join-Path $script:PocOut 'peer-request.json'
@{ run_id = $env:WARDEN_POC_RUN_ID; address = $address; ports = @($portA, $portB); guest_unix_ms = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() } |
    ConvertTo-Json | Set-Content -LiteralPath "$requestFile.tmp" -Encoding ASCII
Move-Item -LiteralPath "$requestFile.tmp" -Destination $requestFile
$peerReady = Wait-PeerEvent -EventName 'peer.ready'

Invoke-RequiredWfpLab -Arguments @('setup') | Out-Null
$collector = Open-Collector -Scenario 'events' -Arguments 'events', '--seconds', "$collectorSeconds"
foreach ($case in $cases) {
    Add-CaseFilter -Case $case
    Write-PocPhase -Name $case.Name
    Start-Sleep -Seconds $phaseSeconds
    # The probes between two phases belong to neither of them.
    Write-PocPhase -Name 'change'
    Clear-CaseFilter -Case $case
}
Add-CaseFilter -Case $listenCase
Write-PocPhase -Name 'listen-existing'
Start-Sleep -Seconds $phaseSeconds
Write-PocPhase -Name 'change'
Stop-LabService -Name 'WardenLabA'
$processIds['WardenLabA restarted'] = Start-LabService -Name 'WardenLabA'
Write-PocPhase -Name 'listen-restarted'
Start-Sleep -Seconds $phaseSeconds
Write-PocPhase -Name 'teardown'
$collectorCovered = -not $collector.HasExited

New-Item -ItemType File -Path (Join-Path $script:PocOut 'peer-stop.txt') -Force | Out-Null
Wait-PeerEvent -EventName 'peer.end' | Out-Null
foreach ($name in 'WardenLabA', 'WardenLabB', 'WardenLabC') { Stop-LabService -Name $name }
$collector.WaitForExit()
$report = Get-Content -LiteralPath (Join-Path $script:PocOut 'collector-events.json') -Raw | ConvertFrom-Json
Invoke-RequiredWfpLab -Arguments @('recover') | Out-Null

$rows = @{}
foreach ($row in Get-PocPhaseSummary -ExtraFile $peerLog) { $rows["$($row.phase)|$($row.source)"] = $row }
$sources = Get-CellSource
$expectations = @($cases) + @(@{ Name = 'listen-restarted'; Blocked = '^A in tcp' })
$observed = [ordered]@{}
$mismatches = @()
$internetLosses = @()
$fewest = [int]::MaxValue
foreach ($expectation in $expectations + @(@{ Name = 'listen-existing'; Blocked = $null })) {
    $result = [ordered]@{ blocked = @(); connected = 0; other = @() }
    foreach ($cell in $sources.Keys) {
        $row = $rows["$($expectation.Name)|$($sources[$cell])"]
        $state = 'none'
        if ($row) {
            $fewest = [Math]::Min($fewest, $row.connected + $row.failed)
            $state = Get-PocCell -Summary @($row) -Phase $row.phase -Source $row.source
            if ($state -eq 'mixed' -and $cell -like '* out * outside' -and 3 * $row.failed -le $row.connected) {
                $state = 'connected'
                $internetLosses += "$($expectation.Name): $cell lost $($row.failed) of $($row.connected + $row.failed)"
            }
        }
        else { $fewest = 0 }
        if ($state -eq 'blocked') { $result.blocked += $cell }
        elseif ($state -eq 'connected') { $result.connected++ }
        else { $result.other += "$cell $state" }
        if ($null -eq $expectation.Blocked) { continue }
        $wanted = 'connected'
        if ($cell -match $expectation.Blocked) { $wanted = 'blocked' }
        if ($state -ne $wanted) { $mismatches += "$($expectation.Name): $cell is $state, expected $wanted" }
    }
    $observed[$expectation.Name] = $result
}
$eventGaps = @(foreach ($case in $cases) {
        foreach ($filter in $case.Filters) {
            $name = "p15-$($case.Name)-$($filter[0])"
            if (-not (Test-FilterEvent -Report $report -Name $name -Layer $filter[0] -Protocol $case.Protocols)) { $name }
        }
    })
$checks = [ordered]@{
    cells_as_expected        = $mismatches.Count -eq 0
    two_probes_per_cell      = $fewest -ge 2
    clocks_agree             = [Math]::Abs($peerReady.details.clock_offset_ms) -le $maxClockOffsetMs
    collector_covered_run    = $collectorCovered
    no_event_dropped         = $report.dropped_by_queue -eq 0
    every_filter_has_event   = $eventGaps.Count -eq 0
    own_processes            = @($processIds.Values | Sort-Object -Unique).Count -eq $processIds.Count
}
$pass = -not ($checks.Values -contains $false)
$unnamedDrops = @($report.sources | ForEach-Object { $_ } | Where-Object { $_.type -eq 'drop' -and $_.filter_id -eq 0 })
$listenEvents = @($report.sources | ForEach-Object { $_ } | Where-Object { $_.filter.PSObject.Properties['name'] -and $_.filter.name -like 'p15-listen-*' })

[ordered]@{
    poc             = 'PoC-15'
    hypothesis      = 'A filter on a service, a program, or an address blocks exactly its target for TCP and UDP, IPv4 and IPv6, outbound and inbound, also on flows that are already open'
    pass            = $pass
    checks          = $checks
    mismatches      = $mismatches
    filters_without_event = $eventGaps
    fewest_probes   = $fewest
    internet_losses = $internetLosses
    clock_offset_ms = $peerReady.details.clock_offset_ms
    process_ids     = $processIds
    observed        = $observed
    measured_only   = 'listen-existing'
    listen_events   = $listenEvents
    drops_without_filter = $unnamedDrops
} | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $script:PocOut 'summary.json') -Encoding UTF8
Write-PocEvent -EventName 'poc.end' -Outcome ($(if ($pass) { 'pass' } else { 'fail' })) -Details @{ poc = 'PoC-15'; checks = $checks }
if ($pass) { exit 0 } else { exit 1 }
