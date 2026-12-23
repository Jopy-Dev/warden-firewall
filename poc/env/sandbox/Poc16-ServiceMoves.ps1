<#
.SYNOPSIS
PoC-16, part 2: do service rules and labels stay right when a service moves between its own and a
shared process, when it restarts many times, and when another program gets its old process ID?

.DESCRIPTION
Runs inside Windows Sandbox as SYSTEM (Invoke-SandboxPoc.ps1 with -CopyPath for wfp-lab.exe,
lab-svc.exe, svc-inventory.exe, and PocCommon.ps1). WardenLabA is the target of one filter on its
service SID that stays unchanged from the first to the last phase. WardenLabB moves with it,
WardenLabF is the control, and WardenLabE is their partner on loopback. A and B also listen on a port
of their own, so that each has an endpoint whose owner is known.

WRITTEN BEFORE THE FIRST RUN. Expected:

own         A and B have their own processes: A blocked, B and F connected; both "independent"; both
            ports attributed as "confirmed"
changed     both are configured to share a process but not restarted: exactly as before
shared      after the restart: A and B blocked, F connected; both "shared process" and naming each
            other; both ports attributed to the right service, but only as "inferred"
own-again   moved back and restarted: as in "own"
restarts    A and B restart at least 15 times: no probe of A connects, no probe of B or F fails; a
            port or connection is never attributed to the other service
reuse       A is stopped and programs are started until one of them gets the process ID that A had.
            That program connects although the filter is still there, and is "not a service". The run
            does not count when no program gets the ID.

Measured without an expectation: how long connections of the stopped service B stay in the table of
Windows with its old process ID (0 when they are gone at once), and whether another program can get
that ID meanwhile.

Writes out\summary.json; exit 0 on pass.

.NOTES
Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
SPDX-License-Identifier: GPL-3.0-only
#>

#Requires -Version 5.1

[CmdletBinding()]
param([int]$Phase = 1)

. 'C:\poc\PocCommon.ps1'

$program = 'C:\lab\lab-svc.exe'
$curl = 'C:\Windows\System32\curl.exe'
$echoPort = 5503
$ports = [ordered]@{ WardenLabA = 5501; WardenLabB = 5502 }
$phaseSeconds = 3.5
$minimumRestarts = 15
$restartSeconds = 25
$batchSize = 16
$orphanSeconds = 10
$reuseSeconds = 40

trap {
    Write-PocEvent -EventName 'poc.error' -Outcome 'error' -Details @{ phase = $Phase; message = "$_"; position = $_.InvocationInfo.PositionMessage }
    exit 1
}

function Get-EndpointList {
    (& 'C:\poc\svc-inventory.exe' --endpoints --json | Out-String | ConvertFrom-Json).endpoints
}

function Get-PortLabel {
    <# What svc-inventory says about the listening ports of A and B, for example 'confirmed WardenLabA'. #>
    $endpoints = @(Get-EndpointList | ForEach-Object { $_ })
    foreach ($name in $ports.Keys) {
        $row = @($endpoints | Where-Object { $_.protocol -eq 'tcp4' -and $_.state -eq 'listen' -and $_.local_port -eq $ports[$name] })
        if ($row.Count -eq 1) { '{0} {1}' -f $row[0].confidence, $row[0].service } else { "$($row.Count) listeners" }
    }
}

function Get-HostingState {
    <# Status, co-hosted services, and port labels of A and B as one line each. #>
    $records = @((& 'C:\poc\svc-inventory.exe' --json | Out-String | ConvertFrom-Json).services | ForEach-Object { $_ } | Where-Object { $ports.Contains($_.name) } | Sort-Object name)
    $labels = @(Get-PortLabel)
    for ($i = 0; $i -lt $records.Count; $i++) {
        '{0}: {1}; with [{2}]; port {3}' -f $records[$i].name, $records[$i].expected_enforcement, (@($records[$i].co_hosted) -join ','), $labels[$i]
    }
}

function Switch-LabHosting {
    param([Parameter(Mandatory)][ValidateSet('own', 'share')][string]$Type)
    $mode = $Type -replace 'share', 'shared'
    foreach ($name in $ports.Keys) {
        & sc.exe config $name 'type=' $Type 'binPath=' "$program $mode" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "sc config $name failed with exit code $LASTEXITCODE" }
    }
}

function Switch-LabState {
    <# Stops or starts A and B at the same time and waits for both. #>
    param([Parameter(Mandatory)][ValidateSet('Stopped', 'Running')][string]$State, [string[]]$Name = @($ports.Keys))
    $controllers = @($Name | ForEach-Object { New-Object ServiceProcess.ServiceController $_ })
    foreach ($controller in $controllers) { if ($State -eq 'Running') { $controller.Start() } else { $controller.Stop() } }
    foreach ($controller in $controllers) {
        $controller.WaitForStatus($State, [TimeSpan]::FromSeconds(15))
        $controller.Dispose()
    }
}

function Get-LogProcessId {
    <# Process IDs of a test service in the order of its starts, from its own log. #>
    param([Parameter(Mandatory)][string]$Name)
    @(Get-Content -LiteralPath (Join-Path $script:PocOut "lab-svc-$Name.jsonl") | Where-Object { $_.Contains('"event":"service.start"') } | ForEach-Object { ($_ | ConvertFrom-Json).pid })
}

function Open-Client {
    <# A program that connects to the echo server and stays connected until it is ended. #>
    $info = New-Object Diagnostics.ProcessStartInfo $curl, "--silent telnet://127.0.0.1:$echoPort"
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    [Diagnostics.Process]::Start($info)
}

function Find-ProcessWithId {
    <# Starts programs in batches until one gets the wanted process ID, the time is over, or -While is
       false. Returns the number of starts and the program with that ID, which is still running. #>
    param([Parameter(Mandatory)][int]$Id, [Parameter(Mandatory)][int]$Seconds, [scriptblock]$While = { $true })
    $deadline = (Get-Date).AddSeconds($Seconds)
    $starts = 0
    $found = $null
    while (-not $found -and (Get-Date) -lt $deadline -and (& $While)) {
        $batch = @(for ($i = 0; $i -lt $batchSize; $i++) { Open-Client })
        $starts += $batch.Count
        foreach ($process in $batch) {
            if ($process.Id -eq $Id) { $found = $process; continue }
            $process.Kill()
            $process.WaitForExit()
            $process.Dispose()
        }
    }
    [pscustomobject]@{ Starts = $starts; Process = $found }
}

Write-PocEvent -EventName 'poc.start' -Outcome 'ok' -Details @{ poc = 'PoC-16 moves'; phase = $Phase }
New-Item -ItemType Directory -Path (Split-Path -Parent $program) -Force | Out-Null
Copy-Item -LiteralPath 'C:\poc\lab-svc.exe' -Destination $program
$probes = "tcp:127.0.0.1:$echoPort", "udp:127.0.0.1:$echoPort", "tcp-open:127.0.0.1:$echoPort"
foreach ($name in $ports.Keys) { Install-LabService -Name $name -Mode own -Executable $program -Probes $probes -ServePort $ports[$name] -IntervalMs 200 }
Install-LabService -Name 'WardenLabF' -Mode own -Executable $program -Probes $probes -IntervalMs 200
Install-LabService -Name 'WardenLabE' -Mode own -Executable $program -ServePort $echoPort
Start-LabService -Name 'WardenLabE' | Out-Null
Start-LabService -Name 'WardenLabF' | Out-Null
Switch-LabState -State Running

Invoke-RequiredWfpLab -Arguments @('setup') | Out-Null
Invoke-RequiredWfpLab -Arguments @('add', '--name', 'p16-moves', '--layer', 'connect4', '--action', 'block', '--remote-ip', '127.0.0.1', '--service', 'WardenLabA') | Out-Null

$hosting = [ordered]@{}
foreach ($step in 'own', 'changed', 'shared', 'own-again') {
    if ($step -eq 'changed') { Switch-LabHosting -Type 'share' }
    if ($step -eq 'own-again') { Switch-LabHosting -Type 'own' }
    if ($step -in 'shared', 'own-again') {
        Switch-LabState -State Stopped
        Switch-LabState -State Running
    }
    Write-PocPhase -Name $step
    Start-Sleep -Milliseconds (1000 * $phaseSeconds)
    $hosting[$step] = @(Get-HostingState)
    Write-PocPhase -Name 'change'
}

Write-PocPhase -Name 'restarts'
$labels = @{}
$restarts = 0
$deadline = (Get-Date).AddSeconds($restartSeconds)
while ((Get-Date) -lt $deadline) {
    Switch-LabState -State Stopped
    foreach ($endpoint in Get-EndpointList | ForEach-Object { $_ }) { $labels["$restarts stopped $($endpoint.protocol) $($endpoint.state) $($endpoint.local_port) $($endpoint.process_id)"] = $endpoint }
    Switch-LabState -State Running
    foreach ($endpoint in Get-EndpointList | ForEach-Object { $_ }) { $labels["$restarts running $($endpoint.protocol) $($endpoint.state) $($endpoint.local_port) $($endpoint.process_id)"] = $endpoint }
    $restarts++
}
Start-Sleep -Milliseconds 1000
Write-PocPhase -Name 'change'

# B stops with an open connection; Windows keeps listing it for a while under the old process ID.
$idOfB = (Get-LogProcessId -Name 'WardenLabB')[-1]
Switch-LabState -State Stopped -Name 'WardenLabB'
$watch = [Diagnostics.Stopwatch]::StartNew()
$orphans = New-Object Collections.Generic.List[string]
$meanwhile = Find-ProcessWithId -Id $idOfB -Seconds $orphanSeconds -While {
    $left = @(Get-EndpointList | ForEach-Object { $_ } | Where-Object { $_.process_id -eq $idOfB })
    foreach ($endpoint in $left) { $orphans.Add("$($endpoint.protocol) $($endpoint.state) $($endpoint.confidence)") }
    $left.Count -gt 0
}
$orphanMs = $watch.ElapsedMilliseconds
if ($meanwhile.Process) { $meanwhile.Process.Kill() }

Write-PocPhase -Name 'reuse'
$idOfA = (Get-LogProcessId -Name 'WardenLabA')[-1]
Switch-LabState -State Stopped -Name 'WardenLabA'
$reuse = Find-ProcessWithId -Id $idOfA -Seconds $reuseSeconds
$successor = @()
if ($reuse.Process) {
    Start-Sleep -Milliseconds 300
    $successor = @(Get-EndpointList | ForEach-Object { $_ } | Where-Object { $_.process_id -eq $idOfA } | ForEach-Object { "$($_.protocol) $($_.state) $($_.confidence)" })
    $reuse.Process.Kill()
}
$filters = (Invoke-RequiredWfpLab -Arguments @('list')) -match 'p16-moves'
Write-PocPhase -Name 'teardown'
foreach ($name in 'WardenLabF', 'WardenLabE') { Stop-LabService -Name $name }
Invoke-RequiredWfpLab -Arguments @('recover') | Out-Null

$summary = @(Get-PocPhaseSummary -GraceMs 0 -WholeProbes)
$expectedBlocked = [ordered]@{ 'own' = 'A'; 'changed' = 'A'; 'shared' = 'AB'; 'own-again' = 'A'; 'restarts' = 'A' }
$observed = [ordered]@{}
$mismatches = @()
foreach ($step in $expectedBlocked.Keys) {
    $observed[$step] = [ordered]@{}
    foreach ($letter in 'A', 'B', 'F') {
        foreach ($probe in $probes) {
            $state = Get-PocCell -Summary $summary -Phase $step -Source "WardenLab$letter -> $probe"
            $observed[$step]["$letter $probe"] = $state
            $wanted = 'connected'
            if ($expectedBlocked[$step].Contains($letter)) { $wanted = 'blocked' }
            if ($state -ne $wanted) { $mismatches += "${step}: $letter $probe is $state, expected $wanted" }
        }
    }
}

$own = 'WardenLabA: independent; with []; port confirmed WardenLabA', 'WardenLabB: independent; with []; port confirmed WardenLabB'
$shared = 'WardenLabA: shared process; with [WardenLabB]; port inferred WardenLabA', 'WardenLabB: shared process; with [WardenLabA]; port inferred WardenLabB'
$expectedHosting = @{ 'own' = $own; 'changed' = $own; 'shared' = $shared; 'own-again' = $own }
$hostingErrors = @(foreach ($step in $hosting.Keys) { if (($hosting[$step] -join '|') -ne ($expectedHosting[$step] -join '|')) { "${step}: $($hosting[$step] -join '|')" } })

# The true owner of every port that a test service logged.
$owners = @{}
foreach ($name in $ports.Keys) {
    foreach ($protocol in 'tcp4', 'tcp6', 'udp4', 'udp6') { $owners["$protocol $($ports[$name])"] = $name }
    foreach ($line in Get-Content -LiteralPath (Join-Path $script:PocOut "lab-svc-$name.jsonl")) {
        if (-not $line.Contains('tcp-open:')) { continue }
        $port = ($line | ConvertFrom-Json).details.local_port
        if ($port) { $owners["tcp4 $port"] = $name }
    }
}
$restartLabels = @{}
$wrongLabels = @()
foreach ($key in $labels.Keys) {
    $endpoint = $labels[$key]
    $owner = $owners["$($endpoint.protocol) $($endpoint.local_port)"]
    if (-not $owner) { continue }
    $restartLabels[$endpoint.confidence] = 1 + [int]$restartLabels[$endpoint.confidence]
    if ($endpoint.service -and $endpoint.service -ne $owner) { $wrongLabels += "$key is $owner, said $($endpoint.service)" }
}
$idsOfA = Get-LogProcessId -Name 'WardenLabA'
$idsOfB = Get-LogProcessId -Name 'WardenLabB'
# The second start is the one into the shared process, where both have the same process ID by design.
$sharedId = $idsOfA[1]
$passedOn = @($idsOfA | Where-Object { $_ -ne $sharedId -and $idsOfB -contains $_ } | Select-Object -Unique)
$seenAgain = @(@($idsOfA | Group-Object) + @($idsOfB | Group-Object) | Where-Object { $_.Count -gt 1 } | ForEach-Object { [int]$_.Name })
$listedMs = 0
if ($orphans.Count -gt 0) { $listedMs = $orphanMs }

$checks = [ordered]@{
    cells_as_expected         = $mismatches.Count -eq 0
    hosting_as_expected       = $hostingErrors.Count -eq 0
    enough_restarts           = $restarts -ge $minimumRestarts
    labels_seen_in_restarts   = [int]$restartLabels['confirmed'] -ge $minimumRestarts
    no_wrong_label            = $wrongLabels.Count -eq 0
    process_id_was_reused     = $null -ne $reuse.Process
    successor_connects        = $successor -contains 'tcp4 established not_a_service'
    successor_never_a_service = @($successor | Where-Object { $_ -notlike '* not_a_service' }).Count -eq 0
    filter_stayed             = $filters
}
$pass = -not ($checks.Values -contains $false)

[ordered]@{
    poc              = 'PoC-16 moves'
    hypothesis       = 'The filter follows the service SID, so it needs no change when the service moves or restarts, and a program that gets the old process ID is neither blocked nor labeled as the service'
    pass             = $pass
    checks           = $checks
    mismatches       = $mismatches
    hosting          = $hosting
    hosting_errors   = $hostingErrors
    observed         = $observed
    restarts         = [ordered]@{ count = $restarts; labels = $restartLabels; wrong = $wrongLabels; ids_of_a = $idsOfA; ids_of_b = $idsOfB }
    ids_passed_on    = $passedOn
    ids_seen_again   = $seenAgain
    orphans          = [ordered]@{ process_id = $idOfB; listed_ms = $listedMs; starts_meanwhile = $meanwhile.Starts; id_reused_meanwhile = $null -ne $meanwhile.Process; endpoints = @($orphans | Group-Object | ForEach-Object { "$($_.Name): $($_.Count)" }) }
    reuse            = [ordered]@{ process_id = $idOfA; starts = $reuse.Starts; endpoints = $successor }
} | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $script:PocOut 'summary.json') -Encoding UTF8
Write-PocEvent -EventName 'poc.end' -Outcome ($(if ($pass) { 'pass' } else { 'fail' })) -Details @{ poc = 'PoC-16 moves'; checks = $checks }
if ($pass) { exit 0 } else { exit 1 }
