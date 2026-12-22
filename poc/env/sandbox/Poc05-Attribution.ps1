<#
.SYNOPSIS
PoC-05: can the endpoints of a process that hosts several services be attributed to the right service?

.DESCRIPTION
Runs inside Windows Sandbox as SYSTEM (Invoke-SandboxPoc.ps1 with -CopyPath for lab-svc.exe,
svc-inventory.exe, and PocCommon.ps1). `svc-inventory --endpoints` reads the TCP and UDP tables, asks
Windows for the owner of each endpoint, and attributes it to a service.

Test services: WardenLabA in its own process, WardenLabB and WardenLabC in one shared process. Each
keeps connections, listeners, and a UDP socket open on loopback and logs their local ports, so the true
owner is known. Connections are opened in turn by the service's own thread, by a thread pool thread,
and by one helper thread that B and C share. B and C are restarted halfway, to get new process IDs.

Windows services: their true owner is not known, except for a few well-known ports. For the others the
script only counts what Windows returns for processes with several services.

The verdict needs enough samples of every kind; every endpoint of the own process attributed to its
service and confirmed; no endpoint of the shared process called confirmed; no endpoint of a test
service called "not a service", also after its process has ended; and no attribution of an endpoint
that is older than its process. How often the shared process is attributed correctly is the
measurement, not a condition. Writes out\summary.json; exit 0 on pass.

.NOTES
Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
SPDX-License-Identifier: GPL-3.0-only
#>

#Requires -Version 5.1

[CmdletBinding()]
param([int]$Phase = 1)

. 'C:\poc\PocCommon.ps1'

$labServices = 'WardenLabA', 'WardenLabB', 'WardenLabC'
$targetPort = 5505
$minimumSamples = 10
$knownPorts = @{
    'udp4 5353' = 'Dnscache'; 'udp6 5353' = 'Dnscache'; 'udp4 5355' = 'Dnscache'; 'udp6 5355' = 'Dnscache'
    'udp4 500' = 'IKEEXT'; 'udp6 500' = 'IKEEXT'; 'udp4 4500' = 'IKEEXT'; 'udp6 4500' = 'IKEEXT'
    'udp4 68' = 'Dhcp'; 'udp6 546' = 'Dhcp'
    'udp4 1900' = 'SSDPSRV'; 'udp6 1900' = 'SSDPSRV'; 'udp4 123' = 'W32Time'; 'udp6 123' = 'W32Time'
}

trap {
    Write-PocEvent -EventName 'poc.error' -Outcome 'error' -Details @{ phase = $Phase; message = "$_"; position = $_.InvocationInfo.PositionMessage }
    exit 1
}

function Save-EndpointSnapshot {
    param([Parameter(Mandatory)][string]$Name)
    $file = Join-Path $script:PocOut "endpoints-$Name.json"
    & 'C:\poc\svc-inventory.exe' --endpoints --json | Set-Content -LiteralPath $file -Encoding UTF8
    if ($LASTEXITCODE -ne 0) { throw "svc-inventory --endpoints failed with exit code $LASTEXITCODE" }
    Write-PocEvent -EventName 'snapshot' -Outcome 'ok' -Details @{ name = $Name }
}

function Save-EndpointSeries {
    param([Parameter(Mandatory)][string]$Prefix)
    foreach ($index in 1..5) {
        Save-EndpointSnapshot -Name "$Prefix-$index"
        # Longer than one round of the three openers, so that each snapshot sees new connections.
        Start-Sleep -Milliseconds 1000
    }
}

function Get-TrueOwner {
    <# Endpoints the test services logged: "pid protocol port" to service and opener. #>
    $owners = @{}
    foreach ($file in Get-ChildItem -LiteralPath $script:PocOut -Filter 'lab-svc-*.jsonl') {
        foreach ($line in Get-Content -LiteralPath $file.FullName) {
            $e = $line | ConvertFrom-Json
            if ($e.event -eq 'endpoint' -and $e.outcome -eq 'open') { $protocol = $e.details.protocol; $kind = 'socket' }
            elseif ($e.event -eq 'probe' -and $e.outcome -eq 'connected') { $protocol = 'tcp4'; $kind = 'connection' }
            else { continue }
            $key = '{0} {1} {2}' -f $e.pid, $protocol, $e.details.local_port
            $owner = [pscustomobject]@{ service = $e.details.service; opener = $e.details.opener; kind = $kind }
            # A port that two openers used within one run cannot be judged.
            if ($owners.ContainsKey($key) -and "$($owners[$key])" -ne "$owner") { $owner = $null }
            $owners[$key] = $owner
        }
    }
    $owners
}

function Add-Count {
    param([Parameter(Mandatory)][hashtable]$Table, [Parameter(Mandatory)][string]$Key)
    if (-not $Table.ContainsKey($Key)) { $Table[$Key] = 0 }
    $Table[$Key]++
}

Write-PocEvent -EventName 'poc.start' -Outcome 'ok' -Details @{ poc = 'PoC-05'; phase = $Phase }

# The backlog completes the connections; nothing needs to accept them.
$listener = New-Object System.Net.Sockets.TcpListener ([System.Net.IPAddress]::Loopback), $targetPort
$listener.Start(1000)

foreach ($service in $labServices) {
    $mode = 'shared'
    if ($service -eq 'WardenLabA') { $mode = 'own' }
    Install-LabService -Name $service -Mode $mode -Target "127.0.0.1:$targetPort" -IntervalMs 300
    New-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$service\Parameters" -Name 'Endpoints' -PropertyType DWord -Value 1 -Force | Out-Null
}
foreach ($service in $labServices) { Start-Service -Name $service }
Start-Sleep -Seconds 2
Save-EndpointSeries -Prefix 'first'

foreach ($service in 'WardenLabB', 'WardenLabC') { Stop-LabService -Name $service }
# C starts first this time, so that it creates the shared helper thread.
foreach ($service in 'WardenLabC', 'WardenLabB') { Start-Service -Name $service }
Save-EndpointSnapshot -Name 'restart'
Start-Sleep -Seconds 2
Save-EndpointSeries -Prefix 'second'
foreach ($service in $labServices) { Stop-LabService -Name $service }
$listener.Stop()

$owners = Get-TrueOwner
$correct = @{}
$wrong = @{}
$unnamed = @{}
$confidence = @{}
$modules = @{}
$mistakes = @()
$known = @()
$windowsShared = @{}
$windowsNames = @{}
$elapsed = @()
$olderCount = 0
$olderAttributed = 0
foreach ($file in Get-ChildItem -LiteralPath $script:PocOut -Filter 'endpoints-*.json') {
    $report = Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json
    $elapsed += $report.elapsed_us
    foreach ($endpoint in $report.endpoints) {
        if ($endpoint.older_than_process) {
            $olderCount++
            if ($endpoint.service) { $olderAttributed++ }
        }
        $owner = $owners['{0} {1} {2}' -f $endpoint.process_id, $endpoint.protocol, $endpoint.local_port]
        if ($owner) {
            $hosting = 'shared'
            if ($owner.service -eq 'WardenLabA') { $hosting = 'own' }
            $group = '{0} {1} {2}' -f $hosting, $owner.kind, $owner.opener
            Add-Count -Table $confidence -Key "$hosting $($endpoint.confidence)"
            # Connections of an ended process stay listed for a while; accuracy is about living ones.
            if ($endpoint.confidence -eq 'owner_gone') { continue }
            Add-Count -Table $modules -Key "$group -> $($endpoint.module)"
            if ($endpoint.service -eq $owner.service) { Add-Count -Table $correct -Key $group }
            elseif ($endpoint.service) {
                Add-Count -Table $wrong -Key $group
                $mistakes += "$($file.BaseName) $group true=$($owner.service) said=$($endpoint.service)"
            }
            else { Add-Count -Table $unnamed -Key $group }
            continue
        }
        if (@($endpoint.hosted).Count -gt 1 -and -not (@($endpoint.hosted) -like 'WardenLab*')) {
            Add-Count -Table $windowsShared -Key $endpoint.confidence
            Add-Count -Table $windowsNames -Key ('{0} {1} {2} -> {3} (hosts {4})' -f $endpoint.protocol, $endpoint.state, $endpoint.local_port, $endpoint.module, (@($endpoint.hosted) -join ','))
            $expected = $knownPorts["$($endpoint.protocol) $($endpoint.local_port)"]
            if ($expected) { $known += [ordered]@{ port = "$($endpoint.protocol) $($endpoint.local_port)"; expected = $expected; service = $endpoint.service; correct = ($expected -eq $endpoint.service) } }
        }
    }
}

$groups = @('own socket worker', 'shared socket worker')
foreach ($opener in 'worker', 'pool', 'helper') { $groups += "own connection $opener", "shared connection $opener" }
$accuracy = [ordered]@{}
$enoughSamples = $true
foreach ($group in $groups) {
    $row = [ordered]@{ correct = [int]$correct[$group]; wrong = [int]$wrong[$group]; not_attributed = [int]$unnamed[$group] }
    $accuracy[$group] = $row
    if (($row.correct + $row.wrong + $row.not_attributed) -lt $minimumSamples) { $enoughSamples = $false }
}
$ownRows = @($groups | Where-Object { $_ -like 'own*' } | ForEach-Object { $accuracy[$_] })
$checks = [ordered]@{
    enough_samples              = $enoughSamples
    own_process_always_correct  = @($ownRows | Where-Object { $_.wrong -gt 0 -or $_.not_attributed -gt 0 }).Count -eq 0
    own_process_confirmed       = @($confidence.Keys | Where-Object { $_ -like 'own *' -and $_ -ne 'own confirmed' }).Count -eq 0
    services_always_recognized  = @($confidence.Keys | Where-Object { $_ -like '* not_a_service' }).Count -eq 0
    ended_process_seen          = $confidence.ContainsKey('shared owner_gone')
    shared_never_confirmed      = -not $confidence.ContainsKey('shared confirmed')
    older_never_attributed      = $olderAttributed -eq 0
}
$pass = -not ($checks.Values -contains $false)

$result = [ordered]@{
    poc                       = 'PoC-05'
    hypothesis                = 'One service per process is a certain attribution; in a shared process Windows names the service whose thread bound the socket, which is not always the service that asked for it'
    pass                      = $pass
    checks                    = $checks
    accuracy                  = $accuracy
    confidence                = $confidence
    names_returned            = $modules
    mistakes                  = @($mistakes | Select-Object -Unique)
    older_than_process        = $olderCount
    windows_shared_confidence = $windowsShared
    windows_shared_names      = $windowsNames
    known_ports               = $known
    snapshot_elapsed_us       = $elapsed
}
$result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $script:PocOut 'summary.json') -Encoding UTF8
Write-PocEvent -EventName 'poc.end' -Outcome ($(if ($pass) { 'pass' } else { 'fail' })) -Details @{ poc = 'PoC-05'; checks = $checks }
if ($pass) { exit 0 } else { exit 1 }
