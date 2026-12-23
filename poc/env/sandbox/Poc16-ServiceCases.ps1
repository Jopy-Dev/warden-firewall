<#
.SYNOPSIS
PoC-16, part 1: do service rules hit the right traffic when a service runs under another account,
impersonates one, starts a program, or leaves its traffic to BITS or the DNS Client?

.DESCRIPTION
Runs inside Windows Sandbox as SYSTEM (Invoke-SandboxPoc.ps1 with -CopyPath for wfp-lab.exe,
lab-svc.exe, svc-inventory.exe, and PocCommon.ps1). Six test services, each in its own process:

A  LocalSystem      runs from its own copy of the program; also impersonates NetworkService, starts
                    curl.exe, transfers a file with BITS, and looks up names
B  LocalService     plain probes
C  NetworkService   plain probes, and transfers a file with BITS
D  LocalService     plain probes, with a restricted service SID
E  LocalSystem      their partner on loopback: echo server, HTTP server, DNS server
F  LocalSystem      control: plain probes and name lookups; no filter names it

Cells: "tcp" and "udp" are plain probes. "@socket", "@use", and "@both" are probes of A that
impersonate NetworkService while the socket is created, while it connects and sends, or both.
"tcp-open@both" keeps its connection open. "child" is curl.exe started by the service, "bits" is a
BITS transfer, "dns" is a lookup of a new name that only E's server can answer.

Every filter blocks at the IPv4 connect layer and only towards 127.0.0.1.

Expected; all cells not named must stay connected. Values marked * were measured in the first run,
because Microsoft's documentation does not give them; all others were written down before it:
baseline             nothing blocked
account-localservice B's service SID            all cells of B
account-restricted   D's service SID            all cells of D
account-network      C's service SID            C tcp, udp, bits*
own-sid              A's service SID            A tcp, udp, child, @use*, bits*; not A @socket*, @both*
user                 the SID of NetworkService  C tcp, udp, bits*; A @socket*, @both*; every dns (the
                                                DNS Client runs as NetworkService)
own-sid-app          A's service SID and A's    A tcp, udp, @use*; not A child
                     program path together
own-app              A's program path alone     every tcp and udp cell of A; not A child, not A bits
own-sid-other-app    A's service SID and the    nothing blocked
                     path of another program
dns-client           the DNS Client's SID       every dns
bits-service         the SID of BITS            nothing blocked*
bits-owner           svchost.exe and the SID    A bits
                     of LocalSystem together
released             nothing blocked

The first run (2026-12-24, 00:37) did not count: a blocked lookup took 12 s, longer than a phase, so
the dns cells had no result. A lookup now ends after 2 s. It also refuted two expectations: that a
rule does not reach the BITS transfers of its service, and that Windows names BITS as the owner of
their connections. own-app and bits-owner were added, with their expectations, after that run. The
second run (00:42) did not count either: every cell was as expected, but two phases of 6.5 s were too
short for enough complete probes.

The verdict also needs:
- at least two complete probes per cell and phase, one for a BITS cell; a probe counts for a phase
  only when it both started and ended inside it. BITS cells are judged only in the long phases,
  because a blocked transfer is given up only after several seconds;
- no failed logon or impersonation;
- a net event for every filter that blocked something, and none for the others;
- during the baseline, every endpoint of a known owner is attributed to the process that opened it:
  A's impersonated connections to A, lookups to the DNS Client, and curl.exe to no service; at least
  five of each. For BITS transfers only the certainty is judged: no other service may be "confirmed".

Writes out\summary.json; exit 0 on pass.

.NOTES
Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
SPDX-License-Identifier: GPL-3.0-only
#>

#Requires -Version 5.1

[CmdletBinding()]
param([int]$Phase = 1)

. 'C:\poc\PocCommon.ps1'

$labFolder = 'C:\lab'
$logFolder = Join-Path $labFolder 'log'
$programA = Join-Path $labFolder 'lab-svc-a.exe'
$programOther = Join-Path $labFolder 'lab-svc.exe'
$echoPort = 5503
$httpPort = 5580
$zone = 'warden.test'
$networkServiceSid = 'S-1-5-20'
$localSystemSid = 'S-1-5-18'
# Added to the length of all phases: what adding and deleting the filters takes.
$collectorMarginSeconds = 12
$minimumSamples = 5

trap {
    Write-PocEvent -EventName 'poc.error' -Outcome 'error' -Details @{ phase = $Phase; message = "$_"; position = $_.InvocationInfo.PositionMessage }
    exit 1
}

function Join-Table {
    <# One ordered table with the entries of several. #>
    param([Parameter(Mandatory)][object[]]$Table)
    $joined = [ordered]@{}
    foreach ($part in $Table) { foreach ($key in $part.Keys) { $joined[$key] = $part[$key] } }
    $joined
}

$echo = "127.0.0.1:$echoPort"
$http = "http://127.0.0.1:$httpPort"
$plain = [ordered]@{ tcp = "tcp:$echo"; udp = "udp:$echo" }
$impersonated = [ordered]@{}
foreach ($transport in 'tcp', 'udp') {
    foreach ($stage in 'socket', 'use', 'both') { $impersonated["$transport@$stage"] = "$transport@${stage}:$echo" }
}
$impersonated['tcp-open@both'] = "tcp-open@both:$echo"
$probes = [ordered]@{
    A = Join-Table $plain, $impersonated, ([ordered]@{ child = "child:$http"; bits = "bits:$http"; dns = "dns:$zone" })
    B = $plain
    C = Join-Table $plain, @{ bits = "bits:$http" }
    D = $plain
    F = Join-Table $plain, @{ dns = "dns:$zone" }
}
$accounts = @{ B = 'NT AUTHORITY\LocalService'; C = 'NT AUTHORITY\NetworkService'; D = 'NT AUTHORITY\LocalService' }

$loopback = '--layer', 'connect4', '--action', 'block', '--remote-ip', '127.0.0.1'
$ownSid = '--service', 'WardenLabA'
# Blocked is a pattern for cell names; Seconds is the length of the phase. A blocked transfer takes 3.1 s,
# a blocked lookup 2 s, and one that starts just before a phase is lost, so phases with such cells last
# 7.5 s. BITS cells are judged only in phases of at least $bitsSeconds.
$bitsSeconds = 6
$svchost = 'C:\Windows\System32\svchost.exe'
$cases = @(
    @{ Name = 'baseline'; Filter = $null; Blocked = '^$'; Seconds = 7 }
    @{ Name = 'account-localservice'; Filter = @('--service', 'WardenLabB'); Blocked = '^B '; Seconds = 3.5 }
    @{ Name = 'account-restricted'; Filter = @('--service', 'WardenLabD'); Blocked = '^D '; Seconds = 3.5 }
    @{ Name = 'account-network'; Filter = @('--service', 'WardenLabC'); Blocked = '^C '; Seconds = 7.5 }
    @{ Name = 'own-sid'; Filter = $ownSid; Blocked = '^A (tcp|udp|(tcp|udp)@use|child|bits)$'; Seconds = 7.5 }
    @{ Name = 'user'; Filter = @('--sid', $networkServiceSid); Blocked = '^(C .*|A .*@(socket|both)|[AF] dns)$'; Seconds = 7.5 }
    @{ Name = 'own-sid-app'; Filter = ($ownSid + @('--app', $programA)); Blocked = '^A (tcp|udp)(@use)?$'; Seconds = 4 }
    @{ Name = 'own-app'; Filter = @('--app', $programA); Blocked = '^A (tcp|udp)'; Seconds = 7.5 }
    @{ Name = 'own-sid-other-app'; Filter = ($ownSid + @('--app', $programOther)); Blocked = '^$'; Seconds = 3.5 }
    @{ Name = 'dns-client'; Filter = @('--service', 'Dnscache'); Blocked = '^[AF] dns$'; Seconds = 7.5 }
    @{ Name = 'bits-service'; Filter = @('--service', 'BITS'); Blocked = '^$'; Seconds = 7.5 }
    @{ Name = 'bits-owner'; Filter = @('--app', $svchost, '--sid', $localSystemSid); Blocked = '^A bits$'; Seconds = 7.5 }
    @{ Name = 'released'; Filter = $null; Blocked = '^$'; Seconds = 5 }
)

function Get-ServiceEvent {
    <# All events with one name from the logs of the test services. #>
    param([Parameter(Mandatory)][string]$Name)
    foreach ($file in Get-ChildItem -LiteralPath $script:PocOut -Filter 'lab-svc-*.jsonl') {
        foreach ($line in Get-Content -LiteralPath $file.FullName) {
            if ($line.Contains("`"event`":`"$Name`"")) { $line | ConvertFrom-Json }
        }
    }
}

function Get-TrueOwner {
    <# The kind of traffic behind each local port, from the logs of the services that made or answered it. #>
    $owners = @{}
    foreach ($request in Get-ServiceEvent -Name 'answer') {
        $kind = 'dns'
        if ($request.details.protocol -eq 'http') {
            $kind = 'child'
            if ($request.details.agent -like 'Microsoft BITS*') { $kind = 'bits' }
        }
        $table = 'tcp4'
        if ($kind -eq 'dns') { $table = 'udp4' }
        $owners["$table $($request.details.peer_port)"] = $kind
    }
    foreach ($probe in Get-ServiceEvent -Name 'probe') {
        if ($probe.details.target -like 'tcp-open@*' -and $probe.details.local_port) { $owners["tcp4 $($probe.details.local_port)"] = 'impersonated' }
    }
    $owners
}

function Measure-Attribution {
    <# What svc-inventory said about the endpoints whose owner is known, per kind of traffic. #>
    $owners = Get-TrueOwner
    $said = @{}
    foreach ($file in Get-ChildItem -LiteralPath $script:PocOut -Filter 'endpoints-*.json') {
        foreach ($endpoint in (Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json).endpoints) {
            $kind = $owners["$($endpoint.protocol) $($endpoint.local_port)"]
            if (-not $kind) { continue }
            $key = '{0}: {1} {2}' -f $kind, $endpoint.confidence, $endpoint.service
            $said[$key.TrimEnd()] = 1 + [int]$said[$key.TrimEnd()]
        }
    }
    $said
}

Write-PocEvent -EventName 'poc.start' -Outcome 'ok' -Details @{ poc = 'PoC-16 cases'; phase = $Phase }
New-Item -ItemType Directory -Path $logFolder -Force | Out-Null
Copy-Item -LiteralPath 'C:\poc\lab-svc.exe' -Destination $programA
Copy-Item -LiteralPath 'C:\poc\lab-svc.exe' -Destination $programOther

foreach ($letter in $probes.Keys) {
    $options = @{ Name = "WardenLab$letter"; Mode = 'own'; Executable = $programOther; Probes = @($probes[$letter].Values); IntervalMs = 400; LogFolder = $logFolder }
    if ($letter -eq 'A') { $options.Executable = $programA }
    if ($accounts.ContainsKey($letter)) { $options.Account = $accounts[$letter] }
    if ($letter -eq 'D') { $options.SidType = 'restricted' }
    Install-LabService @options
}
Install-LabService -Name 'WardenLabE' -Mode own -Executable $programOther -ServePort $echoPort -LogFolder $logFolder `
    -Responders "http:127.0.0.1:$httpPort", 'dns:127.0.0.1:53'
# A service with a restricted SID can write only where its own SID may.
foreach ($account in 'NT AUTHORITY\LocalService', 'NT AUTHORITY\NetworkService', 'NT SERVICE\WardenLabD') {
    & icacls.exe $logFolder /grant "${account}:(OI)(CI)M" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed for $account with exit code $LASTEXITCODE" }
}
Add-DnsClientNrptRule -Namespace ".$zone" -NameServers '127.0.0.1'
Clear-DnsClientCache

$processIds = [ordered]@{}
foreach ($letter in 'E', 'A', 'B', 'C', 'D', 'F') { $processIds[$letter] = Start-LabService -Name "WardenLab$letter" }
$tokens = [ordered]@{}
foreach ($letter in 'A', 'B', 'C', 'D') { $tokens[$letter] = Write-LabToken -ProcessId $processIds[$letter] -Label $letter }

$collectorSeconds = [int][Math]::Ceiling(($cases | ForEach-Object { $_.Seconds } | Measure-Object -Sum).Sum) + $collectorMarginSeconds
Invoke-RequiredWfpLab -Arguments @('setup') | Out-Null
$collector = Open-Collector -Scenario 'events' -Arguments 'events', '--seconds', "$collectorSeconds"
foreach ($case in $cases) {
    if ($case.Filter) { Invoke-RequiredWfpLab -Arguments (@('add', '--name', "p16-$($case.Name)") + $loopback + $case.Filter) | Out-Null }
    Write-PocPhase -Name $case.Name
    $end = (Get-Date).AddSeconds($case.Seconds)
    if ($case.Name -eq 'baseline') {
        $snapshot = 0
        while ((Get-Date) -lt $end) {
            $snapshot++
            & 'C:\poc\svc-inventory.exe' --endpoints --json | Set-Content -LiteralPath (Join-Path $script:PocOut "endpoints-$snapshot.json") -Encoding UTF8
        }
    }
    else { Start-Sleep -Milliseconds (1000 * $case.Seconds) }
    # The probes between two phases belong to neither of them.
    Write-PocPhase -Name 'change'
    if ($case.Filter) { Invoke-RequiredWfpLab -Arguments @('delete', '--name', "p16-$($case.Name)") | Out-Null }
}
Write-PocPhase -Name 'teardown'
$collectorCovered = -not $collector.HasExited
foreach ($letter in 'A', 'B', 'C', 'D', 'F', 'E') { Stop-LabService -Name "WardenLab$letter" }
$collector.WaitForExit()
Invoke-RequiredWfpLab -Arguments @('recover') | Out-Null
Copy-Item -Path (Join-Path $logFolder '*.jsonl') -Destination $script:PocOut

$report = Get-Content -LiteralPath (Join-Path $script:PocOut 'collector-events.json') -Raw | ConvertFrom-Json
$rows = @{}
foreach ($row in Get-PocPhaseSummary -GraceMs 0 -WholeProbes) { $rows["$($row.phase)|$($row.source)"] = $row }
$observed = [ordered]@{}
$mismatches = @()
$tooFew = @()
foreach ($case in $cases) {
    $blocked = @()
    foreach ($letter in $probes.Keys) {
        foreach ($name in $probes[$letter].Keys) {
            if ($name -eq 'bits' -and $case.Seconds -lt $bitsSeconds) { continue }
            $cell = "$letter $name"
            $row = $rows["$($case.Name)|WardenLab$letter -> $($probes[$letter][$name])"]
            $state = 'none'
            $count = 0
            if ($row) {
                $count = $row.connected + $row.failed
                $state = Get-PocCell -Summary @($row) -Phase $row.phase -Source $row.source
            }
            $needed = 2
            if ($name -eq 'bits') { $needed = 1 }
            if ($count -lt $needed) { $tooFew += "$($case.Name): $cell has $count" }
            if ($state -eq 'blocked') { $blocked += $cell }
            $wanted = 'connected'
            if ($cell -match $case.Blocked) { $wanted = 'blocked' }
            if ($state -ne $wanted) { $mismatches += "$($case.Name): $cell is $state, expected $wanted" }
        }
    }
    $observed[$case.Name] = $blocked
}

$eventErrors = @()
$identities = [ordered]@{}
foreach ($case in $cases | Where-Object { $_.Filter }) {
    $sources = @($report.sources | ForEach-Object { $_ } | Where-Object { $_.type -eq 'drop' -and $_.filter.PSObject.Properties['name'] -and $_.filter.name -eq "p16-$($case.Name)" })
    $identities[$case.Name] = @($sources | ForEach-Object { $_.identities } | ForEach-Object { '{0} as {1}: {2}' -f (Split-Path -Leaf $_.app), $_.user, $_.count })
    if (($sources.Count -gt 0) -ne ($observed[$case.Name].Count -gt 0)) { $eventErrors += "$($case.Name): $($sources.Count) event sources, $($observed[$case.Name].Count) blocked cells" }
}

$attribution = Measure-Attribution
$expectedOwner = [ordered]@{ impersonated = '^confirmed WardenLabA$'; bits = '^(confirmed BITS|inferred .+|unattributed)$'; dns = '^(confirmed|inferred) Dnscache$'; child = '^not_a_service$' }
$attributionErrors = @()
$right = @{}
foreach ($key in $attribution.Keys) {
    $kind, $label = $key -split ': ', 2
    if ($label -match $expectedOwner[$kind]) { $right[$kind] = $attribution[$key] + [int]$right[$kind] }
    elseif ($label -ne 'owner_gone') { $attributionErrors += "$key ($($attribution[$key]))" }
}
foreach ($kind in $expectedOwner.Keys) {
    if ([int]$right[$kind] -lt $minimumSamples) { $attributionErrors += "$kind has $([int]$right[$kind]) right samples" }
}
$identityFailures = @(Get-ServiceEvent -Name 'probe' | Where-Object { $_.outcome -eq 'failed' -and $_.details.step -eq 'impersonate' })

$checks = [ordered]@{
    cells_as_expected       = $mismatches.Count -eq 0
    enough_probes           = $tooFew.Count -eq 0
    impersonation_worked    = $identityFailures.Count -eq 0
    collector_covered_run   = $collectorCovered
    no_event_dropped        = $report.dropped_by_queue -eq 0
    events_name_the_filters = $eventErrors.Count -eq 0
    owners_as_expected      = $attributionErrors.Count -eq 0
    own_processes           = @($processIds.Values | Sort-Object -Unique).Count -eq $processIds.Count
}
$pass = -not ($checks.Values -contains $false)

[ordered]@{
    poc                = 'PoC-16 cases'
    hypothesis         = 'A service SID filter follows the token that created the socket: it works under every service account, also hits programs the service starts and its BITS transfers, but not sockets created while impersonating, nor lookups by the DNS Client'
    pass               = $pass
    checks             = $checks
    mismatches         = $mismatches
    too_few_probes     = $tooFew
    event_errors       = $eventErrors
    attribution_errors = $attributionErrors
    process_ids        = $processIds
    service_sids       = $tokens
    blocked            = $observed
    event_identities   = $identities
    attribution        = $attribution
} | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $script:PocOut 'summary.json') -Encoding UTF8
Write-PocEvent -EventName 'poc.end' -Outcome ($(if ($pass) { 'pass' } else { 'fail' })) -Details @{ poc = 'PoC-16 cases'; checks = $checks }
if ($pass) { exit 0 } else { exit 1 }
