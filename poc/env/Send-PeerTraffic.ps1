<#
.SYNOPSIS
Sends TCP and UDP probes from the host to a PoC inside Windows Sandbox: inbound traffic from another
computer, as the sandbox sees it.

.DESCRIPTION
Started by Invoke-SandboxPoc.ps1 -PeerScript; runs without elevation and changes nothing on the host.
Waits until the PoC writes out\peer-request.json with its IPv4 address and ports, then probes every
port over TCP (connects) and UDP (sends a datagram and waits for its echo), all at the same time and
again after -IntervalMs. Every result goes to out\peer.jsonl as a probe event in the schema of the
other PoC logs, with "sandbox" instead of the address. Stops when out\peer-stop.txt appears or after
-MaxSeconds. The event peer.ready holds the difference between the clocks of host and sandbox.

Only IPv4: the network between host and sandbox has no IPv6 on the host side (measured 2026-12-23).

.NOTES
Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
SPDX-License-Identifier: GPL-3.0-only
#>

#Requires -Version 5.1

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Container })]
    [string]$RunFolder,

    [ValidateRange(50, 10000)]
    [int]$IntervalMs = 300,

    [ValidateRange(100, 10000)]
    [int]$TimeoutMs = 800,

    [ValidateRange(10, 3600)]
    [int]$MaxSeconds = 600
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$out = Join-Path $RunFolder 'out'
$log = Join-Path $out 'peer.jsonl'
$requestFile = Join-Path $out 'peer-request.json'
$stopFile = Join-Path $out 'peer-stop.txt'
$deadline = (Get-Date).AddSeconds($MaxSeconds)
$sequence = 0

function Write-PeerEvent {
    param([Parameter(Mandatory)][string]$EventName, [Parameter(Mandatory)][string]$Outcome, [hashtable]$Details = @{})
    $script:sequence++
    $record = [ordered]@{
        ts        = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture)
        seq       = $script:sequence
        run_id    = $script:runId
        pid       = $PID
        component = 'peer'
        event     = $EventName
        outcome   = $Outcome
        details   = $Details
    }
    ($record | ConvertTo-Json -Compress -Depth 4) | Add-Content -LiteralPath $script:log -Encoding ASCII
}

function Start-Probe {
    <# Starts one probe and returns it with its client and its running task. #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][ValidateSet('tcp', 'udp')][string]$Protocol, [Parameter(Mandatory)][System.Net.IPAddress]$Address, [Parameter(Mandatory)][int]$Port)
    if (-not $PSCmdlet.ShouldProcess("$Protocol port $Port", 'Probe')) { return }
    if ($Protocol -eq 'tcp') {
        $client = New-Object System.Net.Sockets.TcpClient
        $task = $client.ConnectAsync($Address, $Port)
    }
    else {
        $client = New-Object System.Net.Sockets.UdpClient
        $client.Connect($Address, $Port)
        $data = [byte[]](1, 2, 3, 4)
        [void]$client.Send($data, $data.Length)
        $task = $client.ReceiveAsync()
    }
    [pscustomobject]@{ Target = "${Protocol}:sandbox:$Port"; Client = $client; Task = $task }
}

while (-not (Test-Path -LiteralPath $requestFile)) {
    if ((Get-Date) -gt $deadline) { exit 1 }
    Start-Sleep -Milliseconds 50
}
$request = Get-Content -LiteralPath $requestFile -Raw | ConvertFrom-Json
$runId = [string]$request.run_id
$address = [System.Net.IPAddress]::Parse($request.address)
$ports = @($request.ports | ForEach-Object { [int]$_ })
$offset = [DateTime]::UtcNow - [DateTimeOffset]::FromUnixTimeMilliseconds([long]$request.guest_unix_ms).UtcDateTime
Write-PeerEvent -EventName 'peer.ready' -Outcome 'ok' -Details @{ ports = $ports; clock_offset_ms = [int]$offset.TotalMilliseconds }

while (-not (Test-Path -LiteralPath $stopFile) -and (Get-Date) -lt $deadline) {
    $probes = @(foreach ($port in $ports) { foreach ($protocol in 'tcp', 'udp') { Start-Probe -Protocol $protocol -Address $address -Port $port } })
    try { [void][System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]@($probes.Task), $TimeoutMs) }
    catch [AggregateException] { Write-Verbose 'At least one probe failed; each result is logged below.' }
    foreach ($probe in $probes) {
        $details = @{ label = 'peer'; target = $probe.Target }
        $outcome = 'connected'
        if ($probe.Task.Status -ne 'RanToCompletion') {
            $outcome = 'failed'
            $details['error'] = 'timeout'
            if ($probe.Task.IsFaulted) {
                $cause = $probe.Task.Exception.GetBaseException()
                $details['error'] = $cause.GetType().Name
                if ($cause -is [System.Net.Sockets.SocketException]) { $details['error_code'] = $cause.NativeErrorCode }
            }
        }
        $probe.Client.Dispose()
        Write-PeerEvent -EventName 'probe' -Outcome $outcome -Details $details
    }
    Start-Sleep -Milliseconds $IntervalMs
}
Write-PeerEvent -EventName 'peer.end' -Outcome 'ok'
exit 0
