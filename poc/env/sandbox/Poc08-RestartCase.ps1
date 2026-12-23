<#
.SYNOPSIS
PoC-08, part 3: what is enforced when Windows restarts in the middle of a change, and do boot-time
filters close the time before the filtering engine of Windows runs?

.DESCRIPTION
Runs inside Windows Sandbox as SYSTEM (Invoke-SandboxPoc.ps1 with -Phases 2 and -CopyPath for
wfp-lab.exe, lab-svc.exe, and PocCommon.ps1).
Phase 1 puts `wfp-lab serve` into Pause with profile A, holds it in the middle of the transaction that
changes to profile B, and requests the restart in this state. Four loopback addresses have no filter, a
persistent one, a boot-time one, and both. The persistent ones are rules of both profiles, because the
engine would remove filters of its provider that it does not know. WardenLabA is installed as an
automatic service of an early start group. It probes the four addresses every 20 ms from its start and
logs to a local folder, because the shared folder is not mounted that early.
Phase 2 reads what is enforced, starts the engine again, and evaluates the log of the service.

WRITTEN BEFORE THE FIRST RUN. All must hold:
- restart: Windows was restarted (the boot time changed) while the engine still held its transaction:
  the waiting engine notes the time every 200 ms, and its last note is at most 2 s older than the
  shutdown. Before the engine starts again, the installed filters are exactly those of profile A without the pause, and the cells behave like
  that: the change that was not committed has left no trace. The start of the engine then reaches the
  intended state, Pause with profile B, because the pause has not ended.
- boot-time filters, by address:
    none        connected in every probe
    persistent  connected until the filtering engine of Windows has loaded its filters, then blocked
    boot        blocked until then, connected afterwards
    both        blocked in every probe: no gap at the handover
  Each address changes at most once, and "persistent" and "boot" change within 200 ms of each other.
- conditions reached: every address has at least 5 probes before the change and 5 after it. If the
  service starts too late to see the time before, this part is not measured, and the run does not pass.
- normal start: after the restart the services BFE, mpssvc, Dnscache, and WardenLabA run, and
  an address on the internet can be reached.
- recovery: `recover` also removes the boot-time filters.

Measured without a condition: how long the time before the handover lasts; whether a plain list of the
filters shows the boot-time ones, which the documentation suggests it does not; and whether the engine,
which asks for the filters of its provider only, leaves boot-time filters behind that belong to none of
its rules. (The first run showed that a plain list contains them, and that the engine leaves them.)

Writes out\summary.json in phase 2; exit 0 on pass.

.NOTES
Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
SPDX-License-Identifier: GPL-3.0-only
#>

#Requires -Version 5.1

[CmdletBinding()]
param([int]$Phase = 1)

. 'C:\poc\PocCommon.ps1'

$work = 'C:\lab'
$tool = Join-Path $work 'wfp-lab.exe'
$serviceFolder = Join-Path $work 'service'
$stateFile = Join-Path $work 'state.json'
$policyFile = Join-Path $work 'policy.json'
$factFile = Join-Path $work 'facts.json'
$traceFile = Join-Path $work 'trace.txt'
$servePort = 5503
$intervalMs = 20
$minimumProbes = 5
$maximumDistanceMs = 200
$maximumTraceGapSeconds = 2
$pauseSeconds = 600
# Starts before the group NetworkProvider, to which the filtering engine of Windows belongs.
$startGroup = 'Event Log'
$addresses = [ordered]@{ none = '127.0.0.11'; persistent = '127.0.0.12'; boot = '127.0.0.13'; both = '127.0.0.14' }
$expectedChange = [ordered]@{ none = 'o'; persistent = 'ox'; boot = 'xo'; both = 'x' }
# Cells of the change that the restart interrupts: port, and the outcome in Enable A and in Pause B.
$cells = [ordered]@{ 'user' = @(7201, 'x', 'x'); 'user-swap' = @(7202, 'x', 'o'); 'program' = @(7203, 'x', 'o'); 'program-swap' = @(7204, 'o', 'o'); 'default' = @(7205, 'x', 'o') }
$cellAddress = '127.0.0.2'

trap {
    Write-PocEvent -EventName 'poc.error' -Outcome 'error' -Details @{ phase = $Phase; message = "$_"; position = $_.InvocationInfo.PositionMessage }
    exit 1
}

function Write-PolicyFile {
    $profiles = [ordered]@{}
    foreach ($entry in @(@('A', 'block', 'permit'), @('B', 'permit', 'block'))) {
        $rules = foreach ($rule in @(@('user', 'user', 'block'), @('user-swap', 'user', $entry[1]), @('program', 'program', 'block'), @('program-swap', 'program', $entry[2]))) {
            [ordered]@{ id = $rule[0]; band = $rule[1]; action = $rule[2]; remote = @($cellAddress); port = $cells[$rule[0]][0] }
        }
        $rules += [ordered]@{ id = 'default'; band = 'default'; action = 'block'; remote = @($cellAddress) }
        foreach ($name in 'persistent', 'both') { $rules += [ordered]@{ id = "boot-$name"; band = 'user'; action = 'block'; remote = @($addresses[$name]) } }
        $profiles[$entry[0]] = [ordered]@{ rules = @($rules); ballast = 100 }
    }
    [IO.File]::WriteAllText($policyFile, (@{ profiles = $profiles } | ConvertTo-Json -Depth 6))
}

function Open-Engine {
    $info = New-Object Diagnostics.ProcessStartInfo $tool, "serve --policy $policyFile --state $stateFile"
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $process = [Diagnostics.Process]::Start($info)
    $process.StandardInput.AutoFlush = $true
    $process
}

function Read-Answer {
    param([Parameter(Mandatory)]$Process, [Parameter(Mandatory)][string]$Name)
    while ($true) {
        $task = $Process.StandardOutput.ReadLineAsync()
        if (-not $task.Wait(15000) -or $null -eq $task.Result) { throw "no answer '$Name'" }
        $answer = $task.Result | ConvertFrom-Json
        Write-PocEvent -EventName 'answer' -Outcome $answer.event -Details @{ text = $task.Result }
        if ($answer.event -eq $Name) { return $answer }
    }
}

function Get-FilterList {
    param([string[]]$Option = @())
    @(Invoke-RequiredWfpLab -Arguments (@('list') + $Option) | ConvertFrom-Json | ForEach-Object { $_ })
}

function Get-FilterKeyList {
    @(Get-FilterList | ForEach-Object { $_.filter_key } | Sort-Object)
}

function Test-CellList {
    <# Marks of the cells, for example 'xxxox'. Nothing listens there, so a permitted attempt is refused. #>
    $marks = foreach ($name in $cells.Keys) {
        $client = New-Object Net.Sockets.TcpClient
        try { $client.Connect($cellAddress, $cells[$name][0]); 'o' }
        catch {
            $inner = $_.Exception
            while ($inner.InnerException) { $inner = $inner.InnerException }
            switch ($inner.NativeErrorCode) { 10013 { 'x' } 10061 { 'o' } default { "($_)" } }
        }
        finally { $client.Dispose() }
    }
    -join $marks
}

Write-PocEvent -EventName 'poc.start' -Outcome 'ok' -Details @{ poc = 'PoC-08 restart'; phase = $Phase }
$boot = (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')

if ($Phase -eq 1) {
    New-Item -ItemType Directory -Path $serviceFolder -Force | Out-Null
    Copy-Item -LiteralPath 'C:\poc\wfp-lab.exe', 'C:\poc\lab-svc.exe' -Destination $work
    Invoke-RequiredWfpLab -Arguments @('recover') | Out-Null
    Write-PolicyFile

    # The filters for the time before the filtering engine of Windows runs.
    Invoke-RequiredWfpLab -Arguments @('setup', '--persistent') | Out-Null
    foreach ($name in 'boot', 'both') {
        Invoke-RequiredWfpLab -Arguments @('add', '--name', "p08-boot-$name", '--layer', 'connect4', '--action', 'block', '--remote-ip', $addresses[$name], '--boot-time') | Out-Null
    }
    $probes = @($addresses.Values | ForEach-Object { "tcp:${_}:$servePort" })
    Install-LabService -Name 'WardenLabA' -Mode own -Probes $probes -ServePort $servePort -IntervalMs $intervalMs -LogFolder $serviceFolder -Executable (Join-Path $work 'lab-svc.exe')
    & sc.exe config WardenLabA 'start=' auto 'group=' $startGroup | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc config failed with exit code $LASTEXITCODE" }

    $engine = Open-Engine
    Read-Answer -Process $engine -Name 'started' | Out-Null
    $engine.StandardInput.WriteLine('set enable A')
    if (-not (Read-Answer -Process $engine -Name 'changed').ok) { throw 'profile A was not applied' }
    $facts = [ordered]@{
        boot      = $boot
        keys      = @(Get-FilterKeyList)
        cells     = Test-CellList
        plain     = @(Get-FilterList | ForEach-Object { $_.name })
        boot_time = @(Get-FilterList -Option '--boot-time' | ForEach-Object { $_.name })
    }
    $engine.StandardInput.WriteLine("set pause A $pauseSeconds")
    if (-not (Read-Answer -Process $engine -Name 'changed').ok) { throw 'the pause was not applied' }
    $engine.StandardInput.WriteLine("arm hold:filters-half trace:$traceFile")
    $engine.StandardInput.WriteLine("set pause B $pauseSeconds")
    Read-Answer -Process $engine -Name 'held' | Out-Null
    $facts.cells_held = Test-CellList
    [IO.File]::WriteAllText($factFile, ($facts | ConvertTo-Json -Depth 4))

    # The engine now notes the time until Windows ends it.
    Start-Sleep -Milliseconds 500
    'restart' | Set-Content -LiteralPath (Join-Path $script:PocOut 'restart-requested.txt') -Encoding ASCII
    Write-PocEvent -EventName 'restart.requested' -Outcome 'ok' -Details @{}
    exit 0
}

# Phase 2, after the restart: first what is enforced without the engine.
$problems = New-Object System.Collections.Generic.List[string]
$facts = [IO.File]::ReadAllText($factFile) | ConvertFrom-Json
$keysAfter = @(Get-FilterKeyList)
$cellsAfter = Test-CellList
$bootTimeAfter = @(Get-FilterList -Option '--boot-time' | ForEach-Object { $_.name })
$running = [ordered]@{}
foreach ($name in 'BFE', 'mpssvc', 'Dnscache', 'WardenLabA') { $running[$name] = (Get-Service -Name $name).Status.ToString() }
$starts = @{}
foreach ($name in 'BFE', 'WardenLabA') {
    $id = (Get-CimInstance -ClassName Win32_Service -Filter "Name='$name'").ProcessId
    if ($id) { $starts[$name] = (Get-Process -Id $id).StartTime.ToUniversalTime() }
}
Stop-LabService -Name 'WardenLabA'
$logFile = Join-Path $script:PocOut 'boot-probes.jsonl'
Copy-Item -LiteralPath (Join-Path $serviceFolder 'lab-svc-WardenLabA.jsonl') -Destination $logFile

if ($boot -eq $facts.boot) { $problems.Add('Windows was not restarted') }
$shutdown = Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-General'; Id = 13 } -MaxEvents 1 -ErrorAction SilentlyContinue
$tracedUntil = [DateTime]::Parse([IO.File]::ReadAllText($traceFile), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
$traceGapSeconds = $null
if ($shutdown) { $traceGapSeconds = [Math]::Round(($shutdown.TimeCreated.ToUniversalTime() - $tracedUntil).TotalSeconds, 1) }
if ($null -eq $traceGapSeconds -or $traceGapSeconds -gt $maximumTraceGapSeconds) { $problems.Add("the engine was seen last $traceGapSeconds s before the shutdown") }

$enableA = -join ($cells.Values | ForEach-Object { $_[1] })
$pauseB = -join ($cells.Values | ForEach-Object { $_[2] })
if ($facts.cells -cne $enableA) { $problems.Add("profile A showed $($facts.cells) instead of $enableA before the restart") }
if (($keysAfter -join ',') -ne (@($facts.keys) -join ',')) { $problems.Add("after the restart $($keysAfter.Count) filters instead of the $(@($facts.keys).Count) of profile A") }
if ($cellsAfter -cne $enableA) { $problems.Add("after the restart the cells show $cellsAfter instead of $enableA") }

$engine = Open-Engine
$started = Read-Answer -Process $engine -Name 'started'
$cellsStarted = Test-CellList
$engine.StandardInput.WriteLine('check')
$checked = Read-Answer -Process $engine -Name 'checked'
if (-not $started.ok -or $started.wish.mode -ne 'pause' -or $started.wish.profile -ne 'B') { $problems.Add('the engine did not reach Pause with profile B') }
if ($checked.differences -ne 0) { $problems.Add("$($checked.differences) filters differ after the start of the engine") }
if ($cellsStarted -cne $pauseB) { $problems.Add("after the start of the engine the cells show $cellsStarted instead of $pauseB") }
$bootTimeWithEngine = @(Get-FilterList -Option '--boot-time' | ForEach-Object { $_.name })
$engine.StandardInput.WriteLine('quit')
$engine.WaitForExit()

# Normal start of Windows. Internet probes are lost now and then, so one success is enough.
foreach ($name in $running.Keys) { if ($running[$name] -ne 'Running') { $problems.Add("$name is $($running[$name])") } }
$online = $false
for ($i = 0; $i -lt 5 -and -not $online; $i++) { $online = Test-PocTcp -Address '8.8.4.4' -Port 443 -Label 'internet' }
if (-not $online) { $problems.Add('no address on the internet was reached') }

$recovered = Invoke-RequiredWfpLab -Arguments @('recover') | ConvertFrom-Json
$leftBoot = @(Get-FilterList -Option '--boot-time').Count
$leftPlain = @(Get-FilterList).Count
if ($leftBoot + $leftPlain -ne 0) { $problems.Add("recover left $leftPlain filters and $leftBoot boot-time filters") }

# The log of the service: marks per address in the order of the probes.
$history = @{}
foreach ($name in $addresses.Keys) { $history[$name] = New-Object System.Collections.Generic.List[object] }
foreach ($line in [IO.File]::ReadAllLines($logFile)) {
    if (-not $line.Contains('"event":"probe"')) { continue }
    $entry = $line | ConvertFrom-Json
    $mark = '?'
    if ($entry.outcome -eq 'connected') { $mark = 'o' }
    elseif ($entry.details.error -and $entry.details.error.code -eq 10013) { $mark = 'x' }
    foreach ($name in $addresses.Keys) {
        if ($entry.details.target -eq "tcp:$($addresses[$name]):$servePort") { $history[$name].Add([pscustomobject]@{ Time = (ConvertFrom-PocTimestamp $entry.ts); Mark = $mark }) }
    }
}
$bootRows = [ordered]@{}
$change = @{}
foreach ($name in $addresses.Keys) {
    $marks = -join ($history[$name] | ForEach-Object { $_.Mark })
    $sequence = $marks -replace '(.)\1+', '$1'
    if ($sequence -cne $expectedChange[$name]) { $problems.Add("boot test, ${name}: expected $($expectedChange[$name]), observed $sequence") }
    if ($sequence.Length -eq 2) { $change[$name] = $history[$name][$marks.IndexOf($sequence[1])].Time }
    $bootRows[$name] = [ordered]@{ sequence = $sequence; probes = $marks.Length }
}
$window = [ordered]@{}
if ($change.ContainsKey('persistent') -and $change.ContainsKey('boot')) {
    $handover = $change['persistent']
    $distanceMs = [Math]::Abs(($handover - $change['boot']).TotalMilliseconds)
    if ($distanceMs -gt $maximumDistanceMs) { $problems.Add("the two handovers are $distanceMs ms apart") }
    foreach ($name in $addresses.Keys) {
        $before = @($history[$name] | Where-Object { $_.Time -lt $handover }).Count
        $after = $history[$name].Count - $before
        $bootRows[$name].before_handover = $before
        $bootRows[$name].after_handover = $after
        if ($before -lt $minimumProbes -or $after -lt $minimumProbes) { $problems.Add("boot test, ${name}: only $before probes before and $after after the handover") }
    }
    $window.first_probe_to_handover_ms = [int]($handover - $history['none'][0].Time).TotalMilliseconds
    $window.windows_start_to_handover_ms = [int]($handover - [DateTimeOffset]::Parse($boot)).TotalMilliseconds
    if ($starts['BFE']) { $window.bfe_process_start_to_handover_ms = [int]($handover.UtcDateTime - $starts['BFE']).TotalMilliseconds }
    $window.distance_ms = $distanceMs
}
else { $problems.Add('the time before the handover was not measured') }

$pass = $problems.Count -eq 0
$result = [ordered]@{
    poc                           = 'PoC-08 restart'
    hypothesis                    = 'A restart in the middle of a change leaves the last committed filters; boot-time filters close the time before the filtering engine runs'
    pass                          = $pass
    problems                      = @($problems)
    engine_seen_before_shutdown_s = $traceGapSeconds
    filters_of_profile_a          = @($facts.keys).Count
    filters_after_restart         = $keysAfter.Count
    cells                         = [ordered]@{ enable_a = $facts.cells; held_in_transaction = $facts.cells_held; after_restart = $cellsAfter; after_engine_start = $cellsStarted }
    engine_start                  = $started
    boot_addresses                = $bootRows
    boot_window                   = $window
    services                      = $running
    plain_list_shows_boot_time    = @($facts.plain | Where-Object { $_ -like 'p08-boot-*' }).Count -gt 0
    boot_time_before              = @($facts.boot_time)
    boot_time_after               = $bootTimeAfter
    boot_time_with_engine         = $bootTimeWithEngine
    recovered                     = $recovered
}
$result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $script:PocOut 'summary.json') -Encoding UTF8
Write-PocEvent -EventName 'poc.end' -Outcome ($(if ($pass) { 'pass' } else { 'fail' })) -Details @{ poc = 'PoC-08 restart'; problems = $problems.Count }
if ($pass) { exit 0 } else { exit 1 }
