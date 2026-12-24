<#
.SYNOPSIS
Tests on a real PC what Windows Sandbox cannot show: filters for a real Windows service with Memory
Integrity, per-user services, packaged apps, and memory next to another firewall.

.DESCRIPTION
Run it in a PowerShell window with administrator rights, as the signed-in user. -Preview needs no rights:
it lists every test with its effect and changes nothing.

Every test is announced and waits for a key. Every filter lives in a dynamic session of wfp-lab.exe and
is bound to this script: when the script ends, crashes, or its window is closed, Windows removes it. After
each test the script checks that no filter is left and that the test target answers again; when it does
not answer for 30 s, the session stops.

The logs hold no names of programs except the test programs and services of Windows, no addresses except
the test targets, and neither the name nor the SID of the user. The last step searches all logs for them.

CONDITIONS, WRITTEN BEFORE THE FIRST RUN. Filter tests run twice, and both rounds have to pass:
L1  Secure Boot, TPM, VBS, and Memory Integrity are read; the values are recorded as they are.
L2  Every test target answers. When the TCP target does not, the filter that blocks it is named, and the
    session stops, because every later test needs the target.
    A download that BITS does not accept for the account is recorded, and makes F2 impossible.
L3  Three readings of all endpoints; every endpoint has a label.
L4  The token of every running per-user service is read; it is known whether it holds a service SID.
L5  The conditions of the outbound and the inbound layer are listed.
F1  W32Time is blocked by its service SID. Setting the clock works before and after, and not in between;
    an event names the filter; the control program connects all the time.
F2  svchost.exe is blocked for the account of the user. A BITS download of the user works before and
    after, and not in between; an event names the filter; the control program connects all the time.
F3  A program in an AppContainer is blocked by the SID of the container. All its attempts connect before
    and after, and all fail with "access denied" in between; the control program connects all the time.
F4  A program with the identity of a full-trust package is blocked by its path, judged like F3. Whether it
    runs in an AppContainer, and which package it reports, is recorded.
M1  Five rounds of the engine skeleton at rest.
M2  Five readings of the other firewall with its window closed and five with it open.
O1  Ten exchanges of 2,000 filters; at the end exactly 2,000 are installed.
O3  The leftover rules are shown, removed after a yes, and are gone.
"not possible" is no failure: the PC lacks what the test needs, or the filter of another product stops the
test program before the test begins. The reason is recorded.

What it does not show: F4 starts the program with a debugging command of Windows, whose token is similar
to that of a real packaged program, not identical. O1 uses filters that are not stored; in one comparison
in the sandbox, stored ones took three to five times as long.

.PARAMETER Preview
Lists the tests and stops.

.PARAMETER Test
Runs only these tests, for example -Test L1, F1.

.PARAMETER OtherFirewall
Name of the process of another firewall for M2, without ".exe". Without it, M2 is not possible.

.PARAMETER PackageFamilyName
Full-trust package for F4. Without it, the script takes an app of Microsoft and shows its name.

.PARAMETER LeftoverRule
Display name of the rules for O3; an early unit test of this project left two of them on one PC.

.PARAMETER Unattended
Asks nothing and answers every question with yes. For rehearsals in the sandbox.

.EXAMPLE
.\poc\env\Start-PcTestSession.ps1 -Preview

.NOTES
Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
SPDX-License-Identifier: GPL-3.0-only
Exit codes: 0 no test failed, 1 a test failed or the session stopped early.
#>

#Requires -Version 5.1

[CmdletBinding()]
param(
    [switch]$Preview,

    [ValidateSet('L1', 'L2', 'L3', 'L4', 'L5', 'F1', 'F2', 'F3', 'F4', 'M1', 'M2', 'O1', 'O3')]
    [string[]]$Test = @('L1', 'L2', 'L3', 'L4', 'L5', 'F1', 'F2', 'F3', 'F4', 'M1', 'M2', 'O1', 'O3'),

    [string]$OtherFirewall,

    [string]$PackageFamilyName,

    [string]$LeftoverRule = 'lab_svc-*',

    [switch]$Unattended,

    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Container })]
    [string]$Programs = (Join-Path $PSScriptRoot '..\target\release'),

    [string]$ResultRoot = (Join-Path $PSScriptRoot '..\out')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$targetAddress = '8.8.4.4'
$target = "${targetAddress}:443"
$download = 'http://www.msftconnecttest.com/connecttest.txt'
$containerName = 'Warden.Poc.Session'
$downloadName = 'warden PoC session'
$accessDenied = 10013
$rounds = 2

# Id, title, what happens, what can be noticed, estimated seconds.
$catalog = @(
    , @('L1', 'Security features', 'Reads Secure Boot, TPM, VBS, and Memory Integrity', 'Nothing', 5)
    , @('L2', 'Filters and test targets', 'Counts the filters of each product and tries the test targets once', 'Nothing', 15)
    , @('L3', 'Connections and their services', 'Reads the connection tables three times; keeps only totals', 'Nothing', 5)
    , @('L4', 'Per-user services', 'Reads which identities the running per-user services have', 'Nothing', 10)
    , @('L5', 'Conditions of filters', 'Lists what a filter can match on this build of Windows', 'Nothing', 2)
    , @('F1', 'Filter for Windows Time', 'Blocks the service twice while it tries to set the clock', 'The clock is not set for about 20 s each time', 50)
    , @('F2', 'Filter for the services of the user', 'Blocks svchost.exe for your account twice; a small download has to fail', 'Notifications and background downloads can wait for a few seconds', 35)
    , @('F3', 'Filter for an app container', 'Blocks a test program in a container of its own, twice', 'Nothing', 45)
    , @('F4', 'Filter for a packaged program', 'Blocks a test program with the identity of an installed app, twice; the app itself is not started', 'Nothing', 45)
    , @('M1', 'Memory of the engine skeleton', 'Starts it five times for 10 s', 'Nothing', 60)
    , @('M2', 'Memory of the other firewall', 'Asks you to start it again and to open its window; only reads its memory', 'It is closed for a moment', 90)
    , @('O1', 'Exchange of 2,000 filters', 'Ten times, with addresses that nobody uses', 'Nothing', 10)
    , @('O3', 'Leftover firewall rules', 'Shows the rules that an old unit test left, and removes them after a yes', 'The rules are gone', 10)
) | ForEach-Object { [pscustomobject]@{ Id = $_[0]; Title = $_[1]; What = $_[2]; Effect = $_[3]; Seconds = $_[4] } }
$chosen = @($catalog | Where-Object { $Test -contains $_.Id })

function Show-Line {
    param([string]$Text = '')
    Write-Host $Text
}

function Show-Plan {
    Show-Line 'warden: test session on this PC'
    Show-Line ''
    foreach ($item in $chosen) {
        Show-Line ('{0}  {1} (about {2} s)' -f $item.Id, $item.Title, $item.Seconds)
        Show-Line ('    What happens: {0}.' -f $item.What)
        Show-Line ('    What you can notice: {0}.' -f $item.Effect)
    }
    Show-Line ''
    Show-Line ('Connections to the internet: {0}, the time server that Windows uses, and {1}.' -f $target, $download)
    Show-Line 'Way back: close this window. Every filter ends with it.'
    Show-Line ('Time of the tests together: about {0} minutes, without the time for your keys.' -f [math]::Ceiling(($chosen | Measure-Object -Property Seconds -Sum).Sum / 60))
}

if ($Preview) {
    Show-Plan
    Show-Line ''
    Show-Line 'This was the preview. Nothing was started and nothing was changed.'
    exit 0
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'This session needs a PowerShell window with administrator rights. -Preview works without.'
}

# A window with the rights of another administrator would test that account instead of the user's.
$sessionId = (Get-Process -Id $PID).SessionId
foreach ($desktop in @(Get-CimInstance -ClassName Win32_Process -Filter "Name='explorer.exe' AND SessionId=$sessionId")) {
    if ((Invoke-CimMethod -InputObject $desktop -MethodName GetOwnerSid).Sid -ne $identity.User.Value) {
        throw 'This window belongs to another account than the signed-in user. Open it as the signed-in user.'
    }
}

$Programs = (Resolve-Path -LiteralPath $Programs).Path
$lab = Join-Path $Programs 'wfp-lab.exe'
$appLab = Join-Path $Programs 'app-lab.exe'
$inventory = Join-Path $Programs 'svc-inventory.exe'
$skeleton = Join-Path $Programs 'skeleton-rs.exe'
foreach ($program in $lab, $appLab, $inventory, $skeleton) {
    if (-not (Test-Path -LiteralPath $program)) { throw "$program is missing; build the tools first" }
}
New-Item -ItemType Directory -Path $ResultRoot -Force | Out-Null
$folder = Join-Path (Resolve-Path -LiteralPath $ResultRoot).Path ('{0}-PC-Session' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Path (Join-Path $folder 'out') -Force | Out-Null
$folder = Join-Path $folder 'out'
$labLog = Join-Path $folder 'wfp-lab.jsonl'
$env:WARDEN_POC_RUN_ID = [guid]::NewGuid().ToString()
. (Join-Path $PSScriptRoot 'sandbox\FootprintCommon.ps1')

$sequence = 0
$opened = New-Object System.Collections.Generic.List[System.Diagnostics.Process]
$personal = @($env:USERNAME, $env:COMPUTERNAME) | Where-Object { $_ }
if ($identity.User.Value -match '^S-1-(5-21|12-1)-') { $personal += $identity.User.Value }
$personalPattern = '(?i)(?<![A-Za-z0-9])({0})(?![A-Za-z0-9])' -f (($personal | ForEach-Object { [regex]::Escape($_) }) -join '|')

function Protect-Text {
    param([string]$Text)
    [regex]::Replace($Text, $personalPattern, '<hidden>')
}

function Write-SessionEvent {
    param([Parameter(Mandatory)][string]$EventName, [Parameter(Mandatory)][string]$Outcome, [System.Collections.IDictionary]$Details = @{})
    $script:sequence++
    $record = [ordered]@{
        ts        = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture)
        seq       = $script:sequence
        run_id    = $env:WARDEN_POC_RUN_ID
        pid       = $PID
        component = 'pc-session'
        event     = $EventName
        outcome   = $Outcome
        details   = $Details
    }
    Protect-Text ($record | ConvertTo-Json -Compress -Depth 8) | Add-Content -LiteralPath (Join-Path $folder 'session.jsonl') -Encoding UTF8
}

function Invoke-Tool {
    <# Runs a test tool to its end and returns its JSON output. Only -Record puts the output into the log. #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string[]]$Arguments, [switch]$Record)
    $ErrorActionPreference = 'Continue'
    $text = (& $Path @Arguments 2>&1 | Out-String).Trim()
    $code = $LASTEXITCODE
    $details = @{ tool = [IO.Path]::GetFileNameWithoutExtension($Path); arguments = $Arguments -join ' '; exit_code = $code }
    if ($Record -or $code -ne 0) { $details.output = $text }
    Write-SessionEvent -EventName 'tool' -Outcome $(if ($code -eq 0) { 'ok' } else { 'error' }) -Details $details
    if ($code -ne 0) { throw "$($details.tool) $($Arguments[0]) failed: $text" }
    ConvertFrom-Json -InputObject $text
}

function Invoke-Lab {
    param([Parameter(Mandatory)][string[]]$Arguments, [switch]$Record)
    Invoke-Tool -Path $lab -Arguments ($Arguments + @('--log', "$labLog")) -Record:$Record
}

function Open-Program {
    <# Starts a program that runs next to the script, in a console of its own, with its output in a file. #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string[]]$Arguments, [Parameter(Mandatory)][string]$Output)
    $quoted = $Arguments | ForEach-Object { if ($_ -match '\s') { "`"$_`"" } else { $_ } }
    $process = Start-Process -FilePath $Path -ArgumentList $quoted -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput $Output -RedirectStandardError "$Output.err"
    # Reading the handle now keeps the exit code available after the process ends.
    $null = $process.Handle
    $script:opened.Add($process)
    $process
}

function Close-Program {
    param([Parameter(Mandatory)][System.Diagnostics.Process]$Process)
    if (-not $Process.HasExited) {
        try { $Process.Kill() } catch { Write-SessionEvent -EventName 'close' -Outcome 'error' -Details @{ message = $_.Exception.Message } }
    }
    $null = $Process.WaitForExit(5000)
}

function Read-SharedText {
    <# Text of a file that another program is still writing. #>
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return '' }
    $stream = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite,Delete')
    try { (New-Object IO.StreamReader $stream).ReadToEnd() }
    finally { $stream.Dispose() }
}

function Wait-Text {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Pattern, [Parameter(Mandatory)][System.Diagnostics.Process]$Process, [int]$Seconds = 15)
    $deadline = [DateTime]::UtcNow.AddSeconds($Seconds)
    while ((Read-SharedText $Path) -notmatch $Pattern) {
        if ($Process.HasExited -or [DateTime]::UtcNow -gt $deadline) {
            throw "$([IO.Path]::GetFileName($Path)): $Pattern did not appear. $(Read-SharedText "$Path.err")"
        }
        Start-Sleep -Milliseconds 50
    }
}

function Open-Filter {
    <# Adds a block for both IP versions that ends with this script, at the latest after 60 s. #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string[]]$Condition)
    $file = Join-Path $folder "filter-$Name.json"
    $process = Open-Program -Path $lab -Output $file -Arguments (@(
            'hold', '--seconds', '60', '--owner-pid', "$PID", '--name', $Name, '--layer', 'connect4,connect6', '--action', 'block', '--log', $labLog
        ) + $Condition)
    Wait-Text -Path $file -Pattern '"holding"' -Process $process
    [pscustomobject]@{ Process = $process; From = [DateTime]::UtcNow; To = $null }
}

function Close-Filter {
    <# Ends the filter and proves that it is gone. Windows reports a block up to a second late, and the
       list of events can name a filter only while it exists, so every filter stays for at least 3 s. #>
    param([Parameter(Mandatory)]$Filter)
    $wait = $Filter.From.AddSeconds(3) - [DateTime]::UtcNow
    if ($wait -gt [TimeSpan]::Zero) { Start-Sleep -Milliseconds ([int]$wait.TotalMilliseconds) }
    $Filter.To = [DateTime]::UtcNow
    Close-Program $Filter.Process
    $deadline = [DateTime]::UtcNow.AddSeconds(5)
    do {
        $left = 0
        foreach ($item in (Invoke-Lab 'list')) { if ($item) { $left++ } }
        if ($left -eq 0) { return }
        Start-Sleep -Milliseconds 200
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "$left filters of the test are still there"
}

function Open-EventList {
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][int]$Seconds)
    $file = Join-Path $folder "events-$Name.json"
    $log = Join-Path $folder "events-$Name.jsonl"
    $process = Open-Program -Path $lab -Output $file -Arguments 'events', '--own', '--program', 'app-lab.exe', '--seconds', "$Seconds", '--log', $log
    Wait-Text -Path $log -Pattern 'events\.ready' -Process $process
    [pscustomobject]@{ Process = $process; File = $file }
}

function Read-EventList {
    <# Waits for the end of the list. Returns the number of events for each filter name. #>
    param([Parameter(Mandatory)]$List)
    if (-not $List.Process.WaitForExit(90000)) { throw 'the list of events did not end' }
    $report = ConvertFrom-Json -InputObject (Read-SharedText $List.File)
    $names = @{}
    foreach ($source in $report.sources) {
        $name = 'unknown'
        if ($source.filter.PSObject.Properties['name']) { $name = $source.filter.name }
        $names[$name] = [int]$names[$name] + $source.count
    }
    $names
}

function Open-Prober {
    param([Parameter(Mandatory)][string]$Name, [int]$Seconds = 120)
    $file = Join-Path $folder "probe-$Name.txt"
    $process = Open-Program -Path $appLab -Output $file -Arguments 'probe', '--target', $target, '--seconds', "$Seconds"
    Wait-Text -Path $file -Pattern '"identity"' -Process $process
    [pscustomobject]@{ Process = $process; File = $file }
}

function Get-Attempt {
    <# Outcome of all attempts that started and ended between two times: connected, blocked, mixed, none. #>
    param([Parameter(Mandatory)][string]$File, [DateTime]$From = [DateTime]::MinValue, [DateTime]$To = [DateTime]::MaxValue)
    $good = 0
    $denied = 0
    $other = 0
    $style = [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
    foreach ($line in ((Read-SharedText $File) -split "`r?`n")) {
        if ($line -notlike '*"event":"probe"*' -or $line -notlike '*}') { continue }
        # A pattern, because ConvertFrom-Json turns times into DateTime in one version of PowerShell only.
        $started = [DateTime]::Parse([regex]::Match($line, '"started":"([^"]+)"').Groups[1].Value, [Globalization.CultureInfo]::InvariantCulture, $style)
        $ended = [DateTime]::Parse([regex]::Match($line, '"ts":"([^"]+)"').Groups[1].Value, [Globalization.CultureInfo]::InvariantCulture, $style)
        if ($started -lt $From -or $ended -gt $To) { continue }
        if ($line -like '*"outcome":"connected"*') { $good++ }
        elseif ($line -like "*`"code`":$accessDenied,*") { $denied++ }
        else { $other++ }
    }
    $outcome = 'mixed'
    if ($good + $denied + $other -eq 0) { $outcome = 'none' }
    elseif ($denied + $other -eq 0) { $outcome = 'connected' }
    elseif ($good + $other -eq 0) { $outcome = 'blocked' }
    [pscustomobject]@{ Outcome = $outcome; Connected = $good; Denied = $denied; Other = $other }
}

function Invoke-TimeSync {
    <# Asks Windows Time to set the clock. Its exit code is 0 in every case, so the last line of its answer
       is returned; it depends on the language of Windows and is only compared with itself. #>
    $ErrorActionPreference = 'Continue'
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $lines = @(& w32tm.exe /resync /rediscover 2>&1 | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    $answer = ''
    if ($lines.Count -gt 0) { $answer = $lines[-1] }
    Write-SessionEvent -EventName 'time-sync' -Outcome 'done' -Details @{ answer = $answer; elapsed_ms = $watch.ElapsedMilliseconds }
    [pscustomobject]@{ Answer = $answer; Milliseconds = $watch.ElapsedMilliseconds }
}

function Invoke-Download {
    <# Lets BITS fetch a file of a few bytes for this user; returns the last state of the transfer. #>
    $file = Join-Path $env:TEMP ('warden-{0}.txt' -f [guid]::NewGuid())
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $state = 'NotStarted'
    $job = $null
    try {
        $job = Start-BitsTransfer -Source $download -Destination $file -Asynchronous -DisplayName $downloadName
        do {
            Start-Sleep -Milliseconds 100
            $state = "$($job.JobState)"
        } while ($state -in 'Queued', 'Connecting', 'Transferring' -and $watch.Elapsed.TotalSeconds -lt 15)
    }
    catch {
        # BITS works only for accounts that are signed in.
        $state = 'Refused'
        Write-SessionEvent -EventName 'download' -Outcome 'error' -Details @{ message = $_.Exception.Message }
    }
    finally {
        if ($job) { Remove-BitsTransfer -BitsJob $job }
        Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue
    }
    Write-SessionEvent -EventName 'download' -Outcome $state -Details @{ elapsed_ms = $watch.ElapsedMilliseconds }
    $state
}

function Test-Target {
    $client = New-Object System.Net.Sockets.TcpClient
    try { $client.ConnectAsync($targetAddress, 443).Wait(2000) -and $client.Connected }
    catch { $false }
    finally { $client.Dispose() }
}

function Assert-Target {
    <# The network has to be as before a test. #>
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    while (-not (Test-Target)) {
        if ([DateTime]::UtcNow -gt $deadline) {
            $script:stopped = 'the test target did not answer for 30 s after a test'
            throw $script:stopped
        }
        Start-Sleep -Seconds 1
    }
}

function Get-Result {
    param([Parameter(Mandatory)][ValidateSet('passed', 'failed', 'recorded', 'not possible', 'skipped')][string]$Status, [string]$Text = '', $Data = $null)
    [pscustomobject]@{ Status = $Status; Text = $Text; Data = $Data }
}

function Get-Verdict {
    <# "passed" when there is no problem. #>
    param([string[]]$Problem, [string]$Good, $Data)
    $found = @($Problem | Where-Object { $_ })
    if ($found.Count -eq 0) { return Get-Result -Status 'passed' -Text $Good -Data $Data }
    Get-Result -Status 'failed' -Text ($found -join '; ') -Data $Data
}

function Test-SecurityFeature {
    $all = & (Join-Path $PSScriptRoot 'Get-LabSecurityBaseline.ps1')
    $data = [ordered]@{
        build = $all.Build; vbs = $all.VbsRunning; memory_integrity = $all.MemoryIntegrityRunning
        secure_boot = $all.SecureBoot; tpm_ready = $all.TpmReady
    }
    $missing = @($data.Keys | Where-Object { $null -eq $data[$_] })
    if ($missing.Count -gt 0) { return Get-Result -Status 'not possible' -Text "not readable: $($missing -join ', ')" -Data $data }
    Get-Result -Status 'recorded' -Text "Memory Integrity $($data.memory_integrity), VBS $($data.vbs), Secure Boot $($data.secure_boot), TPM $($data.tpm_ready)" -Data $data
}

function Get-Blocker {
    <# Names of the filters of other products that stopped the test program, from a list of events. #>
    param([Parameter(Mandatory)][hashtable]$EventCount, [string]$Own = '-')
    @($EventCount.Keys | Where-Object { $_ -notlike "$Own*" } | Sort-Object) -join ', '
}

function Test-Environment {
    $products = @()
    foreach ($item in (Invoke-Lab 'products')) {
        $products += [ordered]@{ product = $item.name; provider = $item.provider_key; block = $item.block; permit = $item.permit; other = $item.other }
    }
    $list = Open-EventList -Name 'L2' -Seconds 8
    $prober = Open-Prober -Name 'L2' -Seconds 4
    $null = $prober.Process.WaitForExit(20000)
    $tcp = Get-Attempt -File $prober.File
    $blockers = Read-EventList $list
    $sync = Invoke-TimeSync
    $state = Invoke-Download
    $data = [ordered]@{
        products = $products; tcp = $tcp.Outcome; blocked_by = $blockers
        time_answer = $sync.Answer; time_ms = $sync.Milliseconds; download = $state
    }
    $problems = @(
        if ($tcp.Outcome -ne 'connected') {
            $script:stopped = 'the test target cannot be reached; allow app-lab.exe in the firewall that blocks it, and start again'
            "the TCP target is $($tcp.Outcome), stopped by: $(Get-Blocker $blockers)"
        }
        if ($state -notin 'Transferred', 'Refused') { "the download ended as $state" }
    )
    Get-Verdict -Problem $problems -Good "the target answers, the download was $state; $($products.Count) products have filters" -Data $data
}

function Test-Attribution {
    $readings = @(1..3 | ForEach-Object { Invoke-Tool -Path $inventory -Arguments '--endpoints' -Record; Start-Sleep -Milliseconds 500 })
    $labels = [ordered]@{}
    foreach ($label in $readings[0].confidence.PSObject.Properties.Name) {
        $labels[$label] = @($readings | ForEach-Object { $_.confidence.$label }) -join ', '
    }
    $refused = @($readings | ForEach-Object {
            $value = $_.shared_process_modules.PSObject.Properties['error']
            if ($value) { $value.Value } else { 0 }
        }) -join ', '
    Get-Result -Status 'recorded' -Text "confirmed $($labels['confirmed']); names refused by Windows $refused" -Data ([ordered]@{ labels = $labels; refused = $refused })
}

function Test-UserService {
    $running = @()
    foreach ($service in (Invoke-Tool -Path $inventory -Arguments '--json').services) {
        if ($service.kind -eq 'per-user instance' -and $service.process_id) { $running += $service }
    }
    if ($running.Count -eq 0) { return Get-Result -Status 'not possible' -Text 'no per-user service runs here' }
    $rows = @()
    foreach ($service in $running) {
        $token = Invoke-Lab 'token', '--pid', "$($service.process_id)"
        $rows += [ordered]@{
            # The end of the name is a number of the sign-in session.
            service      = $service.name -replace '_[0-9a-f]+$', ''
            in_svchost   = $service.in_svchost
            shares_with  = @($service.co_hosted).Count
            service_sids = @($token.service_sids).Count
            groups       = $token.group_count
        }
    }
    $with = @($rows | Where-Object { $_.service_sids -gt 0 })
    Get-Result -Status 'recorded' -Text "$($rows.Count) per-user services run, $($with.Count) of them with a service SID in the token" -Data $rows
}

function Test-ConditionList {
    $data = [ordered]@{}
    foreach ($layer in 'connect4', 'accept4') {
        $data[$layer] = @(foreach ($field in (Invoke-Lab 'conditions', '--layer', $layer)) { '{0} type {1}' -f $field.key, $field.data_type })
    }
    Get-Result -Status 'recorded' -Text "outbound $($data.connect4.Count), inbound $($data.accept4.Count) conditions" -Data $data
}

function Test-TimeFilter {
    $data = @()
    $problems = @()
    $control = Open-Prober -Name 'F1'
    foreach ($round in 1..$rounds) {
        $before = Invoke-TimeSync
        if ($before.Milliseconds -gt 10000 -or -not $before.Answer) {
            return Get-Result -Status 'not possible' -Text "Windows Time reaches no server even without a filter: $($before.Answer)"
        }
        $list = Open-EventList -Name "F1-$round" -Seconds 24
        $filter = Open-Filter -Name "F1-$round" -Condition '--service', 'W32Time'
        $during = Invoke-TimeSync
        Close-Filter $filter
        $after = Invoke-TimeSync
        $events = Read-EventList $list
        $data += [ordered]@{
            before = $before.Answer; during = $during.Answer; after = $after.Answer; events = $events
            during_ms = $during.Milliseconds; control = (Get-Attempt -File $control.File -From $filter.From -To $filter.To).Outcome
        }
        $problems += @(
            if ($during.Answer -eq $before.Answer) { "round ${round}: the clock was set in spite of the filter" }
            if ($after.Answer -ne $before.Answer) { "round ${round}: the clock could not be set afterwards" }
            if ([int]$events["F1-$round-connect4"] -eq 0) { "round ${round}: no event names the filter" }
        )
    }
    $all = Get-Attempt -File $control.File
    Close-Program $control.Process
    if ($all.Outcome -ne 'connected') { $problems += "the control program was $($all.Outcome): $($all.Connected) of $($all.Connected + $all.Denied + $all.Other)" }
    Get-Verdict -Problem $problems -Good 'only the time service was blocked' -Data $data
}

function Test-UserFilter {
    if ((Invoke-Download) -ne 'Transferred') { return Get-Result -Status 'not possible' -Text 'BITS downloads nothing for this account even without a filter' }
    $data = @()
    $problems = @()
    $control = Open-Prober -Name 'F2'
    foreach ($round in 1..$rounds) {
        $before = Invoke-Download
        $list = Open-EventList -Name "F2-$round" -Seconds 12
        $filter = Open-Filter -Name "F2-$round" -Condition '--app', (Join-Path $env:SystemRoot 'System32\svchost.exe'), '--sid', 'user'
        $during = Invoke-Download
        Close-Filter $filter
        $after = Invoke-Download
        $events = Read-EventList $list
        $data += [ordered]@{ before = $before; during = $during; after = $after; events = $events }
        $problems += @(
            if ($before -ne 'Transferred' -or $after -ne 'Transferred') { "round ${round}: the download ended as $before before and $after after the filter" }
            if ($during -eq 'Transferred') { "round ${round}: the download worked in spite of the filter" }
            if ([int]$events["F2-$round-connect4"] -eq 0) { "round ${round}: no event names the filter" }
        )
    }
    $all = Get-Attempt -File $control.File
    Close-Program $control.Process
    if ($all.Outcome -ne 'connected') { $problems += "the control program was $($all.Outcome)" }
    Get-Verdict -Problem $problems -Good 'the downloads of the user were blocked, a normal program was not' -Data $data
}

function Test-ProgramFilter {
    <# Blocks a running test program for 6 s and judges its attempts before, during, and after. #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$File, [Parameter(Mandatory)][string[]]$Condition, [Parameter(Mandatory)][string]$Control)
    $list = Open-EventList -Name $Name -Seconds 13
    Start-Sleep -Seconds 3
    $filter = Open-Filter -Name $Name -Condition $Condition
    Start-Sleep -Seconds 6
    Close-Filter $filter
    $released = [DateTime]::UtcNow
    Start-Sleep -Seconds 4
    # A filter takes effect a moment before its time is noted here, so "before" ends half a second earlier.
    $row = [ordered]@{
        before  = (Get-Attempt -File $File -To $filter.From.AddMilliseconds(-500)).Outcome
        during  = (Get-Attempt -File $File -From $filter.From -To $filter.To).Outcome
        after   = (Get-Attempt -File $File -From $released).Outcome
        control = (Get-Attempt -File $Control).Outcome
        others  = Get-Blocker (Read-EventList $list) -Own $Name
    }
    $row.problems = @(
        if ($row.before -ne 'connected' -or $row.after -ne 'connected') { "${Name}: $($row.before) before and $($row.after) after the filter" }
        if ($row.during -ne 'blocked') { "${Name}: $($row.during) with the filter" }
        if ($row.control -ne 'connected') { "${Name}: the control program was $($row.control)" }
    )
    $row
}

function Get-ProgramVerdict {
    <# A test program that another product blocks before the test begins says nothing about our filter. #>
    param([Parameter(Mandatory)][object[]]$Row, [Parameter(Mandatory)][string]$Good, $Data)
    $foreign = @($Row | Where-Object { $_.before -ne 'connected' -and $_.others } | ForEach-Object { $_.others } | Sort-Object -Unique)
    if ($foreign.Count -gt 0) {
        return Get-Result -Status 'not possible' -Text "blocked by another product ($($foreign -join ', ')); allow the test program there and repeat this test" -Data $Data
    }
    Get-Verdict -Problem @($Row | ForEach-Object { $_.problems }) -Good $Good -Data $Data
}

function Test-ContainerFilter {
    $data = @()
    foreach ($round in 1..$rounds) {
        $control = Open-Prober -Name "F3-control-$round" -Seconds 30
        $file = Join-Path $folder "probe-F3-$round.txt"
        $inside = Open-Program -Path $appLab -Output $file -Arguments 'contain', '--name', $containerName, '--target', $target, '--seconds', '20'
        Wait-Text -Path $file -Pattern '"identity"' -Process $inside
        $who = ConvertFrom-Json -InputObject ((Read-SharedText $file) -split "`r?`n")[0]
        if (-not $who.app_container) { throw 'the test program does not run in a container' }
        $row = Test-ProgramFilter -Name "F3-$round" -File $file -Condition '--package', $who.container_sid -Control $control.File
        # The program ends by itself and deletes its container.
        if (-not $inside.WaitForExit(40000) -or $inside.ExitCode -ne 0) { $row.problems += "round ${round}: the container was not deleted" }
        Close-Program $control.Process
        $data += $row
    }
    Get-ProgramVerdict -Row $data -Good 'only the program in the container was blocked' -Data $data
}

function Get-FullTrustPackage {
    <# An installed app that runs with full trust: the one that was asked for, or one of Microsoft. #>
    param([string]$Family)
    $all = @(Get-AppxPackage | Where-Object { -not $_.IsFramework -and -not $_.IsResourcePackage })
    if ($Family) { $all = @($all | Where-Object { $_.PackageFamilyName -eq $Family }) }
    else {
        # Well-known apps first, so that the name says something.
        $known = 'Microsoft.WindowsNotepad', 'Microsoft.Paint', 'Microsoft.WindowsTerminal'
        $all = @($all | Where-Object { $_.Publisher -like '*O=Microsoft Corporation*' } | Sort-Object { $known -notcontains $_.Name }, Name)
    }
    foreach ($package in $all) {
        foreach ($app in @((Get-AppxPackageManifest $package).SelectNodes("//*[local-name()='Application']"))) {
            if ($app.GetAttribute('EntryPoint') -eq 'Windows.FullTrustApplication') {
                return [pscustomobject]@{ Name = $package.Name; Family = $package.PackageFamilyName; App = $app.GetAttribute('Id') }
            }
        }
    }
}

function Test-PackageFilter {
    param([string]$Family)
    $package = $null
    try { $package = Get-FullTrustPackage -Family $Family }
    catch { return Get-Result -Status 'not possible' -Text "the installed packages cannot be read: $($_.Exception.Message)" }
    if (-not $package) { return Get-Result -Status 'not possible' -Text 'no fitting package is installed' }
    Show-Line "    Package: $($package.Name). Only its identity is used."
    # A copy with a path of its own, so that the filter does not cover the control program.
    $copy = Join-Path $folder 'packaged\app-lab.exe'
    New-Item -ItemType Directory -Path (Split-Path -Parent $copy) -Force | Out-Null
    Copy-Item -LiteralPath $appLab -Destination $copy
    $data = @()
    foreach ($round in 1..$rounds) {
        $control = Open-Prober -Name "F4-control-$round" -Seconds 30
        $file = Join-Path $folder "probe-F4-$round.txt"
        Invoke-CommandInDesktopPackage -PackageFamilyName $package.Family -AppId $package.App -Command $copy `
            -Args "probe --target $target --seconds 18 --log `"$file`""
        Wait-Text -Path $file -Pattern '"identity"' -Process $control.Process
        $who = ConvertFrom-Json -InputObject ((Read-SharedText $file) -split "`r?`n")[0]
        $row = Test-ProgramFilter -Name "F4-$round" -File $file -Condition '--app', $copy -Control $control.File
        $row.app_container = $who.app_container
        $row.has_package = $who.package -eq $package.Family
        if (-not $row.has_package) { $row.problems += "round ${round}: the program has no package identity" }
        $deadline = [DateTime]::UtcNow.AddSeconds(20)
        while ((Read-SharedText $file) -notmatch '"end"' -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 200 }
        Close-Program $control.Process
        $data += $row
    }
    Remove-Item -LiteralPath $copy -ErrorAction SilentlyContinue
    Get-ProgramVerdict -Row $data -Good "blocked by its path; runs in a container: $($data[0].app_container)" -Data ([ordered]@{ package = $package.Name; rounds = $data })
}

function Test-SkeletonMemory {
    $samples = @()
    foreach ($round in 1..5) {
        $program = Start-FootprintProgram -Name 'engine' -Path $skeleton -Arguments 'engine', '--seconds', '10' -Log (Join-Path $folder "engine-$round.txt")
        $script:opened.Add($program.Process)
        Wait-FootprintReady -Program $program
        Start-Sleep -Seconds 7
        $samples += Get-FootprintSample -Program $program
        $null = Wait-FootprintEnd -Program $program
    }
    $summary = Get-FootprintSummary -Sample $samples
    Get-Result -Status 'recorded' -Text "$([math]::Round($summary['engine'].private_kb.median / 1024, 1)) MB of private memory at rest" -Data $summary
}

function Test-OtherMemory {
    param([string]$Name)
    if (-not $Name) { return Get-Result -Status 'not possible' -Text 'no other firewall was named with -OtherFirewall' }
    $data = [ordered]@{}
    foreach ($state in 'closed', 'open') {
        $request = "    Close $Name completely, start it again, and leave its window closed. Then press Enter"
        if ($state -eq 'open') { $request = "    Open the window of $Name. Then press Enter" }
        if (-not $Unattended) { $null = Read-Host $request }
        $process = Get-Process -Name $Name -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $process) { return Get-Result -Status 'not possible' -Text "$Name does not run" -Data $data }
        $samples = @(1..5 | ForEach-Object { Start-Sleep -Seconds 1; Get-FootprintSample -Program ([pscustomobject]@{ Name = $state; Process = $process }) })
        $data[$state] = [ordered]@{
            window   = $process.MainWindowHandle -ne [IntPtr]::Zero
            age_s    = [int]([DateTime]::Now - $process.StartTime).TotalSeconds
            version  = "$($process.MainModule.FileVersionInfo.FileVersion)"
            measured = (Get-FootprintSummary -Sample $samples)[$state]
        }
    }
    $text = '{0} MB closed, {1} MB open' -f @('closed', 'open' | ForEach-Object { [math]::Round($data[$_].measured.private_kb.median / 1024, 1) })
    if (-not $Unattended -and ($data.closed.window -or -not $data.open.window)) { return Get-Result -Status 'failed' -Text "the window was not closed and then open; $text" -Data $data }
    Get-Result -Status 'recorded' -Text $text -Data $data
}

function Test-FilterExchange {
    $report = Invoke-Lab 'renew', '--filters', '2000', '--rounds', '10' -Record
    $times = @($report.rounds | ForEach-Object { $_.total_ms } | Sort-Object)
    $data = [ordered]@{ total_ms = $times; commit_ms = @($report.rounds | ForEach-Object { $_.commit_ms }); installed = $report.installed_at_end }
    $problems = @(if ($report.installed_at_end -ne 2000) { "$($report.installed_at_end) filters instead of 2000" })
    Get-Verdict -Problem $problems -Good "median $(Get-Median -Value $times) ms, slowest $($times[-1]) ms, with filters that are not stored" -Data $data
}

function Test-LeftoverRule {
    param([Parameter(Mandatory)][string]$DisplayName)
    $rules = @(Get-NetFirewallRule -DisplayName $DisplayName -ErrorAction SilentlyContinue | Where-Object { $_.Direction -eq 'Inbound' })
    if ($rules.Count -eq 0) { return Get-Result -Status 'not possible' -Text 'no such rule exists' }
    foreach ($rule in $rules) { Show-Line ('    {0}: {1}, {2}, {3}' -f $rule.DisplayName, $rule.Direction, $rule.Action, $rule.Profile) }
    $answer = 'y'
    if (-not $Unattended) { $answer = Read-Host "    Remove these $($rules.Count) rules? (y/n)" }
    if ($answer -notin 'y', 'yes') { return Get-Result -Status 'skipped' -Text "$($rules.Count) rules kept" }
    $rules | Remove-NetFirewallRule
    $left = @(Get-NetFirewallRule -DisplayName $DisplayName -ErrorAction SilentlyContinue | Where-Object { $_.Direction -eq 'Inbound' })
    Get-Verdict -Problem @(if ($left.Count -gt 0) { "$($left.Count) rules are still there" }) -Good "$($rules.Count) rules removed" -Data @{ removed = $rules.Count }
}

function Find-Leak {
    <# Searches every log for the user, the computer, and addresses other than the test targets. #>
    $allowed = '^(127\.0\.0\.1|0\.0\.0\.0|192\.0\.2\.\d+|198\.51\.100\.\d+|203\.0\.113\.\d+|{0})$' -f [regex]::Escape($targetAddress)
    $address = '(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])'
    foreach ($file in (Get-ChildItem -LiteralPath $folder -File | Where-Object { $_.Extension -in '.txt', '.json', '.jsonl', '.err' })) {
        $text = Read-SharedText $file.FullName
        if ($text -match $personalPattern) { "$($file.Name): the user or the computer" }
        $foreign = @([regex]::Matches($text, $address) | ForEach-Object { $_.Value } | Where-Object { $_ -notmatch $allowed } | Sort-Object -Unique)
        if ($foreign.Count -gt 0) { "$($file.Name): $($foreign.Count) addresses" }
    }
}

function Clear-Session {
    <# Ends every program of the session and removes what a test could have left. Never throws. #>
    foreach ($process in $script:opened) { if (-not $process.HasExited) { Close-Program $process } }
    $ErrorActionPreference = 'Continue'
    $null = & $lab recover --log $labLog 2>&1
    $recovered = $LASTEXITCODE
    # Its result does not matter: normally no container is left.
    $null = & $appLab clean --name $containerName 2>&1
    Get-BitsTransfer -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -eq $downloadName } | Remove-BitsTransfer -ErrorAction SilentlyContinue
    Write-SessionEvent -EventName 'clear' -Outcome $(if ($recovered -eq 0) { 'ok' } else { 'error' })
}

$choice = @{ Firewall = $OtherFirewall; Package = $PackageFamilyName; Rule = $LeftoverRule }
$actions = @{
    L1 = { Test-SecurityFeature }; L2 = { Test-Environment }; L3 = { Test-Attribution }; L4 = { Test-UserService }; L5 = { Test-ConditionList }
    F1 = { Test-TimeFilter }; F2 = { Test-UserFilter }; F3 = { Test-ContainerFilter }; F4 = { Test-PackageFilter -Family $choice.Package }
    M1 = { Test-SkeletonMemory }; M2 = { Test-OtherMemory -Name $choice.Firewall }; O1 = { Test-FilterExchange }; O3 = { Test-LeftoverRule -DisplayName $choice.Rule }
}
$results = [ordered]@{}
$stopped = $null
$clock = [Diagnostics.Stopwatch]::StartNew()

Show-Plan
Show-Line ''
Write-SessionEvent -EventName 'session' -Outcome 'start' -Details @{ tests = $chosen.Id; build = [Environment]::OSVersion.Version.Build; powershell = "$($PSVersionTable.PSVersion)"; unattended = [bool]$Unattended }
try {
    Clear-Session
    foreach ($item in $chosen) {
        Show-Line "$($item.Id)  $($item.Title)"
        $key = ''
        if (-not $Unattended) { $key = Read-Host '    Enter starts it, S skips it, Q ends the session' }
        if ($key -eq 'q') { $stopped = 'ended by the user'; break }
        Write-SessionEvent -EventName 'test' -Outcome 'start' -Details @{ id = $item.Id }
        $watch = [Diagnostics.Stopwatch]::StartNew()
        if ($key -eq 's') { $result = Get-Result -Status 'skipped' }
        else {
            try { $result = & $actions[$item.Id] }
            catch { $result = Get-Result -Status 'failed' -Text (Protect-Text $_.Exception.Message) }
            foreach ($process in $opened) { if (-not $process.HasExited) { Close-Program $process } }
        }
        $results[$item.Id] = [ordered]@{ status = $result.Status; text = $result.Text; seconds = [math]::Round($watch.Elapsed.TotalSeconds, 1); data = $result.Data }
        Write-SessionEvent -EventName 'test' -Outcome $result.Status -Details @{ id = $item.Id; text = $result.Text }
        Show-Line ('    {0}: {1}' -f $result.Status, $result.Text)
        if ($stopped) { break }
        if ($result.Status -ne 'skipped' -and ($item.Id -like 'F*' -or $item.Id -eq 'O1')) { Assert-Target }
    }
}
catch {
    if (-not $stopped) { $stopped = Protect-Text $_.Exception.Message }
}
finally {
    Clear-Session
    $leaks = @(Find-Leak)
    $failed = @($results.Keys | Where-Object { $results[$_].status -eq 'failed' })
    $summary = [ordered]@{
        session      = 'PC test session'
        pass         = $failed.Count -eq 0 -and -not $stopped -and $leaks.Count -eq 0
        stopped      = $stopped
        failed       = $failed
        private_data = $leaks
        build        = [Environment]::OSVersion.Version.Build
        seconds      = [int]$clock.Elapsed.TotalSeconds
        tests        = $results
    }
    Protect-Text ($summary | ConvertTo-Json -Depth 10) | Set-Content -LiteralPath (Join-Path $folder 'summary.json') -Encoding UTF8
    Write-SessionEvent -EventName 'session' -Outcome 'end' -Details @{ failed = $failed; stopped = $stopped; private_data = $leaks }
}

Show-Line ''
foreach ($id in $results.Keys) { Show-Line ('{0}  {1,-12} {2}' -f $id, $results[$id].status, $results[$id].text) }
Show-Line ''
if ($stopped) { Show-Line "The session stopped early: $stopped." }
if ($leaks.Count -gt 0) { Show-Line "The logs hold private data and must not be passed on: $($leaks -join '; ')" }
Show-Line "All filters of the tests are gone. Results: $folder"
if (-not $summary.pass) { exit 1 }
exit 0
