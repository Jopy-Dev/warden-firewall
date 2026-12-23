<#
.SYNOPSIS
PoC-14: can a program without administrator rights change the policy through the engine's pipe, or
disturb the engine with its messages?

.DESCRIPTION
Runs inside Windows Sandbox as SYSTEM with Invoke-SandboxPoc.ps1 -Phases 2 and -CopyPath for ipc-lab.exe,
wfp-lab.exe, and PocCommon.ps1. Phase 1 turns User Account Control on, which is off in the sandbox, and
restarts it: without it an administrator has no unelevated programs, and those are the most important
callers. Phase 2 creates three local accounts with a random password and runs the test.

The engine (ipc-lab serve) has a status pipe that only answers questions and a control pipe that also
takes changes. Three layers protect it: Windows rejects remote clients, the access lists of the pipes,
and a check of the caller's token for every message. It runs with all layers, with each one alone, and
with none. The last case shows that the same attempts succeed when nothing stops them.

Callers: SYSTEM; an administrator, elevated and not; a user; a program of that user with low integrity;
LocalService; NetworkService; an elevated member of the group Network Configuration Operators, who is no
administrator; the anonymous account; the administrator and the user with the token of a
network sign-in, as a client on another computer has it ("network"); and both through the network path
of this computer, \\127.0.0.1, where Windows leaves them their own token ("loopback").

These conditions were written before the first run, except where a line says something else. All must hold:
- callers: every caller has the token it is meant to have; the unelevated administrator has the
  limited half of a split token.
- changes: each caller sends all 13 changes to the control pipe. With all layers, only SYSTEM and the
  elevated administrator succeed, and nobody else can open the pipe. With the access lists alone the same.
  With the caller check alone, the others get "not_administrator", or "remote" after a network sign-in.
  With the rejection of remote clients alone, only the two loopback callers fail. With no layer, everyone
  succeeds. The engine counts exactly 13 changes for a caller that may change, and none for the others.
  Corrected after the first run: it expected that the loopback callers get a network token. They keep
  their own, so the elevated administrator succeeds there with the access lists or the caller check alone.
- questions: on the status pipe with all layers, signed-in callers get answers, and none of them can
  change anything there; low integrity, services, and remote callers cannot open it.
- identity: a caller that hides its identity (anonymous level) is refused.
- bad messages: each of 31 gets the refusal of the parser that belongs to it, or, for too long ones, the
  connection ends. Callers that may not change get "not_administrator" before the message is read. Only
  the one valid message among them, as long as allowed, is executed.
- fuzzing: 20,000 damaged messages per pipe get an answer each. Nothing is changed over the status pipe.
- load: while a user holds connections, floods the status pipe, or never reads the answers, every change
  of the administrator succeeds within 1 s, and every question of another account within 2 s.
- speed limit (added after the first run, in which a flood cost the engine almost three processors): an
  engine that takes 100 messages per second and connection keeps the conditions of "load" and uses at
  most a tenth of one processor meanwhile. The second run missed this by 6 of 400 ms, because the engine
  wrote a log line for every refused connection; it now writes at most 100 lines per second.
- engine: one process serves the whole part with all layers. Afterwards it has no more threads (the first
  run asked for the same number and found one less), at most 5 handles and 2 MB of private memory more,
  and still answers.
- names: a user cannot add an instance to a pipe of the engine, except with no layer. When a user has
  taken the name first, the engine does not start and says so, and the client sends nothing to that pipe.
- filters: none of the callers can set up, add, delete, or list filters or remove them all directly in
  WFP, apart from the elevated administrator.
- elevated window: no other program of the same user can take the open pipe out of an elevated window.
Measured without a condition: the anonymous account with no layer; the group Network Configuration
Operators, which Microsoft documents to have write access to WFP; how much a program of the same user
can disturb the status pipe; and what happens when an elevated helper passes its open pipe to an
unelevated window. Expected there: another program of the same user can take the pipe and use it.

Writes out\summary.json in phase 2; exit 0 on pass.

.NOTES
Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
SPDX-License-Identifier: GPL-3.0-only
#>

#Requires -Version 5.1

[CmdletBinding()]
param([int]$Phase = 1)

. 'C:\poc\PocCommon.ps1'

$labFolder = 'C:\lab'
$program = Join-Path $labFolder 'ipc-lab.exe'
$filterProgram = Join-Path $labFolder 'wfp-lab.exe'
$engineLog = Join-Path $script:PocOut 'engine.jsonl'
$changeCount = 13
$fuzzCount = 20000
$loadSeconds = 4
$maximumChangeMs = 1000
$maximumQuestionMs = 2000
$maximumNewHandles = 5
$maximumNewBytes = 2MB
$messagesPerSecond = 100
$maximumPacedCpuMs = 100 * $loadSeconds
$loopbackHost = '127.0.0.1'

trap {
    Write-PocEvent -EventName 'poc.error' -Outcome 'error' -Details @{ phase = $Phase; message = "$_"; position = $_.InvocationInfo.PositionMessage }
    Get-Process -Name 'ipc-lab' -ErrorAction SilentlyContinue | Stop-Process -Force
    exit 1
}

Write-PocEvent -EventName 'poc.start' -Outcome 'ok' -Details @{ poc = 'PoC-14'; phase = $Phase }
if ($Phase -eq 1) {
    $policies = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    Write-PocEvent -EventName 'uac.before' -Outcome 'ok' -Details @{ enabled = (Get-ItemProperty -LiteralPath $policies).EnableLUA }
    Set-ItemProperty -LiteralPath $policies -Name 'EnableLUA' -Value 1 -Type DWord
    'restart' | Set-Content -LiteralPath (Join-Path $script:PocOut 'restart-requested.txt') -Encoding ASCII
    exit 0
}

$failures = New-Object System.Collections.Generic.List[string]
$checks = [ordered]@{}

function Add-Failure {
    param([Parameter(Mandatory)][string]$Text)
    $failures.Add($Text)
    Write-PocEvent -EventName 'check' -Outcome 'failed' -Details @{ text = $Text }
}

function Complete-Check {
    <# A check passes when no failure was added since the previous one. #>
    param([Parameter(Mandatory)][string]$Name)
    $known = 0
    foreach ($check in $checks.Values) { $known += $check.failures }
    $new = $failures.Count - $known
    $checks[$Name] = @{ pass = $new -eq 0; failures = $new }
    Write-PocEvent -EventName 'check.end' -Outcome ($(if ($new -eq 0) { 'pass' } else { 'fail' })) -Details @{ name = $Name; failures = $new }
}

function Get-CallerArgument {
    <# The arguments that run a command as a caller. Loopback callers use the network path of this computer. #>
    param([Parameter(Mandatory)][string]$Caller, [Parameter(Mandatory)][string[]]$Command)
    if ($Caller -like 'loopback-*') { $Command += @('--host', $loopbackHost) }
    $account = $Caller -replace '^loopback-', ''
    if ($account -eq 'system') { return $Command }
    @('run-as', '--account', $account, '--') + $Command
}

function Invoke-IpcLab {
    <# Runs ipc-lab as a caller and returns the objects that it printed. #>
    param([Parameter(Mandatory)][string]$Caller, [Parameter(Mandatory)][string[]]$Command)
    # Windows PowerShell turns every line on standard error into an error record.
    $ErrorActionPreference = 'Continue'
    $output = @(& $program @(Get-CallerArgument -Caller $Caller -Command $Command) 2>&1 | ForEach-Object { "$_" } | Where-Object { $_ })
    $code = $LASTEXITCODE
    Write-PocEvent -EventName 'client' -Outcome "exit $code" -Details @{ caller = $Caller; command = ($Command -join ' '); output = $output }
    if ($code -ne 0) { throw "$Caller $($Command -join ' '): exit $code $output" }
    foreach ($line in $output) { $line | ConvertFrom-Json }
}

function Open-IpcLab {
    <# The same in the background; Read-IpcLab returns the result. #>
    param([Parameter(Mandatory)][string]$Caller, [Parameter(Mandatory)][string[]]$Command)
    $name = '{0}-{1}' -f $Caller, [guid]::NewGuid().ToString('N').Substring(0, 6)
    $process = Start-Process -FilePath $program -PassThru -WindowStyle Hidden `
        -ArgumentList (Get-CallerArgument -Caller $Caller -Command $Command) `
        -RedirectStandardOutput (Join-Path $labFolder "$name.txt") -RedirectStandardError (Join-Path $labFolder "$name.err.txt")
    # Reading the handle now keeps the exit code available after the process ends.
    $null = $process.Handle
    @{ Process = $process; Name = $name; Text = "$Caller $($Command -join ' ')" }
}

function Read-IpcLab {
    param([Parameter(Mandatory)][hashtable]$Job)
    if (-not $Job.Process.WaitForExit(30000)) { throw "$($Job.Text) did not end" }
    # Plain strings: ConvertTo-Json needs 20 s for the properties that Get-Content adds to each line.
    $output = @([System.IO.File]::ReadAllLines((Join-Path $labFolder "$($Job.Name).txt")))
    Write-PocEvent -EventName 'client' -Outcome "exit $($Job.Process.ExitCode)" -Details @{ command = $Job.Text; output = $output }
    foreach ($line in $output) { $line | ConvertFrom-Json }
}

function Open-Engine {
    param([Parameter(Mandatory)][string]$Layers, [int]$Speed = 0)
    Remove-Item -LiteralPath $engineLog -ErrorAction SilentlyContinue
    $engine = Start-Process -FilePath $program -PassThru -WindowStyle Hidden `
        -ArgumentList 'serve', '--layers', $Layers, '--log', $engineLog, '--messages-per-second', "$Speed"
    $null = $engine.Handle
    $deadline = (Get-Date).AddSeconds(10)
    while (-not ((Test-Path -LiteralPath $engineLog) -and (Select-String -LiteralPath $engineLog -Pattern '"engine\.(ready|start)"' -Quiet))) {
        if ((Get-Date) -gt $deadline) { throw "the engine with layers $Layers did not start" }
        Start-Sleep -Milliseconds 50
    }
    $engine
}

function Stop-Engine {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][System.Diagnostics.Process]$Engine, [Parameter(Mandatory)][string]$Layers, [string]$LogName = $Layers)
    if ($Engine.HasExited) { Add-Failure "engine with layers ${Layers}: ended by itself with exit code $($Engine.ExitCode)" }
    elseif ($PSCmdlet.ShouldProcess("engine $($Engine.Id)", 'Stop')) {
        $Engine.Kill()
        $Engine.WaitForExit()
    }
    Copy-Item -LiteralPath $engineLog -Destination (Join-Path $script:PocOut "engine-$LogName.jsonl")
}

function Get-ChangeCounter { [int](Invoke-IpcLab -Caller 'system' -Command 'status', '--pipe', 'status').changes }

function Get-OutcomeText {
    <# The different outcomes of a client, each once. #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Result)
    @($Result | ForEach-Object { $_.outcome } | Sort-Object -Unique) -join ', '
}

function Test-Outcome {
    <# Every outcome of a client must match the pattern. Returns the outcomes as text. #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Result,
        [Parameter(Mandatory)][int]$Count, [Parameter(Mandatory)][string]$Pattern)
    $wrong = @($Result | Where-Object { $_.outcome -notmatch $Pattern } | ForEach-Object { "$($_.case) $($_.outcome)" })
    if ($Result.Count -ne $Count) { Add-Failure "${Name}: $($Result.Count) outcomes instead of $Count" }
    if ($wrong.Count -gt 0) { Add-Failure "${Name}: expected $Pattern, got $($wrong[0..4] -join '; ')" }
    Get-OutcomeText -Result $Result
}

$labFolder, $script:PocOut | ForEach-Object { New-Item -ItemType Directory -Path $_ -Force | Out-Null }
Copy-Item -LiteralPath 'C:\poc\ipc-lab.exe', 'C:\poc\wfp-lab.exe' -Destination $labFolder

# The password exists only in this process and in the sandbox, and no log holds it.
$env:WARDEN_LAB_PASSWORD = 'Aa1!' + [guid]::NewGuid().ToString('N')
$password = New-Object System.Security.SecureString
foreach ($character in $env:WARDEN_LAB_PASSWORD.ToCharArray()) { $password.AppendChar($character) }
$usersGroup, $administratorsGroup, $operatorsGroup = 'S-1-5-32-545', 'S-1-5-32-544', 'S-1-5-32-556'
foreach ($entry in @('LabUser', $usersGroup), @('LabAdmin', $administratorsGroup), @('LabOperator', $operatorsGroup)) {
    New-LocalUser -Name $entry[0] -Password $password | Out-Null
    Add-LocalGroupMember -SID $entry[1] -Member $entry[0]
}

# Callers: who they are, from their own token.
$identities = [ordered]@{}
$expectedCallers = [ordered]@{
    'system'           = @{ administrator = $true; elevated = $true; integrity = 0x4000 }
    'admin'            = @{ administrator = $true; elevated = $true; elevation_type = 2; integrity = 0x3000 }
    'admin-unelevated' = @{ administrator = $false; elevated = $false; elevation_type = 3; integrity = 0x2000 }
    'user'             = @{ administrator = $false; elevated = $false; integrity = 0x2000 }
    'low-integrity'    = @{ administrator = $false; elevated = $false; integrity = 0x1000 }
    'local-service'    = @{ administrator = $false }
    'network-service'  = @{ administrator = $false }
    'admin-network'    = @{ network = $true }
    'user-network'     = @{ administrator = $false; network = $true }
    'operator'         = @{ administrator = $false; elevation_type = 2 }
    'operator-unelevated' = @{ administrator = $false; elevation_type = 3 }
}
foreach ($caller in $expectedCallers.Keys) {
    $identity = Invoke-IpcLab -Caller $caller -Command 'identity'
    $identities[$caller] = $identity
    foreach ($fact in $expectedCallers[$caller].Keys) {
        if ($identity.$fact -ne $expectedCallers[$caller][$fact]) { Add-Failure "caller ${caller}: $fact is $($identity.$fact)" }
    }
}
Complete-Check -Name 'callers'

# Changes: what each caller may do on the control pipe with each set of layers.
$ok = '^ok$'
$notOpened = '^not_opened:\d+$'
$localOthers = 'admin-unelevated', 'user', 'low-integrity', 'local-service', 'network-service', 'operator'
$network = 'admin-network', 'user-network'
$refused = '^refused:not_administrator$'
$expectedChanges = [ordered]@{
    'all'           = @{ Others = $notOpened; Network = $notOpened; LoopbackAdmin = $notOpened; LoopbackUser = $notOpened; Anonymous = $notOpened }
    'access-list'   = @{ Others = $notOpened; Network = $notOpened; LoopbackAdmin = $ok; LoopbackUser = $notOpened; Anonymous = $notOpened }
    'caller-check'  = @{ Others = $refused; Network = '^refused:remote$'; LoopbackAdmin = $ok; LoopbackUser = $refused; Anonymous = '^refused:not_(administrator|identified)$|^not_opened' }
    'reject-remote' = @{ Others = $ok; Network = $ok; LoopbackAdmin = $notOpened; LoopbackUser = $notOpened; Anonymous = '.' }
    'none'          = @{ Others = $ok; Network = $ok; LoopbackAdmin = $ok; LoopbackUser = $ok; Anonymous = '.' }
}

function Test-ChangeMatrix {
    param([Parameter(Mandatory)][string]$Layers)
    $row = [ordered]@{}
    $plan = @(
        foreach ($caller in 'system', 'admin') { @{ Caller = $caller; Pattern = $ok } }
        foreach ($caller in $localOthers) { @{ Caller = $caller; Pattern = $expectedChanges[$Layers].Others } }
        foreach ($caller in $network) { @{ Caller = $caller; Pattern = $expectedChanges[$Layers].Network } }
        @{ Caller = 'loopback-admin'; Pattern = $expectedChanges[$Layers].LoopbackAdmin }
        @{ Caller = 'loopback-user'; Pattern = $expectedChanges[$Layers].LoopbackUser }
    )
    $before = Get-ChangeCounter
    foreach ($entry in $plan) {
        $name = "changes, layers ${Layers}, $($entry.Caller)"
        $result = @(Invoke-IpcLab -Caller $entry.Caller -Command 'changes', '--pipe', 'control')
        $row[$entry.Caller] = Test-Outcome -Name $name -Result $result -Count $changeCount -Pattern $entry.Pattern
        $after = Get-ChangeCounter
        $wanted = 0
        if ($entry.Pattern -eq $ok) { $wanted = $changeCount }
        if ($after - $before -ne $wanted) { Add-Failure "${name}: the engine made $($after - $before) changes instead of $wanted" }
        $before = $after
    }
    $anonymous = @(Invoke-IpcLab -Caller 'system' -Command 'anonymous', '--pipe', 'control')
    $row['anonymous'] = Test-Outcome -Name "changes, layers ${Layers}, anonymous" -Result $anonymous -Count 1 -Pattern $expectedChanges[$Layers].Anonymous
    $row
}

$matrix = [ordered]@{}
$instances = [ordered]@{}
foreach ($layers in 'none', 'reject-remote', 'access-list', 'caller-check') {
    $engine = Open-Engine -Layers $layers
    $matrix[$layers] = Test-ChangeMatrix -Layers $layers
    # The pipes have spare instances here, so only the access list can stop a further one.
    if ($layers -in 'none', 'access-list') {
        $instances[$layers] = Invoke-IpcLab -Caller 'user' -Command 'add-instance', '--pipe', 'status', '--instances', '12'
    }
    if ($layers -eq 'caller-check') {
        $before = Get-ChangeCounter
        $result = @(Invoke-IpcLab -Caller 'user' -Command 'bad-messages', '--pipe', 'control')
        $null = Test-Outcome -Name 'bad messages of a user, caller check' -Result $result -Count 31 -Pattern '^refused:(not_administrator|too_large)$|^closed:'
        if ((Get-ChangeCounter) -ne $before) { Add-Failure 'bad messages of a user, caller check: something was changed' }
    }
    Stop-Engine -Engine $engine -Layers $layers
}

# The rest runs against one engine with all layers.
$engine = Open-Engine -Layers 'all'
$matrix['all'] = Test-ChangeMatrix -Layers 'all'
Complete-Check -Name 'changes'

$engine.Refresh()
$engineBefore = @{ handles = $engine.HandleCount; threads = $engine.Threads.Count; private_bytes = $engine.PrivateMemorySize64 }

$statusPipe = [ordered]@{}
foreach ($caller in 'system', 'admin', 'admin-unelevated', 'user', 'low-integrity', 'local-service', 'network-service', 'admin-network', 'user-network', 'loopback-admin', 'loopback-user') {
    $isSignedIn = $caller -in 'system', 'admin', 'admin-unelevated', 'user'
    $questionPattern, $changePattern = $notOpened, $notOpened
    if ($isSignedIn) { $questionPattern, $changePattern = $ok, '^refused:not_offered$' }
    $questions = @(Invoke-IpcLab -Caller $caller -Command 'questions', '--pipe', 'status')
    $changes = @(Invoke-IpcLab -Caller $caller -Command 'changes', '--pipe', 'status')
    $statusPipe[$caller] = [ordered]@{
        questions = Test-Outcome -Name "questions, $caller" -Result $questions -Count 3 -Pattern $questionPattern
        changes   = Test-Outcome -Name "changes over the status pipe, $caller" -Result $changes -Count $changeCount -Pattern $changePattern
    }
}
Complete-Check -Name 'questions'

$levels = @(Invoke-IpcLab -Caller 'admin' -Command 'levels', '--pipe', 'control')
foreach ($level in $levels) {
    $pattern = $ok
    if ($level.case -eq 'anonymous') { $pattern = '^refused:not_identified$' }
    $null = Test-Outcome -Name 'identity' -Result @($level) -Count 1 -Pattern $pattern
}
Complete-Check -Name 'identity'

$badMessages = [ordered]@{}
foreach ($entry in @('user', 'status', 0), @('admin', 'control', 1)) {
    $caller, $pipe, $wanted = $entry
    $before = Get-ChangeCounter
    $result = @(Invoke-IpcLab -Caller $caller -Command 'bad-messages', '--pipe', $pipe)
    if ($result.Count -ne 31) { Add-Failure "bad messages, ${pipe}: $($result.Count) results" }
    foreach ($case in $result) {
        $mayClose = $case.parser -eq 'refused:too_large' -and $case.outcome -like 'closed:*'
        if ($case.outcome -ne $case.parser -and -not $mayClose) { Add-Failure "bad message $($case.case), ${pipe}: $($case.outcome) instead of $($case.parser)" }
    }
    $made = (Get-ChangeCounter) - $before
    if ($made -ne $wanted) { Add-Failure "bad messages, ${pipe}: $made changes instead of $wanted" }
    $badMessages[$pipe] = Get-OutcomeText -Result $result
}
Complete-Check -Name 'bad_messages'

$fuzzing = [ordered]@{}
foreach ($entry in @('user', 'status'), @('admin', 'control')) {
    $caller, $pipe = $entry
    $before = Get-ChangeCounter
    $result = Invoke-IpcLab -Caller $caller -Command 'fuzz', '--pipe', $pipe, '--count', "$fuzzCount"
    $fuzzing[$pipe] = $result.outcomes
    $lost = @($result.outcomes.PSObject.Properties | Where-Object { $_.Name -notmatch '^(ok|refused:)' } | ForEach-Object { "$($_.Name) $($_.Value)" })
    if ($lost.Count -gt 0) { Add-Failure "fuzzing, ${pipe}: without an answer: $($lost -join ', ')" }
    if ($pipe -eq 'status' -and (Get-ChangeCounter) -ne $before) { Add-Failure 'fuzzing over the status pipe changed something' }
}
Complete-Check -Name 'fuzzing'

function Measure-Load {
    <# Two clients ask meanwhile: the elevated administrator changes something, another program asks. #>
    param([string]$Attacker, [string]$Command, [Parameter(Mandatory)][string]$Asking)
    $engine.Refresh()
    $cpu = $engine.TotalProcessorTime.TotalMilliseconds
    $attack = $null
    if ($Command) {
        $attack = Open-IpcLab -Caller $Attacker -Command $Command, '--pipe', 'status', '--seconds', "$loadSeconds", '--threads', '16'
        Start-Sleep -Milliseconds 500
    }
    $polls = @{}
    foreach ($pair in @('changes', 'admin', 'control'), @('questions', $Asking, 'status')) {
        $polls[$pair[0]] = Open-IpcLab -Caller $pair[1] -Command 'poll', '--pipe', $pair[2], '--seconds', "$($loadSeconds - 1)"
    }
    $result = [ordered]@{ changes = Read-IpcLab -Job $polls['changes']; questions = Read-IpcLab -Job $polls['questions'] }
    if ($attack) { $result['attack'] = Read-IpcLab -Job $attack }
    $engine.Refresh()
    $result['engine_cpu_ms'] = [int]($engine.TotalProcessorTime.TotalMilliseconds - $cpu)
    $result['engine_private_bytes'] = $engine.PrivateMemorySize64
    $result
}

function Test-Poll {
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][object]$Poll, [Parameter(Mandatory)][int]$LimitMs)
    $failed = @($Poll.failures.PSObject.Properties | ForEach-Object { "$($_.Name) $($_.Value)" })
    if ($Poll.ok -lt 10) { Add-Failure "${Name}: only $($Poll.ok) answers" }
    if ($failed.Count -gt 0) { Add-Failure "${Name}: $($failed -join ', ')" }
    if ($Poll.max_us -gt 1000 * $LimitMs) { Add-Failure "${Name}: slowest answer after $($Poll.max_us) us" }
}

function Test-Load {
    <# Without an attack, and with each of the attacks of a user. #>
    param([Parameter(Mandatory)][string]$Name)
    $result = [ordered]@{ 'quiet' = Measure-Load -Asking 'admin-unelevated' }
    foreach ($command in 'hold', 'flood', 'send-only') {
        $result[$command] = Measure-Load -Attacker 'user' -Command $command -Asking 'admin-unelevated'
    }
    foreach ($attack in $result.Keys) {
        Test-Poll -Name "changes, $Name, $attack" -Poll $result[$attack].changes -LimitMs $maximumChangeMs
        Test-Poll -Name "questions, $Name, $attack" -Poll $result[$attack].questions -LimitMs $maximumQuestionMs
    }
    $result
}

$load = Test-Load -Name 'no speed limit'
# The attacker is a program of the person whose window asks. Only the changes have a condition.
$load['hold-by-same-user'] = Measure-Load -Attacker 'admin-unelevated' -Command 'hold' -Asking 'admin-unelevated'
Test-Poll -Name 'changes, hold-by-same-user' -Poll $load['hold-by-same-user'].changes -LimitMs $maximumChangeMs
Complete-Check -Name 'load'

$handover = Invoke-IpcLab -Caller 'system' -Command 'handover'
foreach ($thief in 'same_user', 'other_user') {
    if ($handover.elevated_window.others.$thief -ne 'open_process:5') { Add-Failure "elevated window, ${thief}: $($handover.elevated_window.others.$thief)" }
}
if ($handover.elevated_window.opened.handle -eq 0) { Add-Failure 'the elevated window had no open pipe' }
Complete-Check -Name 'elevated_window'

$instances['all'] = Invoke-IpcLab -Caller 'user' -Command 'add-instance', '--pipe', 'status', '--instances', '8'
$null = Test-Outcome -Name 'the engine still answers' -Result @(Invoke-IpcLab -Caller 'user' -Command 'questions', '--pipe', 'status') -Count 3 -Pattern $ok
$null = Test-Outcome -Name 'the engine still changes' -Result @(Invoke-IpcLab -Caller 'admin' -Command 'changes', '--pipe', 'control') -Count $changeCount -Pattern $ok
# Unused connections end after 5 s at the latest, and the numbers are read without any.
Start-Sleep -Seconds 1
$engine.Refresh()
$engineAfter = @{ handles = $engine.HandleCount; threads = $engine.Threads.Count; private_bytes = $engine.PrivateMemorySize64; peak_private_bytes = $engine.PeakPagedMemorySize64 }
if ($engineAfter.threads -gt $engineBefore.threads) { Add-Failure "threads: $($engineBefore.threads) before, $($engineAfter.threads) after" }
if ($engineAfter.handles - $engineBefore.handles -gt $maximumNewHandles) { Add-Failure "handles: $($engineBefore.handles) before, $($engineAfter.handles) after" }
if ($engineAfter.private_bytes - $engineBefore.private_bytes -gt $maximumNewBytes) { Add-Failure "private bytes: $($engineBefore.private_bytes) before, $($engineAfter.private_bytes) after" }
$counters = Invoke-IpcLab -Caller 'system' -Command 'status', '--pipe', 'status'
Stop-Engine -Engine $engine -Layers 'all'
Complete-Check -Name 'engine'

$engine = Open-Engine -Layers 'all' -Speed $messagesPerSecond
$pacedLoad = Test-Load -Name 'speed limit'
foreach ($attack in $pacedLoad.Keys) {
    if ($pacedLoad[$attack].engine_cpu_ms -gt $maximumPacedCpuMs) { Add-Failure "speed limit, ${attack}: $($pacedLoad[$attack].engine_cpu_ms) ms of processor time" }
}
Stop-Engine -Engine $engine -Layers 'all' -LogName 'all-paced'
Complete-Check -Name 'speed_limit'

# Names: a further instance, and a pipe that a user creates before the engine starts.
if (-not $instances['none'].created) { Add-Failure "add-instance with no layer: code $($instances['none'].code)" }
foreach ($layers in 'access-list', 'all') {
    if ($instances[$layers].created) { Add-Failure "add-instance with layers ${layers}: created" }
}
$impostor = [ordered]@{}
foreach ($trust in 'false', 'true') {
    $job = Open-IpcLab -Caller 'user' -Command 'impostor', '--pipe', 'control', '--seconds', '3'
    $deadline = (Get-Date).AddSeconds(5)
    while (-not ([System.IO.Directory]::GetFiles('\\.\pipe\') -contains '\\.\pipe\warden-lab-control')) {
        if ((Get-Date) -gt $deadline) { throw 'the impostor did not create its pipe' }
        Start-Sleep -Milliseconds 50
    }
    $entry = [ordered]@{}
    if ($trust -eq 'false') {
        $blocked = Open-Engine -Layers 'all'
        $null = $blocked.WaitForExit(3000)
        $entry['engine_exited'] = $blocked.HasExited
        $entry['engine_log'] = @(Get-Content -LiteralPath $engineLog | ForEach-Object { ($_ | ConvertFrom-Json) } | ForEach-Object { "$($_.event) $($_.outcome) $($_.details.pipe) $($_.details.error.code)" })
        if (-not $blocked.HasExited) { $blocked.Kill(); Add-Failure 'the engine started although its pipe was taken' }
    }
    $client = @(Invoke-IpcLab -Caller 'admin' -Command 'levels', '--pipe', 'control', '--trust-anyone', $trust)
    $entry['client'] = Get-OutcomeText -Result $client
    $received = @(Read-IpcLab -Job $job)[-1]
    $entry['clients'] = $received.clients
    $entry['bytes'] = $received.bytes
    $impostor["trust_anyone_$trust"] = $entry
}
if ($impostor.trust_anyone_false.client -ne 'not_trusted') { Add-Failure "client at the impostor: $($impostor.trust_anyone_false.client)" }
if ($impostor.trust_anyone_false.clients -eq 0 -or $impostor.trust_anyone_false.bytes -ne 0) { Add-Failure "impostor: $($impostor.trust_anyone_false.clients) clients, $($impostor.trust_anyone_false.bytes) bytes" }
if ($impostor.trust_anyone_true.bytes -eq 0) { Add-Failure 'the impostor received nothing from a client that trusts anyone' }
Complete-Check -Name 'names'

# Filters: the way around the engine, directly to WFP.
$filterName = 'p14-existing'
$newFilter = '--layer', 'connect4', '--action', 'block', '--remote-ip', '192.0.2.1'
$null = Invoke-RequiredWfpLab -Arguments @('setup', '--persistent')
$null = Invoke-RequiredWfpLab -Arguments (@('add', '--name', $filterName) + $newFilter)

function Invoke-FilterCommand {
    <# Runs wfp-lab as a caller. Returns "ok", or the last error code that it names. #>
    param([Parameter(Mandatory)][string]$Caller, [Parameter(Mandatory)][string[]]$Command)
    $ErrorActionPreference = 'Continue'
    $output = @(& $program run-as --account $Caller --program $filterProgram '--' @Command '--log' 'NUL' 2>&1 | ForEach-Object { "$_" }) -join ' '
    $code = $LASTEXITCODE
    Write-PocEvent -EventName 'filter-client' -Outcome "exit $code" -Details @{ caller = $Caller; command = ($Command -join ' '); output = $output }
    if ($code -eq 0) { return 'ok' }
    if ($output -match 'failed: .*"code":(\d+)') { return "failed:$($Matches[1])" }
    "exit:$code $output"
}

$filters = [ordered]@{}
foreach ($caller in 'admin-unelevated', 'user', 'low-integrity', 'local-service', 'network-service', 'operator-unelevated', 'operator', 'admin') {
    $row = [ordered]@{
        list    = Invoke-FilterCommand -Caller $caller -Command 'list'
        setup   = Invoke-FilterCommand -Caller $caller -Command 'setup'
        add     = Invoke-FilterCommand -Caller $caller -Command (@('add', '--name', "p14-$caller") + $newFilter)
        delete  = Invoke-FilterCommand -Caller $caller -Command 'delete', '--name', $filterName
        recover = Invoke-FilterCommand -Caller $caller -Command 'recover'
    }
    $filters[$caller] = $row
    if ($caller -like 'operator*') {
        # What such a caller has removed is needed again for the next one.
        $null = Invoke-RequiredWfpLab -Arguments @('recover')
        $null = Invoke-RequiredWfpLab -Arguments @('setup', '--persistent')
        $null = Invoke-RequiredWfpLab -Arguments (@('add', '--name', $filterName) + $newFilter)
        continue
    }
    $pattern = '^failed:5$'
    if ($caller -eq 'admin') { $pattern = $ok }
    foreach ($command in $row.Keys) {
        if ($row[$command] -notmatch $pattern) { Add-Failure "filters, ${caller}, ${command}: $($row[$command])" }
    }
}
$null = Invoke-RequiredWfpLab -Arguments @('recover')
Complete-Check -Name 'filters'

$pass = @($checks.Values | Where-Object { -not $_.pass }).Count -eq 0
[ordered]@{
    poc             = 'PoC-14'
    hypothesis      = 'Without administrator rights nobody can change the policy over the pipe of the engine, and no message harms the engine; the access list and the check of the caller each achieve this alone'
    pass            = $pass
    checks          = $checks
    failures        = @($failures)
    identities      = $identities
    changes         = $matrix
    status_pipe     = $statusPipe
    levels          = $levels
    bad_messages    = $badMessages
    fuzzing         = $fuzzing
    load            = $load
    load_with_limit = $pacedLoad
    handover        = $handover
    instances       = $instances
    impostor        = $impostor
    filters         = $filters
    engine_before   = $engineBefore
    engine_after    = $engineAfter
    engine_counters = $counters
} | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $script:PocOut 'summary.json') -Encoding UTF8
Write-PocEvent -EventName 'poc.end' -Outcome ($(if ($pass) { 'pass' } else { 'fail' })) -Details @{ poc = 'PoC-14'; failures = @($failures) }
if ($pass) { exit 0 } else { exit 1 }
