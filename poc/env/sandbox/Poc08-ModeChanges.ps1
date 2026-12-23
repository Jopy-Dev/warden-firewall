<#
.SYNOPSIS
PoC-08, part 2: do changes of mode and profile leave a gap, also when the engine is killed in the
middle, when a call fails, and when another program changes the filters?

.DESCRIPTION
Runs inside Windows Sandbox as SYSTEM (Invoke-SandboxPoc.ps1 with -CopyPath for wfp-lab.exe and
PocCommon.ps1). `wfp-lab serve` stands in for the engine: it compiles a small policy into persistent
filters, keeps the pause as a permit in a dynamic session, writes the wanted mode to a file before and
after each change, and restores its filters when another program changes them. `wfp-lab watch` probes
every cell about 200 times per second over loopback and reports the order of the outcomes per case.

The cells are connections that different parts of the policy decide: essential permit, user rules,
privacy, update protection, program rules, the default block, two connections that stay open, and one
that a rule of Windows Firewall blocks ("outside"). "swap" cells differ between the profiles A and B.

WRITTEN BEFORE THE FIRST RUN. All must hold:
- order: in every case each cell shows exactly the outcomes of the states that the case passes through,
  in this order and without anything between them. So a cell that two sets both block never connects
  during the change, and one that both allow never fails. Open connections that both allow stay open.
- kill: for all 8 changes between Enable, Pause, Disable, and the two profiles, the engine is killed
  while it is held at each step: after the intent is written, in the middle of a transaction, before
  the commit, after the commit. Until the next start the last committed filters are enforced, and a
  pause is over. The next start reaches the intended mode and profile. This also holds when that start
  is killed again.
- complete: after every case the installed filters are exactly those of the wanted state.
- failure: when Windows refuses a filter in the middle of a change, nothing changes, the error is
  reported, the file names the old state, and the next change works. This includes a change whose
  first of two parts was already committed. When the file cannot be written, nothing changes.
- file: with a damaged, missing, or newer file the engine leaves the installed filters as they are,
  says so, and accepts a new choice.
- time: a pause of 2 s ends by itself at most 5 s late, and is over after a restart of the engine that
  comes later than its end. It also ends when the file cannot be written at that moment (added after a
  review of the engine, which had written the file first; written before the first run of this case).
- outside changes: a deleted filter, the removal of everything by `recover`, and an added filter under
  the provider of the engine are repaired within 1 s. Changes made while the engine is not running are
  repaired by its next start.
- recovery: `recover --state` removes every filter while the engine runs, in Enable and in Pause, and
  the engine does not bring them back, also after its next start.
- others: every filter of Windows that existed before the test exists after it, and "outside" is
  blocked in every case, in Disable too.
- conditions reached: every cell has at least 10 probes per case, and no two probes of a cell are more
  than 100 ms apart. Two changes that are wrong on purpose must be seen: an exchange without a
  transaction opens a blocked cell, and a pause that is removed before the filters when Disable follows
  blocks an allowed one.

Corrected after the second run: an attempt that is under way when a cell turns from allowed to blocked can
end with "connection aborted" or "connection reset", as open connections do (PoC-15). This counts as the
change itself, but only between an allowed and a blocked outcome. This run and the next one did not meet
the condition "kill": Windows cleans up the sessions of a killed process one after the other, the last
opened first, and got stuck when an earlier one still held the transaction. The engine was changed, not
the condition: a change now always runs in the session that was opened last. The last measurement shows
what happens otherwise.
Corrected after the fourth run, which had one deviation: the documentation says that a filter of a dynamic
session cannot be deleted from another one, so the case "a permit of the pause deleted" expected no
effect. Windows allows it. The condition "outside changes" applies to this case as well.

Measured without a condition: what one session may do with the objects of another; the time of a change
with 2,000 filters per profile (the target is 1 s); how far apart the cells change; how often the
engine checks its filters; how long Windows cleans up after a kill during a transaction, by the order in
which the sessions were opened.

Writes out\summary.json; exit 0 on pass.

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
$stateFile = Join-Path $work 'state.json'
$policyFile = Join-Path $work 'policy.json'
$cellFile = Join-Path $work 'cells.json'
$address4 = '127.0.0.2'
$address6 = '::1'
$settleMs = 110
$markMs = 60
$answerTimeoutMs = 15000
$minimumProbes = 10
$maximumGapMs = 100
$maximumRepairMs = 1000
$maximumLateMs = 5000
$pauseSeconds = 2
$largeBallast = 2000
$cleanupSeconds = 5

trap {
    Write-PocEvent -EventName 'poc.error' -Outcome 'error' -Details @{ message = "$_"; position = $_.InvocationInfo.PositionMessage }
    exit 1
}

# What each cell shows in the states Enable A, Enable B, Pause A, Pause B, and Disable:
# o connects, x is blocked. L1 and L2 have the rules of A and B and many more filters.
$cells = [ordered]@{
    'essential'       = 'ooooo'
    'user-block'      = 'xxxxo'
    'user-allow'      = 'ooooo'
    'user-swap'       = 'xoxoo'
    'privacy'         = 'xxxxo'
    'update'          = 'xxxxo'
    'program-block'   = 'xxooo'
    'program-allow'   = 'ooooo'
    'program-swap'    = 'oxooo'
    'default'         = 'xxooo'
    'open-user'       = 'ooooo'
    'open-program'    = 'ooooo'
    'user-block-6'    = 'xxxxo'
    'program-block-6' = 'xxooo'
    'program-allow-6' = 'ooooo'
    'default-6'       = 'xxooo'
    'outside'         = 'xxxxx'
}
$columns = @{ 'E:A' = 0; 'E:B' = 1; 'P:A' = 2; 'P:B' = 3; 'D' = 4 }
$ports = @{
    'essential' = 7101; 'user-block' = 7102; 'user-allow' = 7103; 'user-swap' = 7104; 'privacy' = 7105; 'update' = 7106
    'program-block' = 7107; 'program-allow' = 7108; 'program-swap' = 7109; 'default' = 7110; 'open-user' = 7111; 'open-program' = 7112
}
$script:cases = New-Object System.Collections.Generic.List[object]
$script:problems = New-Object System.Collections.Generic.List[string]
$script:measured = [ordered]@{}
$script:engine = $null
$script:watch = $null
$script:current = 'D'

function Get-RuleList {
    <# The rules of a profile. A rule under another one shows which of the two decides. #>
    param([Parameter(Mandatory)][string]$UserSwap, [Parameter(Mandatory)][string]$ProgramSwap)
    # ID, band, action, cell; "both" adds the IPv6 address.
    $table = @"
essential essential permit essential
essential-user user block essential
user-block user block user-block both
user-block-program program permit user-block both
user-allow user permit user-allow
user-allow-program program block user-allow
user-swap user $UserSwap user-swap
privacy privacy block privacy
privacy-program program permit privacy
update update block update
update-program program permit update
program-block program block program-block both
program-allow program permit program-allow both
program-swap program $ProgramSwap program-swap
open-user user permit open-user
open-user-program program block open-user
open-program program permit open-program
default default block - both
"@
    foreach ($line in $table -split '\r?\n') {
        $id, $band, $action, $cell, $both = $line -split ' '
        $rule = [ordered]@{ id = $id; band = $band; action = $action; remote = @($address4) }
        if ($both) { $rule.remote += $address6 }
        if ($cell -ne '-') { $rule.port = $ports[$cell] }
        $rule
    }
}

function Write-TextFile {
    <# UTF-8 without a byte order mark. #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Text)
    [IO.File]::WriteAllText($Path, $Text)
}

function Write-InputFile {
    $profiles = [ordered]@{}
    foreach ($entry in @(@('A', 10), @('L1', $largeBallast))) {
        $profiles[$entry[0]] = [ordered]@{ rules = @(Get-RuleList -UserSwap 'block' -ProgramSwap 'permit'); ballast = $entry[1] }
    }
    foreach ($entry in @(@('B', 10), @('L2', $largeBallast))) {
        $profiles[$entry[0]] = [ordered]@{ rules = @(Get-RuleList -UserSwap 'permit' -ProgramSwap 'block'); ballast = $entry[1] }
    }
    Write-TextFile -Path $policyFile -Text (@{ profiles = $profiles } | ConvertTo-Json -Depth 6)
    $list = foreach ($name in $cells.Keys) {
        $kind = 'new'
        if ($name -like 'open-*') { $kind = 'open' }
        if ($name -eq 'outside') { $kind = 'outside'; $target = '1.1.1.1:443' }
        elseif ($name -like '*-6') { $target = "[$address6]:$($ports[$name -replace '-6$'])" }
        else { $target = "${address4}:$($ports[$name])" }
        [ordered]@{ name = $name; target = $target; kind = $kind }
    }
    Write-TextFile -Path $cellFile -Text (ConvertTo-Json -InputObject @($list))
}

function Open-Tool {
    <# Starts wfp-lab with redirected input and output, so that the script can talk to it. #>
    param([Parameter(Mandatory)][string]$Arguments)
    $info = New-Object Diagnostics.ProcessStartInfo $tool, $Arguments
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $process = [Diagnostics.Process]::Start($info)
    $process.StandardInput.AutoFlush = $true
    $process
}

function Read-Answer {
    <# Reads lines until one has the wanted event; earlier ones are only logged. #>
    param([Parameter(Mandatory)]$Process, [Parameter(Mandatory)][string]$Name)
    while ($true) {
        $task = $Process.StandardOutput.ReadLineAsync()
        if (-not $task.Wait($answerTimeoutMs)) { throw "no answer '$Name' within $answerTimeoutMs ms" }
        if ($null -eq $task.Result) { throw "the program ended before the answer '$Name'" }
        $answer = $task.Result | ConvertFrom-Json
        Write-PocEvent -EventName 'answer' -Outcome $answer.event -Details @{ text = $task.Result }
        if ($answer.event -eq $Name) { return $answer }
    }
}

function Add-Problem {
    param([Parameter(Mandatory)][string]$Text)
    $script:problems.Add("$($script:cases.Count) $($script:cases[$script:cases.Count - 1].Name): $Text")
}

function Open-Case {
    <# Starts a window in the prober. Path: the states that every cell must show in this order, as in
       'E:A>D'. Flicker: cells that may briefly show the opposite, '*' for all blocked ones. Control: a
       change that is wrong on purpose, and the cell that must show it. #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Path, [string[]]$Flicker = @(), [string]$Control = '')
    $script:cases.Add([pscustomobject]@{ Name = $Name; Path = $Path; Flicker = $Flicker; Control = $Control })
    $script:watch.StandardInput.WriteLine("$($script:cases.Count) $Name")
    Start-Sleep -Milliseconds $markMs
}

function Send-Engine {
    param([Parameter(Mandatory)][string]$Line, [Parameter(Mandatory)][string]$Answer)
    $script:engine.StandardInput.WriteLine($Line)
    Read-Answer -Process $script:engine -Name $Answer
}

function Open-Engine {
    param([string]$Drill = '', [string]$Answer = 'started')
    $arguments = "serve --policy $policyFile --state $stateFile"
    if ($Drill) { $arguments += " --arm `"$Drill`"" }
    $script:engine = Open-Tool -Arguments $arguments
    Read-Answer -Process $script:engine -Name $Answer
}

function Close-Engine {
    <# Ends the engine as a crash would. #>
    $script:engine.Kill()
    $script:engine.WaitForExit()
    $script:engine.Dispose()
}

function ConvertTo-Command {
    param([Parameter(Mandatory)][string]$State, [string]$Seconds = '')
    $parts = $State -split ':'
    switch ($parts[0]) {
        'D' { 'set disable A' }
        'E' { "set enable $($parts[1])" }
        'P' { "set pause $($parts[1]) $Seconds".Trim() }
    }
}

function Confirm-State {
    <# Waits a moment, then compares the installed filters, the engine, and the file with a state. #>
    param([Parameter(Mandatory)][string]$State)
    Start-Sleep -Milliseconds $settleMs
    $answer = Send-Engine -Line 'check' -Answer 'checked'
    $wanted = (ConvertTo-Command -State $State) -split ' '
    if (-not $answer.ok) { Add-Problem "check failed: $($answer.failure.error.name)"; return }
    if ($answer.differences -ne 0) { Add-Problem "$($answer.differences) filters differ from $State" }
    if ($answer.wish.mode -ne $wanted[1]) { Add-Problem "the mode is $($answer.wish.mode) instead of $State" }
    if ($State -ne 'D' -and $answer.wish.profile -ne $wanted[2]) { Add-Problem "the profile is $($answer.wish.profile) instead of $State" }
    if ($State -eq 'D' -and $answer.installed -ne 0) { Add-Problem "$($answer.installed) filters are left" }
    $file = [IO.File]::ReadAllText($stateFile) | ConvertFrom-Json
    if ($null -ne $file.intent -or $file.done.mode -ne $answer.wish.mode) { Add-Problem 'the file does not name the final state' }
    $script:current = $State
}

function ConvertTo-Position {
    param([Parameter(Mandatory)][string]$State)
    $parts = $State -split ':'
    if ($parts[0] -eq 'D') { return [pscustomobject]@{ Filters = 'none'; Permit = $false } }
    [pscustomobject]@{ Filters = $parts[1]; Permit = ($parts[0] -eq 'P') }
}

function Get-StateName {
    <# The state that a set of persistent filters gives with or without the permits of a pause. #>
    param([Parameter(Mandatory)][string]$Filters, [Parameter(Mandatory)][bool]$Permit)
    if ($Filters -eq 'none') { return 'D' }
    if ($Permit) { "P:$Filters" } else { "E:$Filters" }
}

function Get-ChangeStep {
    <# The steps of a change with the state that is enforced at each, and the persistent filters that
       would stay after a kill. The permits of a pause come first and go last. #>
    param([Parameter(Mandatory)]$From, [Parameter(Mandatory)]$To)
    $filters = $From.Filters
    $permit = $From.Permit
    $order = 'filters', 'permit'
    if ($To.Permit) { $order = 'permit', 'filters' }
    [pscustomobject]@{ Name = 'intent'; State = (Get-StateName $filters $permit); Filters = $filters }
    foreach ($part in $order) {
        $stages = 'half', 'ready'
        if ($part -eq 'permit') { $stages = @('ready') }
        if (($part -eq 'filters' -and $filters -eq $To.Filters) -or ($part -eq 'permit' -and $permit -eq $To.Permit)) { continue }
        foreach ($stage in $stages) { [pscustomobject]@{ Name = "$part-$stage"; State = (Get-StateName $filters $permit); Filters = $filters } }
        if ($part -eq 'filters') { $filters = $To.Filters } else { $permit = $To.Permit }
        [pscustomobject]@{ Name = "$part-committed"; State = (Get-StateName $filters $permit); Filters = $filters }
    }
}

function Get-ChangePath {
    param([Parameter(Mandatory)]$From, [Parameter(Mandatory)]$To)
    (@(Get-ChangeStep $From $To) | ForEach-Object { $_.State }) -join '>'
}

function Move-Engine {
    <# A change without a fault. Its path is checked like every other. #>
    param([Parameter(Mandatory)][string]$To, [string]$Drill = '', [string]$Control = '')
    if ($To -eq $script:current -and -not $Drill) { return }
    $path = Get-ChangePath (ConvertTo-Position $script:current) (ConvertTo-Position $To)
    Open-Case -Name "change $($script:current) to $To $Drill".Trim() -Path $path -Control $Control
    if ($Drill) { Send-Engine -Line "arm $Drill" -Answer 'armed' | Out-Null }
    $answer = Send-Engine -Line (ConvertTo-Command -State $To) -Answer 'changed'
    if (-not $answer.ok) { Add-Problem "the change failed: $($answer.failure.api) $($answer.failure.error.name)" }
    Confirm-State -State $To
    $answer
}

function Test-Kill {
    param([Parameter(Mandatory)][string]$To, [Parameter(Mandatory)]$Steps, [Parameter(Mandatory)][int]$Index, [string]$Drill = '')
    $step = $Steps[$Index]
    $left = [pscustomobject]@{ Filters = $step.Filters; Permit = $false }
    $states = @($Steps[0..$Index] | ForEach-Object { $_.State }) + @(Get-ChangePath $left (ConvertTo-Position $To))
    Open-Case -Name "kill $($script:current) to $To at $($step.Name)" -Path ($states -join '>')
    Send-Engine -Line "arm hold:$($step.Name) $Drill" -Answer 'armed' | Out-Null
    Send-Engine -Line (ConvertTo-Command -State $To) -Answer 'held' | Out-Null
    Start-Sleep -Milliseconds $settleMs
    Close-Engine
    Start-Sleep -Milliseconds $settleMs
    $answer = Open-Engine
    if (-not $answer.ok) { Add-Problem 'the next start failed' }
    Confirm-State -State $To
}

function Test-Refusal {
    <# A change that Windows or the disk refuses leaves everything as it is. #>
    param([Parameter(Mandatory)][string]$To, [string]$Drill = '')
    $from = $script:current
    Open-Case -Name "refuse $from to $To $Drill".Trim() -Path $from
    if ($Drill) { Send-Engine -Line "arm $Drill" -Answer 'armed' | Out-Null }
    $answer = Send-Engine -Line (ConvertTo-Command -State $To) -Answer 'changed'
    if ($answer.ok) { Add-Problem 'the change succeeded' }
    else { $script:measured["refused: $from to $To $Drill".Trim()] = "$($answer.failure.api): $($answer.failure.error.name)" }
    Confirm-State -State $from
}

function Get-Sequence {
    <# Joins marks without repetitions: 'oox' becomes 'ox'. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Marks)
    $Marks -replace '(.)\1+', '$1'
}

function Get-ExpectedSequence {
    param([Parameter(Mandatory)][string]$Cell, [Parameter(Mandatory)][string]$Path)
    $marks = foreach ($state in $Path -split '>') { $cells[$Cell][$columns[($state -replace 'L1', 'A' -replace 'L2', 'B')]] }
    Get-Sequence -Marks (-join $marks)
}

function Get-RunMark {
    param([Parameter(Mandatory)][string]$Outcome)
    if ($Outcome -eq 'ok') { return 'o' }
    if ($Outcome -eq 'WSAEACCES 10013') { return 'x' }
    if ($Outcome -eq 'WSAECONNABORTED 10053' -or $Outcome -eq 'WSAECONNRESET 10054') { return 'c' }
    '?'
}

function Test-Cell {
    <# Compares one cell of one case with the expectation; returns a problem or nothing. #>
    param([Parameter(Mandatory)]$Case, [Parameter(Mandatory)][string]$Cell, [Parameter(Mandatory)]$Runs)
    $Runs = @($Runs | ForEach-Object { $_ })
    $probes = 0
    foreach ($run in $Runs) {
        $probes += $run.count
        $script:largestGapUs = [Math]::Max($script:largestGapUs, $run.gap_us)
        if ($run.gap_us -gt $maximumGapMs * 1000) { "${Cell}: $([int]($run.gap_us / 1000)) ms without a probe" }
    }
    if ($probes -lt $minimumProbes) { "${Cell}: only $probes probes" }
    $script:probeCount += $probes
    $expected = Get-ExpectedSequence -Cell $Cell -Path $Case.Path
    # "c" is a connection that was cut; it belongs to a change from allowed to blocked.
    $observed = Get-Sequence -Marks ((-join ($Runs | ForEach-Object { Get-RunMark $_.outcome })) -creplace 'ocx', 'ox')
    if ($observed.Length -ne $Runs.Count) { $Runs = @($Runs | Where-Object { (Get-RunMark $_.outcome) -cne 'c' }) }
    if ($Case.Control -eq $Cell) {
        $script:controls[$Case.Name] = [ordered]@{ cell = $Cell; expected_without_fault = $expected; observed = $observed }
        if ($observed -ceq $expected) { "${Cell}: the fault was not seen" }
        elseif ($observed.Length -eq 3) { $script:controls[$Case.Name].gap_ms = [int](($Runs[2].from_us - $Runs[0].to_us) / 1000) }
        return
    }
    if ($observed -ceq $expected -or $Case.Control) { return }
    $may = ($Case.Flicker -contains $Cell) -or ($Case.Flicker -contains '*' -and $expected -ceq 'x' -and $Cell -ne 'outside')
    $flicker = @{ 'x' = 'xox'; 'o' = 'oxo' }[$expected]
    if ($may -and $observed -ceq $flicker) {
        $openMs = ($Runs[2].from_us - $Runs[0].to_us) / 1000
        $script:repairMs[$Case.Name] = [Math]::Max([double]$script:repairMs[$Case.Name], $openMs)
        if ($openMs -gt $maximumRepairMs) { "${Cell}: repaired after $([int]$openMs) ms" }
        return
    }
    "${Cell}: expected $expected, observed $observed ($(($Runs | ForEach-Object { '{0} x{1}' -f $_.outcome, $_.count }) -join ', '))"
}

function Get-Spread {
    <# Time between the first and the last cell that changed in a case with one change, in ms. #>
    param([Parameter(Mandatory)]$Window)
    $times = foreach ($cell in $Window.cells.PSObject.Properties) {
        $runs = @($cell.Value | ForEach-Object { $_ })
        if ($runs.Count -eq 2) { $runs[1].from_us / 1000 }
    }
    if (@($times).Count -gt 1) { $range = $times | Measure-Object -Minimum -Maximum; $range.Maximum - $range.Minimum }
}

# Preparation. The rule of Windows Firewall and the measurement of the sessions come before the engine.
Write-PocEvent -EventName 'poc.start' -Outcome 'ok' -Details @{ poc = 'PoC-08 modes'; phase = $Phase }
$clock = [Diagnostics.Stopwatch]::StartNew()
New-Item -ItemType Directory -Path $work -Force | Out-Null
Copy-Item -LiteralPath 'C:\poc\wfp-lab.exe' -Destination $tool
Invoke-RequiredWfpLab -Arguments @('recover') | Out-Null
New-NetFirewallRule -DisplayName 'warden-poc-outside' -Direction Outbound -Action Block -Protocol TCP -RemoteAddress '1.1.1.1' -RemotePort 443 -Profile Any | Out-Null
$script:measured['sessions'] = Invoke-RequiredWfpLab -Arguments @('sessions') | ConvertFrom-Json
Invoke-RequiredWfpLab -Arguments @('recover') | Out-Null
$othersBefore = @(Invoke-RequiredWfpLab -Arguments @('others') | ConvertFrom-Json | ForEach-Object { $_ })
Write-InputFile

$script:watch = Open-Tool -Arguments "watch --cells $cellFile"
Read-Answer -Process $script:watch -Name 'ready' | Out-Null
Start-Sleep -Milliseconds 500

# The first start finds no file and must not change anything; then the first choice is made.
Open-Case -Name 'first start without a file' -Path 'D>E:A'
if ((Open-Engine).ok) { Add-Problem 'the engine did not report the missing file' }
Send-Engine -Line 'set enable A' -Answer 'changed' | Out-Null
Confirm-State -State 'E:A'

# Kills at every step of every change.
foreach ($transition in 'E:A>P:A', 'P:A>E:A', 'E:A>D', 'D>E:A', 'P:A>D', 'D>P:A', 'E:A>E:B', 'P:A>P:B') {
    $from, $to = $transition -split '>'
    $steps = @(Get-ChangeStep (ConvertTo-Position $from) (ConvertTo-Position $to))
    $drill = ''
    # Replacing every filter is the harder case: the rules that both profiles share are touched too.
    if ($transition -eq 'E:A>E:B') { $drill = 'wipe' }
    for ($i = 0; $i -lt $steps.Count; $i++) {
        Move-Engine -To $from | Out-Null
        Test-Kill -To $to -Steps $steps -Index $i -Drill $drill
    }
}
Move-Engine -To 'E:A' | Out-Null
Open-Case -Name 'kill twice' -Path 'E:A>E:B'
Send-Engine -Line 'arm hold:intent' -Answer 'armed' | Out-Null
Send-Engine -Line 'set enable B' -Answer 'held' | Out-Null
Close-Engine
Open-Engine -Drill 'hold:filters-half' -Answer 'held' | Out-Null
Start-Sleep -Milliseconds $settleMs
Close-Engine
Start-Sleep -Milliseconds $settleMs
Open-Engine | Out-Null
Confirm-State -State 'E:B'

# Refused changes.
Move-Engine -To 'E:A' | Out-Null
Test-Refusal -To 'E:B' -Drill 'fail:filters wipe'
Test-Refusal -To 'P:A' -Drill 'fail:permit'
New-Item -ItemType Directory -Path "$stateFile.tmp" | Out-Null
Test-Refusal -To 'D'
Remove-Item -LiteralPath "$stateFile.tmp"
Move-Engine -To 'D' | Out-Null
Test-Refusal -To 'P:A' -Drill 'fail:filters'
Move-Engine -To 'P:A' | Out-Null
Move-Engine -To 'E:A' | Out-Null

# Files that cannot be used.
$valid = [IO.File]::ReadAllText($stateFile)
foreach ($file in @(@('damaged', $valid.Substring(0, 40)), @('newer', ($valid -replace '"schema":1', '"schema":2')), @('missing', ''))) {
    Open-Case -Name "start with a $($file[0]) file" -Path 'E:A'
    Close-Engine
    if ($file[1]) { Write-TextFile -Path $stateFile -Text $file[1] } else { Remove-Item -LiteralPath $stateFile }
    $answer = Open-Engine
    if ($answer.ok) { Add-Problem 'the engine did not report the file' }
    Start-Sleep -Milliseconds $settleMs
    $answer = Send-Engine -Line 'set enable A' -Answer 'changed'
    if (-not $answer.ok) { Add-Problem 'the new choice failed' }
    if ($answer.parts[0].deleted + $answer.parts[0].added -ne 0) { Add-Problem 'the filters were not left as they were' }
    Confirm-State -State 'E:A'
}

# Pauses with an end.
Open-Case -Name 'pause that ends' -Path 'E:A>P:A>E:A'
$paused = Send-Engine -Line "set pause A $pauseSeconds" -Answer 'changed'
$resumed = Read-Answer -Process $script:engine -Name 'resumed'
$lateMs = $resumed.ts_ms - $paused.wish.until_ms
$script:measured['pause ended late by ms'] = $lateMs
if ($lateMs -lt 0 -or $lateMs -gt $maximumLateMs) { Add-Problem "the pause ended $lateMs ms after its time" }
Confirm-State -State 'E:A'
Open-Case -Name 'pause that ends while the file cannot be written' -Path 'E:A>P:A>E:A'
$paused = Send-Engine -Line "set pause A $pauseSeconds" -Answer 'changed'
New-Item -ItemType Directory -Path "$stateFile.tmp" | Out-Null
$resumed = Read-Answer -Process $script:engine -Name 'resumed'
if ($resumed.ok) { Add-Problem 'the file was written' }
if ($resumed.ts_ms - $paused.wish.until_ms -gt $maximumLateMs) { Add-Problem 'the pause ended too late' }
Start-Sleep -Milliseconds $settleMs
$answer = Send-Engine -Line 'check' -Answer 'checked'
if ($answer.wish.mode -ne 'enable' -or $answer.differences -ne 0) { Add-Problem 'the engine does not enforce the profile' }
Remove-Item -LiteralPath "$stateFile.tmp"
Send-Engine -Line 'set enable A' -Answer 'changed' | Out-Null
Confirm-State -State 'E:A'
Open-Case -Name 'pause that ends while the engine is off' -Path 'E:A>P:A>E:A'
Send-Engine -Line "set pause A $pauseSeconds" -Answer 'changed' | Out-Null
Start-Sleep -Milliseconds $settleMs
Close-Engine
Start-Sleep -Milliseconds ($pauseSeconds * 1000)
Open-Engine | Out-Null
Confirm-State -State 'E:A'

# Changes by other programs.
$strong = "$([uint64]::MaxValue)"
Open-Case -Name 'outside: one filter deleted' -Path 'E:A' -Flicker 'user-block'
Invoke-RequiredWfpLab -Arguments @('delete', '--name', 'user-block#connect4') | Out-Null
Read-Answer -Process $script:engine -Name 'repaired' | Out-Null
Confirm-State -State 'E:A'
Open-Case -Name 'outside: everything removed by recover' -Path 'E:A' -Flicker '*'
Invoke-RequiredWfpLab -Arguments @('recover') | Out-Null
Read-Answer -Process $script:engine -Name 'repaired' | Out-Null
Confirm-State -State 'E:A'
Open-Case -Name 'outside: a filter added' -Path 'E:A' -Flicker 'program-allow'
Invoke-RequiredWfpLab -Arguments @('add', '--name', 'stray', '--layer', 'connect4', '--action', 'block', '--remote-ip', $address4,
    '--remote-port', "$($ports['program-allow'])", '--protocol', 'tcp', '--weight', $strong) | Out-Null
Read-Answer -Process $script:engine -Name 'repaired' | Out-Null
Confirm-State -State 'E:A'
Open-Case -Name 'outside: one filter deleted while the engine is off' -Path 'E:A' -Flicker 'user-block'
Close-Engine
Invoke-RequiredWfpLab -Arguments @('delete', '--name', 'user-block#connect4') | Out-Null
Start-Sleep -Milliseconds $settleMs
Open-Engine | Out-Null
Confirm-State -State 'E:A'
Move-Engine -To 'P:A' | Out-Null
Open-Case -Name 'outside: a permit of the pause deleted' -Path 'P:A' -Flicker 'default', 'program-block'
Invoke-RequiredWfpLab -Arguments @('delete', '--name', 'pause#connect4') | Out-Null
Read-Answer -Process $script:engine -Name 'repaired' | Out-Null
Confirm-State -State 'P:A'

# The recovery command while the engine runs.
foreach ($from in 'P:A', 'E:A') {
    Move-Engine -To $from | Out-Null
    Open-Case -Name "recover in $from" -Path "$from>D"
    $script:measured["recover in $from"] = Invoke-RequiredWfpLab -Arguments @('recover', '--state', $stateFile) | ConvertFrom-Json
    Read-Answer -Process $script:engine -Name 'adopted' | Out-Null
    Confirm-State -State 'D'
    Close-Engine
    Open-Engine | Out-Null
    Confirm-State -State 'D'
}

# Large profiles, and two changes that are wrong on purpose.
$large = foreach ($change in @(@('E:L1', ''), @('E:L2', ''), @('E:L1', 'wipe'), @('P:L1', ''), @('P:L2', 'wipe'), @('D', ''), @('E:L1', ''))) {
    $before = $script:current
    $answer = Move-Engine -To $change[0] -Drill $change[1]
    [ordered]@{ change = "$before to $($change[0]) $($change[1])".Trim(); elapsed_ms = [int]($answer.elapsed_us / 1000); parts = $answer.parts }
}
Move-Engine -To 'E:L2' -Drill 'wipe no-transaction' -Control 'user-block' | Out-Null
Move-Engine -To 'P:L2' | Out-Null
Move-Engine -To 'D' -Drill 'wrong-order' -Control 'program-block' | Out-Null

# An idle engine compares nothing.
Move-Engine -To 'E:A' | Out-Null
$idleBefore = (Send-Engine -Line 'check' -Answer 'checked').comparisons
Start-Sleep -Seconds 1
$script:measured['comparisons in 1 s without a change'] = (Send-Engine -Line 'check' -Answer 'checked').comparisons - $idleBefore

# End: the filters stay without the engine, then everything is removed.
Open-Case -Name 'engine ends' -Path 'E:A>D'
$script:engine.StandardInput.WriteLine('quit')
$script:engine.WaitForExit()
Start-Sleep -Milliseconds $settleMs
$left = @(Invoke-RequiredWfpLab -Arguments @('list') | ConvertFrom-Json | ForEach-Object { $_ }).Count
if ($left -eq 0) { Add-Problem 'no filters were left' }
Invoke-RequiredWfpLab -Arguments @('recover') | Out-Null
Start-Sleep -Milliseconds $settleMs
$script:watch.StandardInput.Close()
$text = $script:watch.StandardOutput.ReadToEnd()
Write-TextFile -Path (Join-Path $script:PocOut 'watch.json') -Text $text
$othersAfter = @(Invoke-RequiredWfpLab -Arguments @('others') | ConvertFrom-Json | ForEach-Object { $_ })
$missing = @($othersBefore | Where-Object { $othersAfter -notcontains $_ })
Remove-NetFirewallRule -DisplayName 'warden-poc-outside'
Write-PocEvent -EventName 'cases.done' -Outcome 'ok' -Details @{ seconds = [int]$clock.Elapsed.TotalSeconds; cases = $script:cases.Count }

# Evaluation.
$script:largestGapUs = 0
$script:probeCount = 0
$script:controls = [ordered]@{}
$script:repairMs = [ordered]@{}
$windows = @(($text | ConvertFrom-Json).windows | ForEach-Object { $_ })
$spreads = New-Object System.Collections.Generic.List[double]
for ($i = 0; $i -lt $script:cases.Count; $i++) {
    # Window 0 is the time before the first case.
    $case = $script:cases[$i]
    $window = $windows[$i + 1]
    if ($window.name -ne "$($i + 1) $($case.Name)") { throw "window $($i + 1) is '$($window.name)'" }
    foreach ($name in $cells.Keys) {
        foreach ($problem in @(Test-Cell -Case $case -Cell $name -Runs $window.cells.$name)) { $script:problems.Add("$($window.name): $problem") }
    }
    $states = @($case.Path -split '>' | Select-Object -Unique)
    if ($case.Name -like 'change *' -and $states.Count -eq 2 -and -not $case.Control) { Get-Spread -Window $window | ForEach-Object { $spreads.Add($_) } }
}
if ($missing.Count -gt 0) { $script:problems.Add("$($missing.Count) filters of others are gone: $($missing -join ', ')") }
if ($script:controls.Count -ne 2) { $script:problems.Add('not both wrong changes were evaluated') }
# What a kill during a transaction does to everyone, by the order of the sessions. The last one leaves the
# sandbox without a usable filtering engine, so it comes at the end.
$cleanup = [ordered]@{}
Invoke-RequiredWfpLab -Arguments @('setup', '--persistent') | Out-Null
foreach ($layout in 'single', 'dynamic-first', 'fixed-first') {
    $process = Open-Tool -Arguments "crash --layout $layout"
    Read-Answer -Process $process -Name 'ready' | Out-Null
    $process.Kill()
    $process.WaitForExit()
    $cleanup[$layout] = Invoke-RequiredWfpLab -Arguments @('lock', '--wait-ms', '500', '--seconds', "$cleanupSeconds") | ConvertFrom-Json
}

$kills = @($script:cases | Where-Object { $_.Name -like 'kill*' }).Count
$pass = $script:problems.Count -eq 0

$result = [ordered]@{
    poc                = 'PoC-08 modes'
    hypothesis         = 'Mode and profile changes leave no gap, survive a kill at every step, and are repaired after changes by others'
    pass               = $pass
    cases              = $script:cases.Count
    kills              = $kills
    problems           = @($script:problems)
    probes             = $script:probeCount
    largest_gap_ms     = [Math]::Round($script:largestGapUs / 1000, 1)
    cell_spread_ms     = $(if ($spreads.Count) { $range = $spreads | Measure-Object -Maximum -Average; [ordered]@{ changes = $spreads.Count; average = [Math]::Round($range.Average, 1); maximum = [Math]::Round($range.Maximum, 1) } })
    wrong_on_purpose   = $script:controls
    open_until_repair  = $script:repairMs
    others_before      = $othersBefore.Count
    others_added       = @($othersAfter | Where-Object { $othersBefore -notcontains $_ }).Count
    large_profiles     = @($large)
    measured           = $script:measured
    cleanup_after_kill = $cleanup
    paths              = @($script:cases | ForEach-Object { '{0}: {1}' -f $_.Name, $_.Path })
}
$result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $script:PocOut 'summary.json') -Encoding UTF8
Write-PocEvent -EventName 'poc.end' -Outcome ($(if ($pass) { 'pass' } else { 'fail' })) -Details @{ poc = 'PoC-08 modes'; problems = $script:problems.Count }
if ($pass) { exit 0 } else { exit 1 }
