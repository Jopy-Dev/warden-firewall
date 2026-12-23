<#
.SYNOPSIS
PoC-07, Group Policy: do firewall rules from Group Policy and the filters of warden respect each other in
every mode, also when the policy ignores local rules?

.DESCRIPTION
Runs inside Windows Sandbox as SYSTEM (Invoke-SandboxPoc.ps1 with -Phases 2, -CopyPath for wfp-lab.exe
and PocCommon.ps1, and -PeerScript Open-SandboxSession.ps1).

Phase 1 writes firewall rules and settings into the local Group Policy object with the NetSecurity
cmdlets of Windows (-PolicyStore localhost). Windows processes the policy when a sign-in session exists,
so the host opens the window of the sandbox for about two seconds. The firewall service takes the policy
up when it starts, so the sandbox restarts. The policy blocks outbound traffic by default. On a private
network it also ignores local rules (AllowLocalFirewallRules = False); on a public one it does not. The
type of the network can be switched while everything runs, so one policy covers both cases.

Phase 2 lets `wfp-lab serve` stand in for the engine, with permits and blocks in every band, and moves it
through Enable, Pause, and Disable on both types of network. `wfp-lab watch` probes 12 connections to
public DNS servers. Those that must always be blocked leave no traffic and are probed about 200 times per
second, the others about 3 times. Then the host connects to four ports for the inbound direction, with
filters that `wfp-lab add` sets.

WRITTEN BEFORE THE FIRST RUN. All must hold:
- origin, without which a run does not count: the log of the Group Policy service says that it processed
  the "Local Group Policy". Windows lists every policy rule in the resulting set of policy (RSOP) and none
  in the local store, and reports every one as active with the source "GroupPolicy" and as enforced on
  both types of network. The two kinds of local rules are reported as local, as enforced on the public
  network, and as not enforced on the private one.
- both must agree: in every state a connection gets through exactly when warden and Windows Firewall both
  allow it. So a policy block and the default block of the policy hold against every permit of warden,
  the one of a pause included, and in Disable. A block of warden holds against an allow rule of the
  policy as long as its band is active, and only then.
- no gap: in every change of the mode each connection shows only the outcomes of the states before and
  after it. When the type of the network changes, this holds for the connections that warden blocks
  before and after; what Windows does to the others in this moment is measured, not judged.
- local rules: a local block and a local allow rule count on the public network and are ignored on the
  private one. warden's permits do not bring an ignored allow rule back, and warden's blocks do not
  depend on the setting.
- inbound: the same four combinations for TCP from another computer.
- events: a net event names the policy rule for every connection that it blocks, the filter of warden
  for every one that warden blocks, and the default filter of Windows Firewall for the one without a rule.
- nothing foreign changed: the policy file, the stored policy, the local rules and settings of Windows
  Firewall, and the filters of others are the same after the changes of the mode as before. The engine
  changes no filter without a command, also when Windows exchanges its filters.
- conditions reached: every target answers before the policy exists; every connection has at least 3
  probes in the last state of each case, and the fast ones never go more than 100 ms without one; a
  connection that must get through may lose one probe in four on the internet, and none may be lost where
  it must be blocked. One change is wrong on purpose and has to be seen: a hard permit opens a connection
  that the policy blocks (PoC-07 measured this for a local rule). That is why warden never sets one.

Measured without a condition: how long Windows takes to switch the type of the network, how often the
engine compares its filters then, and what the connections show that warden does not decide.

Not covered: a policy that changes while warden runs. The firewall service of the sandbox did not take up
a changed policy before its next start, also after a gpupdate that succeeded; the cause is not known.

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
$carryFile = Join-Path $script:PocOut 'phase1.json'
$policyKey = 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall'
$localKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy'
$policyFolder = 'C:\Windows\System32\GroupPolicy'
$policyLog = 'Microsoft-Windows-GroupPolicy/Operational'
$prefix = 'warden-poc-'
$imageRule = 'Container: allow outbound'
$dwellMs = 1800
$markMs = 60
$inboundSeconds = 6
$collectorSeconds = 50
$answerTimeoutMs = 15000
$sessionTimeoutMs = 20000
$minimumProbes = 3
$maximumGapMs = 100
$maximumClockOffsetMs = 500
$intervalUs = @{ fast = 4000; slow = 300000 }

trap {
    Write-PocEvent -EventName 'poc.error' -Outcome 'error' -Details @{ phase = $Phase; message = "$_"; position = $_.InvocationInfo.PositionMessage }
    exit 1
}

function ConvertTo-Cell {
    <# Turns the lines of a table into objects. "-" means none. #>
    param([Parameter(Mandatory)][string[]]$Column, [Parameter(Mandatory)][string]$Table)
    foreach ($line in $Table -split '\r?\n') {
        $values = -split $line
        $cell = [ordered]@{}
        for ($i = 0; $i -lt $Column.Count; $i++) {
            $cell[$Column[$i]] = ''
            if ($values[$i] -ne '-') { $cell[$Column[$i]] = $values[$i] }
        }
        [pscustomobject]$cell
    }
}

# What decides each connection: a rule of the policy, a local rule, and a rule of warden. Warden lists its
# verdict in Enable, Pause, and Disable, Firewall the one of Windows Firewall on a public and on a private
# network: o allows, x blocks. Without a rule, warden's default blocks in Enable, and so does the policy.
$outbound = @(ConvertTo-Cell -Column Name, Address, Port, Policy, Local, Band, Action, Warden, Firewall -Table @'
policy-block-program 8.8.4.4 443 block - program permit ooo xx
policy-block-user 8.8.8.8 443 block - user permit ooo xx
policy-block-none 8.8.4.4 53 block - - - xoo xx
policy-default-user 8.8.8.8 53 - - user permit ooo xx
policy-allow-user 1.1.1.1 443 allow - user block xxo oo
policy-allow-privacy 1.0.0.1 443 allow - privacy block xxo oo
policy-allow-update 1.1.1.1 53 allow - update block xxo oo
policy-allow-program 1.0.0.1 53 allow - program block xoo oo
policy-allow-none 1.1.1.1 80 allow - - - xoo oo
policy-allow-permit 1.0.0.1 80 allow - program permit ooo oo
local-block-user 1.1.1.1 853 allow block user permit ooo xo
local-allow-user 1.0.0.1 853 - allow user permit ooo ox
'@)
# The same for connections from the host. Warden: without its filters, and with them.
$inbound = @(ConvertTo-Cell -Column Name, Port, Policy, Local, Action, Warden, Firewall -Table @'
in-policy-block 5601 block - permit oo xx
in-policy-allow 5602 allow - block ox oo
in-policy-open 5603 allow - - oo oo
in-local-allow 5604 - allow permit oo ox
'@)
$networks = 'Public', 'Private'
$modes = 'enable', 'pause', 'disable'
$script:problems = New-Object System.Collections.Generic.List[string]
$script:cases = New-Object System.Collections.Generic.List[object]
$script:unasked = New-Object System.Collections.Generic.List[string]
$script:watches = [ordered]@{}
$script:engine = $null
$script:state = ''

function Save-Json {
    param([Parameter(Mandatory)]$Value, [Parameter(Mandatory)][string]$Path)
    [IO.File]::WriteAllText($Path, (ConvertTo-Json -InputObject $Value -Depth 8))
}

function Test-Reachable {
    <# Three attempts, because the internet loses a probe now and then. #>
    param([Parameter(Mandatory)]$Cell)
    foreach ($attempt in 1..3) {
        if (Test-PocTcp -Address $Cell.Address -Port $Cell.Port -Label "baseline $attempt") { return $true }
    }
    $false
}

function Add-FirewallRule {
    <# One rule per connection, so that events and lists name exactly one. #>
    param([Parameter(Mandatory)]$Cell, [Parameter(Mandatory)][ValidateSet('Policy', 'Local')][string]$Source)
    $action = $Cell.$Source
    if (-not $action) { return }
    $rule = @{ DisplayName = "$prefix$($Source.ToLowerInvariant())-$($Cell.Name)"; Protocol = 'TCP'; Action = $action; Profile = 'Any' }
    if ($Source -eq 'Policy') { $rule.PolicyStore = 'localhost' }
    if ($Cell.PSObject.Properties['Address']) { $rule += @{ Direction = 'Outbound'; RemoteAddress = $Cell.Address; RemotePort = $Cell.Port } }
    else { $rule += @{ Direction = 'Inbound'; LocalPort = $Cell.Port } }
    New-NetFirewallRule @rule | Out-Null
}

function Wait-PolicyEvent {
    <# Waits until the Group Policy service reports that it has processed the policy of the computer. #>
    param([Parameter(Mandatory)][datetime]$Since)
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while ($watch.ElapsedMilliseconds -lt $sessionTimeoutMs) {
        $done = Get-WinEvent -FilterHashtable @{ LogName = $policyLog; Id = 8000, 8004; StartTime = $Since } -MaxEvents 1 -ErrorAction SilentlyContinue
        if ($done) { return [int]$watch.ElapsedMilliseconds }
        Start-Sleep -Milliseconds 100
    }
    throw "Group Policy was not processed within $sessionTimeoutMs ms; was -PeerScript Open-SandboxSession.ps1 given?"
}

function Get-StoredPolicyName {
    <# Names of the test rules that Group Policy has stored for the firewall. #>
    $key = Get-Item -LiteralPath "$policyKey\FirewallRules" -ErrorAction SilentlyContinue
    if (-not $key) { return }
    foreach ($name in $key.GetValueNames()) {
        if ("$($key.GetValue($name))" -match "\|Name=($prefix[^|]+)\|") { $Matches[1] }
    }
}

function Get-KeyText {
    <# Every value below a registry key, one line each. #>
    param([Parameter(Mandatory)][string]$Path)
    $key = Get-Item -LiteralPath $Path
    foreach ($name in $key.GetValueNames()) { "$($key.Name)|$name|$(@($key.GetValue($name)) -join ',')" }
    foreach ($child in $key.GetSubKeyNames()) { Get-KeyText -Path "$Path\$child" }
}

function Get-ForeignConfiguration {
    <# What belongs to Windows Firewall and Group Policy, as text that can be compared. #>
    foreach ($file in Get-ChildItem -LiteralPath $policyFolder -Recurse -File -Force) { "$($file.FullName)|$((Get-FileHash -LiteralPath $file.FullName).Hash)" }
    Get-KeyText -Path $policyKey
    Get-KeyText -Path $localKey
}

function Get-OtherFilter {
    @(Invoke-RequiredWfpLab -Arguments @('others') | ConvertFrom-Json | ForEach-Object { $_ })
}

function Compare-Text {
    <# Adds a problem for every line that only one of the two lists has. #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Before,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$After)
    foreach ($line in @(Compare-Object -ReferenceObject $Before -DifferenceObject $After)) {
        $side = @{ '<=' = 'gone'; '=>' = 'new' }[$line.SideIndicator]
        $script:problems.Add("${Name}: $side $($line.InputObject)")
    }
}

function Get-RuleReport {
    <# The test rules as Windows reports them for the active network. #>
    $report = [ordered]@{}
    foreach ($rule in @(Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore | Where-Object { $_.DisplayName -like "$prefix*" })) {
        $status = @($rule.EnforcementStatus | ForEach-Object { "$_" })
        $report[$rule.DisplayName] = [ordered]@{ source = "$($rule.PolicyStoreSourceType)"; enforced = ($status -contains 'Enforced'); status = $status -join ',' }
    }
    $report
}

function Test-RuleReport {
    <# Compares the report with what the policy asks for on this type of network. #>
    param([Parameter(Mandatory)]$Report, [Parameter(Mandatory)][string]$Network)
    foreach ($cell in $outbound + $inbound) {
        foreach ($source in 'Policy', 'Local') {
            if (-not $cell.$source) { continue }
            $name = "$prefix$($source.ToLowerInvariant())-$($cell.Name)"
            $kind = @{ Policy = 'GroupPolicy'; Local = 'Local' }[$source]
            $wanted = $source -eq 'Policy' -or $Network -eq 'Public'
            $entry = $Report[$name]
            if (-not $entry) { $script:problems.Add("origin: $name is not active on the $Network network"); continue }
            if ($entry.source -ne $kind) { $script:problems.Add("origin: $name has the source $($entry.source)") }
            if ($entry.enforced -ne $wanted) { $script:problems.Add("origin: enforced is $($entry.enforced) for $name on the $Network network ($($entry.status))") }
        }
    }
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
    <# Reads lines until one has the wanted event. Every other line is something that nobody asked for. #>
    param([Parameter(Mandatory)]$Process, [Parameter(Mandatory)][string]$Name)
    while ($true) {
        $task = $Process.StandardOutput.ReadLineAsync()
        if (-not $task.Wait($answerTimeoutMs)) { throw "no answer '$Name' within $answerTimeoutMs ms" }
        if ($null -eq $task.Result) { throw "the program ended before the answer '$Name'" }
        $answer = $task.Result | ConvertFrom-Json
        Write-PocEvent -EventName 'answer' -Outcome $answer.event -Details @{ text = $task.Result }
        if ($answer.event -eq $Name) { return $answer }
        $script:unasked.Add($task.Result)
    }
}

function Send-Engine {
    param([Parameter(Mandatory)][string]$Line, [Parameter(Mandatory)][string]$Answer)
    $script:engine.StandardInput.WriteLine($Line)
    Read-Answer -Process $script:engine -Name $Answer
}

function Open-Case {
    <# Starts a window in both probers. Path: the states, as in 'Public:enable>Public:pause'. #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Path, [ValidateSet('mode', 'network', 'control')][string]$Kind = 'mode')
    $script:cases.Add([pscustomobject]@{ Name = $Name; Path = $Path; Kind = $Kind })
    foreach ($watch in $script:watches.Values) { $watch.StandardInput.WriteLine("$($script:cases.Count) $Name") }
    Start-Sleep -Milliseconds $markMs
}

function Move-Mode {
    param([Parameter(Mandatory)][string]$To)
    $network = ($script:state -split ':')[0]
    Open-Case -Name "$($script:state) to $To" -Path "$($script:state)>${network}:$To"
    $answer = Send-Engine -Line "set $To A" -Answer 'changed'
    if (-not $answer.ok) { $script:problems.Add("the change to $To failed: $($answer.failure.api) $($answer.failure.error.name)") }
    $script:state = "${network}:$To"
    Start-Sleep -Milliseconds $dwellMs
    $check = Send-Engine -Line 'check' -Answer 'checked'
    if (-not $check.ok -or $check.differences -ne 0) { $script:problems.Add("filters differ from the wanted ones in $($script:state)") }
}

function Move-Network {
    <# Switches the type of the network, on which Windows exchanges the filters of its firewall. #>
    param([Parameter(Mandatory)][string]$To, [switch]$Quiet)
    $mode = ($script:state -split ':')[1]
    if (-not $Quiet) { Open-Case -Name "$($script:state) to $To" -Path "$($script:state)>${To}:$mode" -Kind 'network' }
    $watch = [Diagnostics.Stopwatch]::StartNew()
    Get-NetConnectionProfile | Set-NetConnectionProfile -NetworkCategory $To
    Write-PocEvent -EventName 'network.switched' -Outcome 'ok' -Details @{ to = $To; ms = $watch.ElapsedMilliseconds }
    $script:state = "${To}:$mode"
    Start-Sleep -Milliseconds $dwellMs
}

function Get-Verdict {
    <# The hypothesis of this PoC: a connection gets through exactly when both sides allow it. #>
    param([Parameter(Mandatory)]$Cell, [Parameter(Mandatory)][string]$State)
    $network, $mode = $State -split ':'
    $warden = $Cell.Warden[[array]::IndexOf($modes, $mode)]
    $firewall = $Cell.Firewall[[array]::IndexOf($networks, $network)]
    if ($warden -eq 'o' -and $firewall -eq 'o') { 'o' } else { 'x' }
}

function Get-Sequence {
    <# Joins marks without repetitions: 'oox' becomes 'ox'. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Marks)
    $Marks -replace '(.)\1+', '$1'
}

function Get-Total {
    <# Sum of the counts; Measure-Object of Windows PowerShell has no sum for an empty list. #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Item)
    $total = 0
    foreach ($entry in $Item) { $total += $entry.count }
    $total
}

function Get-RunMark {
    param([Parameter(Mandatory)][string]$Outcome)
    switch -Exact ($Outcome) {
        'ok' { return 'o' }
        'WSAEACCES 10013' { return 'x' }
        'timeout' { return 'l' }
        { $_ -in 'WSAECONNABORTED 10053', 'WSAECONNRESET 10054' } { return 'c' }
    }
    '?'
}

function Test-Cell {
    <# Compares one connection of one case with the expectation; returns problems or nothing. #>
    param([Parameter(Mandatory)]$Case, [Parameter(Mandatory)]$Cell, [Parameter(Mandatory)]$Runs)
    $states = $Case.Path -split '>'
    $expected = Get-Sequence -Marks (-join @($states | ForEach-Object { Get-Verdict -Cell $Cell -State $_ }))
    $marked = @($Runs | ForEach-Object { $_ } | ForEach-Object { [pscustomobject]@{ Mark = Get-RunMark -Outcome $_.outcome; Count = $_.count; Outcome = $_.outcome; Gap = $_.gap_us } })
    $total = Get-Total -Item $marked
    $lost = Get-Total -Item @($marked | Where-Object { $_.Mark -eq 'l' })
    $script:probeCount += $total
    $text = ($marked | ForEach-Object { '{0} x{1}' -f $_.Outcome, $_.Count }) -join ', '
    $isFast = $Cell.Firewall -eq 'xx'
    if ($isFast) {
        $gapMs = ($marked | Measure-Object -Property Gap -Maximum).Maximum / 1000
        if ($gapMs -gt $maximumGapMs) { "$($Cell.Name): $([int]$gapMs) ms without a probe" }
    }
    if ($lost -gt 0) {
        if ($expected -ceq 'x' -or 4 * $lost -gt $total) { "$($Cell.Name): $lost of $total probes lost ($text)" }
        else { $script:losses.Add("$($Case.Name): $($Cell.Name) lost $lost of $total") }
    }
    $kept = @($marked | Where-Object { $_.Mark -ne 'l' })
    # "c" is an attempt that was cut while it was under way; it belongs to a change to blocked.
    $observed = Get-Sequence -Marks ((-join @($kept | ForEach-Object { $_.Mark })) -creplace 'ocx', 'ox')
    $last = $expected.Substring($expected.Length - 1)
    $final = 0
    for ($i = $kept.Count - 1; $i -ge 0 -and $kept[$i].Mark -ceq $last; $i--) { $final += $kept[$i].Count }
    if ($final -lt $minimumProbes) { "$($Cell.Name): only $final probes in the last state, expected $expected ($text)" }
    # A slow prober may have made no attempt in the short time before the change.
    if ($observed -ceq $expected -or (-not $isFast -and $observed -ceq $last)) { return }
    $wardenBlocks = @($states | Where-Object { $Cell.Warden[[array]::IndexOf($modes, ($_ -split ':')[1])] -ne 'x' }).Count -eq 0
    if ($Case.Kind -eq 'network' -and -not $wardenBlocks) {
        $script:switchNotes.Add("$($Case.Name): $($Cell.Name) expected $expected, observed $observed ($text)")
        return
    }
    "$($Cell.Name): expected $expected, observed $observed ($text)"
}

function Test-Inbound {
    <# Compares the probes of the host with the expectation. #>
    param([Parameter(Mandatory)]$Summary)
    foreach ($network in $networks) {
        foreach ($set in 0, 1) {
            $row = [ordered]@{}
            foreach ($cell in $inbound) {
                $expected = 'blocked'
                if ($cell.Warden[$set] -eq 'o' -and $cell.Firewall[[array]::IndexOf($networks, $network)] -eq 'o') { $expected = 'connected' }
                $phaseName = "in $network $(('without', 'with')[$set]) filters"
                $source = "peer -> tcp:sandbox:$($cell.Port)"
                $row[$cell.Name] = Get-PocCell -Summary $Summary -Phase $phaseName -Source $source
                $counts = @($Summary | Where-Object { $_.phase -eq $phaseName -and $_.source -eq $source })
                $probes = 0
                if ($counts.Count -gt 0) { $probes = $counts[0].connected + $counts[0].failed }
                if ($probes -lt $minimumProbes) { $script:problems.Add("${phaseName}: $($cell.Name) has only $probes probes") }
                if ($row[$cell.Name] -ne $expected) { $script:problems.Add("${phaseName}: $($cell.Name) is $($row[$cell.Name]), expected $expected") }
            }
            $script:inboundResult[$phaseName] = $row
        }
    }
}

New-Item -ItemType Directory -Path $work -Force | Out-Null
$boot = (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
Write-PocEvent -EventName 'poc.start' -Outcome 'ok' -Details @{ poc = 'PoC-07 Group Policy'; phase = $Phase; last_boot_utc = $boot }

if ($Phase -eq 1) {
    $silent = @($outbound | Where-Object { -not (Test-Reachable -Cell $_) } | ForEach-Object { $_.Name })
    foreach ($cell in $outbound + $inbound) {
        Add-FirewallRule -Cell $cell -Source 'Policy'
        Add-FirewallRule -Cell $cell -Source 'Local'
    }
    Set-NetFirewallProfile -PolicyStore localhost -Name Public, Private -DefaultOutboundAction Block
    Set-NetFirewallProfile -PolicyStore localhost -Name Private -AllowLocalFirewallRules False

    $since = Get-Date
    New-Item -ItemType File -Path (Join-Path $script:PocOut 'session-request.txt') -Force | Out-Null
    $waitedMs = Wait-PolicyEvent -Since $since
    New-Item -ItemType File -Path (Join-Path $script:PocOut 'session-done.txt') -Force | Out-Null
    $applied = Get-WinEvent -FilterHashtable @{ LogName = $policyLog; Id = 5312; StartTime = $since } -MaxEvents 1
    Save-Json -Path $carryFile -Value ([ordered]@{
            boot = $boot; silent = $silent; waited_ms = $waitedMs
            applied = ($applied.Message -replace '\s+', ' ').Trim(); stored = @(Get-StoredPolicyName)
        })
    'restart' | Set-Content -LiteralPath (Join-Path $script:PocOut 'restart-requested.txt') -Encoding ASCII
    Write-PocEvent -EventName 'restart.requested' -Outcome 'ok'
    exit 0
}

# Phase 2: the policy is in force. First its origin, then warden.
$clock = [Diagnostics.Stopwatch]::StartNew()
$carry = [IO.File]::ReadAllText($carryFile) | ConvertFrom-Json
$policyNames = @($outbound + $inbound | Where-Object { $_.Policy } | ForEach-Object { "${prefix}policy-$($_.Name)" })
if (@($carry.silent).Count -gt 0) { $script:problems.Add("no answer before the policy existed: $(@($carry.silent) -join ', ')") }
if ($carry.applied -notlike '*Local Group Policy*') { $script:problems.Add("origin: the log names no local policy: $($carry.applied)") }
if ($carry.boot -eq $boot) { $script:problems.Add('Windows did not restart') }
Compare-Text -Name 'origin, stored policy' -Before $policyNames -After @($carry.stored)
Compare-Text -Name 'origin, RSOP' -Before $policyNames -After @(Get-NetFirewallRule -PolicyStore RSOP | Where-Object { $_.DisplayName -like "$prefix*" } | ForEach-Object { $_.DisplayName })
$locals = @(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { $_.DisplayName -like "$prefix*" } | ForEach-Object { $_.DisplayName })
if (@($locals | Where-Object { $policyNames -contains $_ }).Count -gt 0) { $script:problems.Add('origin: a policy rule is in the local store') }
# The sandbox has a rule of its own that allows all outbound traffic, and sets it again at every start. It
# is a local rule, so it would hide the default block of the policy on the public network.
$image = @(Get-NetFirewallRule -DisplayName $imageRule -ErrorAction SilentlyContinue)
$image | Disable-NetFirewallRule
$script:state = 'Public:disable'
Move-Network -To 'Public' -Quiet
$reports = [ordered]@{ Public = Get-RuleReport }
Test-RuleReport -Report $reports.Public -Network 'Public'

Copy-Item -LiteralPath 'C:\poc\wfp-lab.exe' -Destination $tool
Invoke-RequiredWfpLab -Arguments @('recover') | Out-Null
$rules = @([ordered]@{ id = 'essential'; band = 'essential'; action = 'permit'; remote = @('127.0.0.0/8', '::1') })
$rules += @($outbound | Where-Object { $_.Band } | ForEach-Object { [ordered]@{ id = $_.Name; band = $_.Band; action = $_.Action; remote = @($_.Address); port = [int]$_.Port } })
$rules += [ordered]@{ id = 'default'; band = 'default'; action = 'block' }
Save-Json -Path $policyFile -Value @{ profiles = @{ A = @{ rules = $rules } } }
foreach ($speed in 'fast', 'slow') {
    $chosen = @($outbound | Where-Object { ($_.Firewall -eq 'xx') -eq ($speed -eq 'fast') })
    $cellFile = Join-Path $work "cells-$speed.json"
    Save-Json -Path $cellFile -Value @($chosen | ForEach-Object { [ordered]@{ name = $_.Name; target = "$($_.Address):$($_.Port)"; kind = 'outside' } })
    $script:watches[$speed] = Open-Tool -Arguments "watch --cells $cellFile --interval-us $($intervalUs[$speed])"
    Read-Answer -Process $script:watches[$speed] -Name 'ready' | Out-Null
}
$collector = Open-Collector -Scenario 'events' -Arguments 'events', '--seconds', "$collectorSeconds"
$foreignBefore = @(Get-ForeignConfiguration)
$filtersBefore = @(Get-OtherFilter)

Open-Case -Name 'only the policy' -Path 'Public:disable'
Start-Sleep -Milliseconds $dwellMs
$script:engine = Open-Tool -Arguments "serve --policy $policyFile --state $stateFile"
Read-Answer -Process $script:engine -Name 'started' | Out-Null
foreach ($mode in 'enable', 'pause', 'disable', 'pause', 'enable') { Move-Mode -To $mode }
Compare-Text -Name 'filters of others, Public' -Before $filtersBefore -After (Get-OtherFilter)
$comparisons = [ordered]@{ before_switch = (Send-Engine -Line 'check' -Answer 'checked').comparisons }
Move-Network -To 'Private'
$comparisons.after_switch = (Send-Engine -Line 'check' -Answer 'checked').comparisons
$reports.Private = Get-RuleReport
Test-RuleReport -Report $reports.Private -Network 'Private'
$filtersBefore = @(Get-OtherFilter)
foreach ($mode in 'pause', 'disable', 'pause', 'enable') { Move-Mode -To $mode }
Compare-Text -Name 'filters of others, Private' -Before $filtersBefore -After (Get-OtherFilter)
Move-Mode -To 'pause'
Move-Network -To 'Public'
Move-Network -To 'Private'
Move-Mode -To 'disable'
Move-Network -To 'Public'
$script:engine.StandardInput.WriteLine('quit')
foreach ($line in $script:engine.StandardOutput.ReadToEnd() -split '\r?\n') {
    if ($line -and ($line | ConvertFrom-Json).event -ne 'stopped') { $script:unasked.Add($line) }
}
$script:engine.WaitForExit()
Compare-Text -Name 'configuration of Windows Firewall and Group Policy' -Before $foreignBefore -After (Get-ForeignConfiguration)
$collectorCovered = -not $collector.HasExited

# Wrong on purpose: a hard permit against a block of the policy.
$controlCell = $outbound | Where-Object { $_.Name -eq 'policy-block-program' }
Open-Case -Name 'hard permit' -Path 'Public:disable' -Kind 'control'
Invoke-RequiredWfpLab -Arguments @('add', '--name', 'p07-hard', '--layer', 'connect4', '--action', 'permit', '--hard',
    '--remote-ip', $controlCell.Address, '--remote-port', $controlCell.Port, '--protocol', 'tcp') | Out-Null
Start-Sleep -Milliseconds 500
Invoke-RequiredWfpLab -Arguments @('delete', '--name', 'p07-hard') | Out-Null
Start-Sleep -Milliseconds 100
$windows = @{}
foreach ($speed in $script:watches.Keys) {
    $script:watches[$speed].StandardInput.Close()
    $text = $script:watches[$speed].StandardOutput.ReadToEnd()
    [IO.File]::WriteAllText((Join-Path $script:PocOut "watch-$speed.json"), $text)
    $windows[$speed] = @(($text | ConvertFrom-Json).windows | ForEach-Object { $_ })
}

# Inbound, with the host as the other computer. Windows completes the connections in the backlog.
$listeners = foreach ($cell in $inbound) {
    $listener = New-Object System.Net.Sockets.TcpListener ([System.Net.IPAddress]::Any), ([int]$cell.Port)
    $listener.Start(500)
    $listener
}
$address = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' })[0].IPAddress
$requestFile = Join-Path $script:PocOut 'peer-request.json'
$request = @{ run_id = $env:WARDEN_POC_RUN_ID; address = $address; ports = @($inbound | ForEach-Object { [int]$_.Port }); guest_unix_ms = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() }
Save-Json -Path "$requestFile.tmp" -Value $request
Move-Item -LiteralPath "$requestFile.tmp" -Destination $requestFile
foreach ($network in $networks) {
    if ($network -ne ($script:state -split ':')[0]) { Move-Network -To $network -Quiet }
    Write-PocPhase -Name "in $network without filters"
    Start-Sleep -Seconds $inboundSeconds
    Write-PocPhase -Name 'change'
    foreach ($cell in $inbound | Where-Object { $_.Action }) {
        Invoke-RequiredWfpLab -Arguments @('add', '--name', $cell.Name, '--layer', 'accept4', '--action', $cell.Action, '--local-port', $cell.Port, '--protocol', 'tcp') | Out-Null
    }
    Write-PocPhase -Name "in $network with filters"
    Start-Sleep -Seconds $inboundSeconds
    Write-PocPhase -Name 'change'
    foreach ($cell in $inbound | Where-Object { $_.Action }) { Invoke-RequiredWfpLab -Arguments @('delete', '--name', $cell.Name) | Out-Null }
}
Write-PocPhase -Name 'teardown'
New-Item -ItemType File -Path (Join-Path $script:PocOut 'peer-stop.txt') -Force | Out-Null
foreach ($listener in $listeners) { $listener.Stop() }
Invoke-RequiredWfpLab -Arguments @('recover') | Out-Null
$collector.WaitForExit()
Write-PocEvent -EventName 'cases.done' -Outcome 'ok' -Details @{ seconds = [int]$clock.Elapsed.TotalSeconds; cases = $script:cases.Count }

# Evaluation.
$script:probeCount = 0
$script:losses = New-Object System.Collections.Generic.List[string]
$script:switchNotes = New-Object System.Collections.Generic.List[string]
$script:inboundResult = [ordered]@{}
$control = ''
for ($i = 0; $i -lt $script:cases.Count; $i++) {
    # Window 0 is the time before the first case.
    $case = $script:cases[$i]
    foreach ($cell in $outbound) {
        $speed = 'slow'
        if ($cell.Firewall -eq 'xx') { $speed = 'fast' }
        $window = $windows[$speed][$i + 1]
        if ($window.name -ne "$($i + 1) $($case.Name)") { throw "window $($i + 1) is '$($window.name)'" }
        $runs = $window.cells.($cell.Name)
        if ($case.Kind -eq 'control') {
            if ($cell.Name -eq $controlCell.Name) { $control = Get-Sequence -Marks (-join @($runs | ForEach-Object { $_ } | ForEach-Object { Get-RunMark -Outcome $_.outcome } | Where-Object { $_ -ne 'l' })) }
            continue
        }
        foreach ($problem in @(Test-Cell -Case $case -Cell $cell -Runs $runs)) { $script:problems.Add("$($window.name): $problem") }
    }
}
if ($control -notlike '*o*') { $script:problems.Add("the hard permit was not seen: $control") }
if ($script:unasked.Count -gt 0) { $script:problems.Add("the engine acted $($script:unasked.Count) times without a command") }
Test-Inbound -Summary @(Get-PocPhaseSummary -ExtraFile (Join-Path $script:PocOut 'peer.jsonl'))
$ready = Get-Content -LiteralPath (Join-Path $script:PocOut 'peer.jsonl') -TotalCount 1 | ConvertFrom-Json
if ([Math]::Abs($ready.details.clock_offset_ms) -gt $maximumClockOffsetMs) { $script:problems.Add("the clocks differ by $($ready.details.clock_offset_ms) ms") }

$report = [IO.File]::ReadAllText((Join-Path $script:PocOut 'collector-events.json')) | ConvertFrom-Json
$drops = @($report.sources | ForEach-Object { $_ } | Where-Object { $_.type -eq 'drop' -and $_.filter.PSObject.Properties['name'] })
$named = [ordered]@{}
foreach ($cell in $outbound) {
    $filters = @()
    if ($cell.Policy -eq 'block') { $filters += "${prefix}policy-$($cell.Name)" }
    if ($cell.Local -eq 'block') { $filters += "${prefix}local-$($cell.Name)" }
    if ($cell.Action -eq 'block') { $filters += "$($cell.Name)#connect4" }
    if (-not $cell.Band) { $filters += 'default#connect4' }
    if (-not $cell.Policy) { $filters += 'Default Outbound' }
    foreach ($filter in $filters) {
        $found = @($drops | Where-Object { $_.filter.name -eq $filter })
        $named["$($cell.Name): $filter"] = Get-Total -Item $found
        if ($found.Count -eq 0) { $script:problems.Add("events: none names $filter") }
    }
}
if (-not $collectorCovered) { $script:problems.Add('events: the collector ended too early') }
if ($report.dropped_by_queue -ne 0) { $script:problems.Add("events: $($report.dropped_by_queue) dropped") }
$switches = @([IO.File]::ReadAllLines((Join-Path $script:PocOut 'poc.jsonl')) | Where-Object { $_ -like '*"network.switched"*' } | ForEach-Object { ($_ | ConvertFrom-Json).details })
$pass = $script:problems.Count -eq 0

Save-Json -Path (Join-Path $script:PocOut 'summary.json') -Value ([ordered]@{
        poc                 = 'PoC-07 Group Policy'
        hypothesis          = 'A connection gets through exactly when warden and Windows Firewall both allow it, with rules from Group Policy, in every mode, and also when the policy ignores local rules'
        pass                = $pass
        problems            = @($script:problems)
        cases               = @($script:cases | ForEach-Object { $_.Name })
        probes              = $script:probeCount
        internet_losses     = @($script:losses)
        policy_processed    = $carry
        image_rules_off     = $image.Count
        rules_public        = $reports.Public
        rules_private       = $reports.Private
        inbound             = $script:inboundResult
        events_by_filter    = $named
        hard_permit         = $control
        network_switches    = $switches
        during_switches     = @($script:switchNotes)
        engine_comparisons  = $comparisons
        foreign_values      = $foreignBefore.Count
        filters_of_others   = $filtersBefore.Count
        clock_offset_ms     = $ready.details.clock_offset_ms
        seconds             = [int]$clock.Elapsed.TotalSeconds
    })
Write-PocEvent -EventName 'poc.end' -Outcome ($(if ($pass) { 'pass' } else { 'fail' })) -Details @{ poc = 'PoC-07 Group Policy'; problems = $script:problems.Count }
if ($pass) { exit 0 } else { exit 1 }
