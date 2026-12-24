<#
.SYNOPSIS
Rehearses Start-PcTestSession.ps1 in Windows Sandbox: twice completely, and once closed in the middle.

.DESCRIPTION
Runs inside Windows Sandbox as SYSTEM (Invoke-SandboxPoc.ps1 with -CopyPath for wfp-lab.exe, app-lab.exe,
svc-inventory.exe, skeleton-rs.exe, FootprintCommon.ps1, Get-LabSecurityBaseline.ps1, and
Start-PcTestSession.ps1). It prepares what a PC has and the sandbox lacks: a local administrator, a time
server on the internet, two leftover firewall rules, a stand-in for the other firewall, and a small
full-trust package made of app-lab.exe.

WRITTEN BEFORE THE FIRST COUNTED RUN. Expected status of each test:
        as administrator (scheduled task)          as SYSTEM
L1      recorded *                                 the same
L2, L3  passed, recorded                           the same
L4      not possible: no per-user services         the same
L5      recorded                                   the same
F1      passed                                     passed
F2      not possible: BITS serves only accounts    passed
        that are signed in
F3      passed                                     passed
F4      passed, with the prepared package          not possible: SYSTEM has no packages
M1, M2  recorded                                   the same
O1      passed                                     passed
O3      passed, two rules removed                  not possible: they are gone
Both sessions have to end with "pass", without private data in their logs.
* The first run (2026-12-24, 13:37) expected "not possible", because the sandbox has no Secure Boot and no
  TPM. Both can be read there, as "off". Everything else was as expected.

Closing: a session is ended by force while its filter blocks. Its filter has to be gone within 2 s, and the
target has to answer again. The container that is left has to be gone after the next session.

Wrong on purpose:
- A session whose log folder has the name of the computer has to report private data.
- While a rule of Windows Firewall blocks the test target, L2 has to fail and to name that rule, and the
  session has to stop. A session with O1 and O3 has to stop after O1, because the target does not answer.

The sandbox cannot show: per-user services, a signed-in user, Memory Integrity, and other firewalls.

.NOTES
Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
SPDX-License-Identifier: GPL-3.0-only
#>

#Requires -Version 5.1

[CmdletBinding()]
param([int]$Phase = 1)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$out = 'C:\poc\out'
$session = 'C:\session\env\Start-PcTestSession.ps1'
$programs = 'C:\session\bin'
$account = 'LabAdmin'
$packageName = 'Warden.Poc.FullTrust'
if ($Phase -ne 1) { throw 'this script has one phase' }
$expected = [ordered]@{
    administrator = @{
        L1 = 'recorded'; L2 = 'passed'; L3 = 'recorded'; L4 = 'not possible'; L5 = 'recorded'; F1 = 'passed'; F2 = 'not possible'
        F3 = 'passed'; F4 = 'passed'; M1 = 'recorded'; M2 = 'recorded'; O1 = 'passed'; O3 = 'passed'
    }
    system        = @{
        L1 = 'recorded'; L2 = 'passed'; L3 = 'recorded'; L4 = 'not possible'; L5 = 'recorded'; F1 = 'passed'; F2 = 'passed'
        F3 = 'passed'; F4 = 'not possible'; M1 = 'recorded'; M2 = 'recorded'; O1 = 'passed'; O3 = 'not possible'
    }
}
$problems = New-Object System.Collections.Generic.List[string]

function Write-Step {
    param([Parameter(Mandatory)][string]$Text)
    Add-Content -LiteralPath (Join-Path $out 'rehearsal.txt') -Encoding UTF8 -Value ('{0} {1}' -f (Get-Date -Format 'HH:mm:ss.fff'), $Text)
}

function Install-Session {
    <# The folders as in the repository. #>
    foreach ($folder in 'C:\session\env\sandbox', $programs) { New-Item -ItemType Directory -Path $folder -Force | Out-Null }
    Copy-Item 'C:\poc\Start-PcTestSession.ps1', 'C:\poc\Get-LabSecurityBaseline.ps1' 'C:\session\env'
    Copy-Item 'C:\poc\FootprintCommon.ps1' 'C:\session\env\sandbox'
    Copy-Item 'C:\poc\*.exe' $programs
    # Stands in for the other firewall: any program that keeps running.
    Copy-Item (Join-Path $programs 'app-lab.exe') (Join-Path $programs 'other-program.exe')
}

function Install-TimeServer {
    <# The clock of the sandbox comes from the host; a PC asks a server. #>
    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\VMICTimeProvider' -Name Enabled -Value 0
    Start-Service W32Time
    & w32tm.exe /config '/manualpeerlist:time.windows.com,0x9' /syncfromflags:manual /update | Out-Null
    Restart-Service W32Time
}

function Install-TestPackage {
    <# Files of a full-trust package; the administrator registers it, because SYSTEM cannot. #>
    $key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock'
    New-Item -Path $key -Force | Out-Null
    Set-ItemProperty $key -Name AllowDevelopmentWithoutDevLicense -Value 1 -Type DWord
    New-Item -ItemType Directory 'C:\session\package' -Force | Out-Null
    Copy-Item (Join-Path $programs 'app-lab.exe') 'C:\session\package'
    Add-Type -AssemblyName System.Drawing
    $picture = New-Object System.Drawing.Bitmap 150, 150
    $picture.Save('C:\session\package\logo.png', [System.Drawing.Imaging.ImageFormat]::Png)
    $picture.Dispose()
    $schema = 'http://schemas.microsoft.com/appx/manifest'
    @"
<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="$schema/foundation/windows10" xmlns:uap="$schema/uap/windows10" xmlns:rescap="$schema/foundation/windows10/restrictedcapabilities" IgnorableNamespaces="uap rescap">
  <Identity Name="$packageName" Publisher="CN=WardenPoc" Version="1.0.0.0" ProcessorArchitecture="x64" />
  <Properties><DisplayName>warden PoC</DisplayName><PublisherDisplayName>warden PoC</PublisherDisplayName><Logo>logo.png</Logo></Properties>
  <Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.19041.0" MaxVersionTested="10.0.26100.0" /></Dependencies>
  <Resources><Resource Language="en-us" /></Resources>
  <Applications><Application Id="App" Executable="app-lab.exe" EntryPoint="Windows.FullTrustApplication">
    <uap:VisualElements DisplayName="warden PoC" Description="warden PoC" BackgroundColor="transparent" Square150x150Logo="logo.png" Square44x44Logo="logo.png" />
  </Application></Applications>
  <Capabilities><rescap:Capability Name="runFullTrust" /></Capabilities>
</Package>
"@ | Set-Content 'C:\session\package\AppxManifest.xml' -Encoding UTF8
}

function Invoke-Session {
    <# Runs one complete session, as the administrator through a scheduled task or as SYSTEM, and judges it. #>
    param([Parameter(Mandatory)][ValidateSet('administrator', 'system')][string]$As)
    $results = Join-Path $out $As
    New-Item -ItemType Directory -Path $results -Force | Out-Null
    $runner = "C:\session\run-$As.ps1"
    @"
if ('$As' -eq 'administrator') { Add-AppxPackage -Register C:\session\package\AppxManifest.xml }
`$family = (Get-AppxPackage -Name $packageName -ErrorAction SilentlyContinue).PackageFamilyName
if (-not `$family) { `$family = 'none' }
`$other = Start-Process $programs\other-program.exe -PassThru -WindowStyle Hidden -ArgumentList 'probe --target 8.8.4.4:443 --seconds 300 --interval-ms 60000'
& $session -Unattended -OtherFirewall other-program -PackageFamilyName `$family -Programs $programs -ResultRoot $results *> $results\console.txt
Set-Content $results\exit.txt `$LASTEXITCODE
if (-not `$other.HasExited) { Stop-Process -Id `$other.Id }
"@ | Set-Content -LiteralPath $runner -Encoding UTF8
    Write-Step "session as $As starts"
    if ($As -eq 'administrator') {
        $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File $runner"
        Register-ScheduledTask -TaskName 'WardenRehearsal' -Action $action -User "$env:COMPUTERNAME\$account" -Password $script:secret -RunLevel Highest -Force | Out-Null
        Start-ScheduledTask -TaskName 'WardenRehearsal'
    }
    else { Start-Process powershell.exe -WindowStyle Hidden -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $runner }
    $deadline = (Get-Date).AddMinutes(9)
    while (-not (Test-Path "$results\exit.txt") -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
    Write-Step "session as $As ended"
    $file = @(Get-ChildItem $results -Recurse -Filter 'summary.json')
    if ($file.Count -ne 1) { $script:problems.Add("${As}: no summary"); return }
    $summary = Get-Content $file[0].FullName -Raw | ConvertFrom-Json
    if (-not $summary.pass) { $script:problems.Add("${As}: the session did not pass; stopped: $($summary.stopped); private data: $($summary.private_data -join ', ')") }
    foreach ($id in $expected[$As].Keys) {
        $found = 'missing'
        if ($summary.tests.PSObject.Properties[$id]) { $found = $summary.tests.$id.status }
        if ($found -ne $expected[$As][$id]) { $script:problems.Add("${As}: $id is $found instead of $($expected[$As][$id])") }
    }
}

function Get-FilterCount {
    $count = 0
    foreach ($item in ((& "$programs\wfp-lab.exe" list --log "$out\rehearsal-lab.jsonl" | Out-String) | ConvertFrom-Json)) { if ($item) { $count++ } }
    $count
}

function Test-Closing {
    <# Ends a session by force while its filter blocks. #>
    New-Item -ItemType Directory -Path "$out\closed" -Force | Out-Null
    $script = Start-Process powershell.exe -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $session, `
        '-Unattended', '-Test', 'F3', '-Programs', $programs, '-ResultRoot', "$out\closed"
    $deadline = (Get-Date).AddSeconds(60)
    while ((Get-FilterCount) -eq 0) {
        if ((Get-Date) -gt $deadline) { $script:problems.Add('closing: the session set no filter'); return }
        Start-Sleep -Milliseconds 100
    }
    $script.Kill()
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while ((Get-FilterCount) -gt 0 -and $watch.Elapsed.TotalSeconds -lt 10) { Start-Sleep -Milliseconds 50 }
    Write-Step "closed by force; the filters were gone after $($watch.ElapsedMilliseconds) ms"
    if ($watch.Elapsed.TotalSeconds -gt 2) { $script:problems.Add("closing: the filters stayed for $($watch.ElapsedMilliseconds) ms") }
    $client = New-Object System.Net.Sockets.TcpClient
    if (-not $client.ConnectAsync('8.8.4.4', 443).Wait(5000)) { $script:problems.Add('closing: the target does not answer') }
    $client.Dispose()
    # The program in the container goes on until its time is over; the next session removes the rest.
    Start-Sleep -Seconds 22
    & $session -Unattended -Test L5 -Programs $programs -ResultRoot "$out\closed" *> "$out\closed\console.txt"
    $left = @(Get-ChildItem "$env:LOCALAPPDATA\Packages" -Filter 'Warden.Poc.Session*' -ErrorAction SilentlyContinue)
    if ($left.Count -gt 0) { $script:problems.Add('closing: the container is still there') }
}

function Get-ShortSession {
    <# Runs a session with a few tests as SYSTEM, and returns its summary. #>
    param([Parameter(Mandatory)][string[]]$Test, [Parameter(Mandatory)][string]$Folder)
    New-Item -ItemType Directory -Path $Folder -Force | Out-Null
    & $session -Unattended -Test $Test -Programs $programs -ResultRoot $Folder *> "$Folder\console.txt"
    $file = Get-ChildItem $Folder -Recurse -Filter 'summary.json' | Sort-Object LastWriteTime | Select-Object -Last 1
    Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json
}

function Test-EarlyStop {
    <# Another firewall blocks the target. #>
    $name = 'rehearsal: another product'
    New-NetFirewallRule -DisplayName $name -Direction Outbound -Action Block -RemoteAddress '8.8.4.4' | Out-Null
    $first = Get-ShortSession -Test 'L2', 'L5' -Folder "$out\stop-first"
    if ($first.tests.L2.status -ne 'failed' -or $first.tests.L2.text -notlike "*$name*") { $script:problems.Add("stop: L2 is $($first.tests.L2.status): $($first.tests.L2.text)") }
    if (-not $first.stopped -or $first.tests.PSObject.Properties['L5']) { $script:problems.Add('stop: the session went on without its target') }
    $second = Get-ShortSession -Test 'O1', 'O3' -Folder "$out\stop-later"
    if ($second.stopped -notlike '*did not answer*' -or $second.tests.PSObject.Properties['O3']) { $script:problems.Add("stop: after O1 the session went on; stopped: $($second.stopped)") }
    Remove-NetFirewallRule -DisplayName $name
}

function Test-LeakSearch {
    <# The path of the log folder is part of the logs; here it names the computer. #>
    $folder = "$out\leak-$env:COMPUTERNAME"
    $summary = Get-ShortSession -Test 'L5' -Folder $folder
    if ($summary.pass -or @($summary.private_data).Count -eq 0) { $script:problems.Add('leak: the name of the computer was not found') }
}

$secret = [guid]::NewGuid().ToString() + 'aA1!'
try {
    Install-Session
    Install-TimeServer
    Install-TestPackage
    $password = New-Object System.Security.SecureString
    foreach ($letter in $secret.ToCharArray()) { $password.AppendChar($letter) }
    New-LocalUser -Name $account -Password $password | Out-Null
    Add-LocalGroupMember -Group 'Administrators' -Member $account
    foreach ($number in 1, 2) {
        New-NetFirewallRule -DisplayName 'lab_svc-0123456789abcdef.exe' -Direction Inbound -Action Allow -Protocol $(if ($number -eq 1) { 'TCP' } else { 'UDP' }) -Program 'C:\session\none.exe' | Out-Null
    }
    & $session -Preview *> "$out\preview.txt"
    Invoke-Session -As 'administrator'
    Invoke-Session -As 'system'
    Test-Closing
    Test-LeakSearch
    Test-EarlyStop
}
catch { $problems.Add("error: $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)") }

[ordered]@{ poc = 'Rehearsal of the PC test session'; pass = $problems.Count -eq 0; problems = @($problems) } |
    ConvertTo-Json | Set-Content -LiteralPath (Join-Path $out 'summary.json') -Encoding UTF8
if ($problems.Count -gt 0) { exit 1 }
exit 0
