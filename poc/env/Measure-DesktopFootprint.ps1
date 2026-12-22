<#
.SYNOPSIS
PoC-10 on a real desktop: what the skeleton windows cost with a taskbar and visual styles.

.DESCRIPTION
Shows the windows of skeleton-rs.exe and skeleton-cpp.exe with made-up content, without taking the focus,
and reads their memory from outside. It needs no elevation, opens no connection, and changes no setting.
Five rounds of about six seconds; close nothing while it runs.

Writes summary.json and the logs to a new folder under poc\out and returns the folder.

.EXAMPLE
.\poc\env\Measure-DesktopFootprint.ps1

.NOTES
Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
SPDX-License-Identifier: GPL-3.0-only
#>

#Requires -Version 5.1

[CmdletBinding()]
param(
    [ValidateRange(1, 20)]
    [int]$Rounds = 5
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'sandbox\FootprintCommon.ps1')

$target = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\target')).Path
$paths = @{ rs = Join-Path $target 'release\skeleton-rs.exe'; cpp = Join-Path $target 'skeleton-cpp\skeleton-cpp.exe' }
$views = 'tray', 'closed', 'apps', 'connections'
$folder = Join-Path $PSScriptRoot ('..\out\{0}-Desktop-Footprint\out' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Path $folder -Force | Out-Null
$folder = (Resolve-Path -LiteralPath $folder).Path

$startup = Measure-Startup -Path $paths -OutFolder $folder -View 'tray', 'apps' -Runs $Rounds
$samples = @()
$failed = @()
$tray = $true
foreach ($round in 1..$Rounds) {
    $programs = @(foreach ($name in 'rs', 'cpp') {
            foreach ($view in $views) {
                Start-FootprintProgram -Name "$name-$view" -Path $paths[$name] -Arguments 'ui', '--view', $view, '--seconds', '6' `
                    -Log (Join-Path $folder "round$round-$name-$view.txt")
            }
        })
    Wait-FootprintReady -Program $programs
    # The "closed" window closes after two seconds; the connection list refreshes every second.
    Start-Sleep -Milliseconds 4000
    $samples += @($programs | ForEach-Object { Get-FootprintSample -Program $_ })
    $end = @{}
    foreach ($program in $programs) { $end[$program.Name] = Wait-FootprintEnd -Program $program }
    $failed += @($views | Where-Object { -not (Test-SameWork -End $end -View $_) } | ForEach-Object { "round ${round}: same_work_$_" })
    $tray = $tray -and -not (@($end.Values | ForEach-Object { $_['tray'] }) -contains 0)
}

$result = [ordered]@{
    poc           = 'PoC-10, desktop part'
    pass          = $failed.Count -eq 0 -and $tray
    failed_checks = $failed
    tray_icons    = $tray
    environment   = [ordered]@{ session = (Get-Process -Id $PID).SessionId; build = [Environment]::OSVersion.Version.Build; processors = [Environment]::ProcessorCount }
    file_kb       = [ordered]@{ rs = [math]::Round((Get-Item $paths.rs).Length / 1KB, 1); cpp = [math]::Round((Get-Item $paths.cpp).Length / 1KB, 1) }
    startup       = $startup
    windows       = Get-FootprintSummary -Sample $samples
}
$result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $folder 'summary.json') -Encoding UTF8
[pscustomobject]@{ RunFolder = Split-Path -Parent $folder; Pass = $result.pass; FailedChecks = $failed }
