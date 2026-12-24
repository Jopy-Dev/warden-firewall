<#
.SYNOPSIS
PoC-18: can the designed interface be drawn within the memory target, fast enough, and so that keyboard
and screen reader users can work with it?

.DESCRIPTION
Runs on a desktop without elevation: Windows Sandbox draws no windows. Shows the windows of ui-gdi.exe
and ui-d2d.exe with made-up content for about a minute, without taking the focus, and an icon in the
notification area for a few seconds. It opens no connection and changes no setting. Leave the windows
alone while it runs.

Three ways are compared. Everything above the drawing is the same code: layout, data, icons, input, and
accessibility.
- gdi:          GDI with a small buffer, round shapes and icons from this program
- d2d:          Direct2D and DirectWrite on the graphics card
- d2d-software: the same without the graphics card

The programs show 300 made-up programs. 284 of them borrow the icons of programs in System32, because a
firewall shows the icon from the file of each program. The icons are only read.

WRITTEN BEFORE THE FIRST COUNTED RUN. A way passes when all of this holds:
- memory: with the list open, after scrolling through all 300 programs with their icons, the window
  program has at most 9.2 MB of private memory (median of five rounds). This is what the reference
  program with a closed window needs (12.3 MB, PoC-10), less the engine (1.3 MB) and the tray program
  (1.8 MB) of PoC-10. The plan only asks for the value of the reference program with an open window,
  which is not measured, so this limit is the stricter one.
- start: the first complete picture is there in less than 1 s after the start of the process, every time.
- drawing: while the list scrolls, half of all pictures are drawn in less than 16.7 ms (60 per second).
- rest: an open window that nobody uses needs at most 16 ms of processor time in one second, one step of
  the clock that Windows uses for it.
- use: ui-audit.exe passes. It checks from outside, as a screen reader and a keyboard would use the
  window: names, the list as a table with rows out of view, selection, filters, views, the Tab key,
  arrow keys, Space, spoken changes of the focus, and the menu of a row with all its entries.
- looks: pictures in the light, the dark, and a contrast theme at 100, 125, 150, and 200 % are drawn and
  are not empty. That nothing is cut off or overlaps is checked by the unit tests, for seven sizes and
  five scales.
Conditions reached: the list was drawn while it scrolled (at least 60 pictures in each round), and all
programs ended without an error.

Measured without a condition: private working set, processor time while scrolling, file size, memory of
the tray program, GDI objects, and the memory after the check with ui-audit.exe.

What it does not show: the memory of the graphics card, a real contrast theme (the colors of an example
are used, because the setting of the user must not change), and how a screen reader sounds.

Writes summary.json and the logs to a new folder under poc\out and returns the folder.

.EXAMPLE
.\poc\env\Measure-InterfacePrototypes.ps1

.NOTES
Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
SPDX-License-Identifier: GPL-3.0-only
#>

#Requires -Version 5.1

[CmdletBinding()]
param(
    [ValidateRange(1, 20)]
    [int]$Rounds = 5,

    # File with drawings of the mark; without it, a shield stands in.
    [string]$MarkFile = (Join-Path $PSScriptRoot '..\..\assets\helmet.txt')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'sandbox\FootprintCommon.ps1')

$limits = @{ private_kb = 9.2 * 1024; startup_ms = 1000; paint_us = 16700; rest_ms = 16; pictures = 60 }
$borrowed = 284
$scrollSeconds = 2
$restMs = 1000
$themes = 'light', 'dark', 'contrast'
$scales = 96, 120, 144, 192
$release = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\target\release')).Path
$ways = [ordered]@{
    'gdi'          = @{ Path = Join-Path $release 'ui-gdi.exe'; Options = @() }
    'd2d'          = @{ Path = Join-Path $release 'ui-d2d.exe'; Options = @() }
    'd2d-software' = @{ Path = Join-Path $release 'ui-d2d.exe'; Options = @('--software') }
}
$audit = Join-Path $release 'ui-audit.exe'
$folder = Join-Path $PSScriptRoot ('..\out\{0}-Interface-Prototypes\out' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Path $folder -Force | Out-Null
$folder = (Resolve-Path -LiteralPath $folder).Path
$clock = [System.Diagnostics.Stopwatch]::StartNew()

Add-Type -Namespace WardenPoc -Name Icons -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("shell32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
public static extern uint ExtractIconExW(string file, int index, System.IntPtr large, System.IntPtr small, uint count);
'@

function Write-IconList {
    <# Programs of Windows that have an icon, repeated until every made-up program has one. #>
    param([Parameter(Mandatory)][string]$Path)
    $files = @(Get-ChildItem -LiteralPath (Join-Path $env:SystemRoot 'System32') -Filter '*.exe' -File |
            Where-Object { [WardenPoc.Icons]::ExtractIconExW($_.FullName, -1, [IntPtr]::Zero, [IntPtr]::Zero, 0) -gt 0 } |
            ForEach-Object { $_.FullName })
    $list = @(0..($borrowed - 1) | ForEach-Object { $files[$_ % $files.Count] })
    [IO.File]::WriteAllLines($Path, $list)
    $files.Count
}

function Open-Prototype {
    param([Parameter(Mandatory)][string]$Way, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string[]]$Arguments)
    $program = $ways[$Way]
    $record = Start-FootprintProgram -Name $Name -Path $program.Path -Arguments ($Arguments + $program.Options + $script:pictures) `
        -Log (Join-Path $folder "$Name-$($script:opened).txt")
    $script:opened++
    $record
}

function Test-Picture {
    <# Draws one picture into a file; true when it shows more than a few colors. #>
    param([Parameter(Mandatory)][string]$Way, [Parameter(Mandatory)][string]$Theme, [Parameter(Mandatory)][int]$Scale)
    $file = Join-Path $folder "picture-$Way-$Theme-$Scale.bmp"
    $size = '{0}x{1}' -f [int](1180 * $Scale / 96), [int](740 * $Scale / 96)
    $arguments = @('picture', '--out', "`"$file`"", '--theme', $Theme, '--dpi', $Scale, '--size', $size) + $ways[$Way].Options + $script:pictures
    $process = Start-Process -FilePath $ways[$Way].Path -ArgumentList $arguments -PassThru -Wait
    if ($process.ExitCode -ne 0) { return $false }
    $bytes = [IO.File]::ReadAllBytes($file)
    $colors = New-Object 'System.Collections.Generic.HashSet[int]'
    for ($at = 54; $at -lt $bytes.Length; $at += 4 * 97) { [void]$colors.Add([BitConverter]::ToInt32($bytes, $at)) }
    # One set of pictures is enough to look at; they are large.
    if ($Way -eq 'd2d-software') { Remove-Item -LiteralPath $file }
    $colors.Count -gt 20
}

function Get-Highest {
    param([Parameter(Mandatory)]$Summary, [Parameter(Mandatory)][string]$Measure)
    $Summary.$Measure.max
}

$script:opened = 0
$iconFile = Join-Path $folder 'icons.txt'
$script:pictures = @('--icons', "`"$iconFile`"")
if (Test-Path -LiteralPath $MarkFile) { $script:pictures += @('--mark', "`"$((Resolve-Path -LiteralPath $MarkFile).Path)`"") }
$iconPrograms = Write-IconList -Path $iconFile
$samples = @()
$problems = @{}
foreach ($way in $ways.Keys) { $problems[$way] = New-Object System.Collections.Generic.List[string] }

# Scrolling, one program at a time, so that none slows down another.
foreach ($round in 1..$Rounds) {
    foreach ($way in $ways.Keys) {
        $program = Open-Prototype -Way $way -Name "$way-scroll" -Arguments 'ui', '--view', 'apps', '--scroll', '--seconds', $scrollSeconds
        Wait-FootprintReady -Program $program
        Start-Sleep -Milliseconds ($scrollSeconds * 1000 - 400)
        $sample = Get-FootprintSample -Program $program
        $end = Wait-FootprintEnd -Program $program
        $ready = Get-FootprintLine -Program $program -Line 'ready'
        $sample | Add-Member -NotePropertyMembers @{
            startup_ms = $ready['startup_us'] / 1000
            pictures   = $end['paints']
            paint_ms   = $end['paint_us_p50'] / 1000
            slow_ms    = $end['paint_us_p95'] / 1000
        }
        $samples += $sample
    }
}

# At rest, all at the same time, with the tray program.
foreach ($round in 1..$Rounds) {
    $programs = @(foreach ($way in $ways.Keys) {
            foreach ($view in 'overview', 'apps') { Open-Prototype -Way $way -Name "$way-$view" -Arguments 'ui', '--view', $view, '--seconds', '4' }
        })
    $programs += Open-Prototype -Way 'gdi' -Name 'gdi-tray' -Arguments 'tray', '--seconds', '4'
    Wait-FootprintReady -Program $programs
    Start-Sleep -Milliseconds 1200
    $first = @($programs | ForEach-Object { Get-FootprintSample -Program $_ })
    Start-Sleep -Milliseconds $restMs
    $second = @($programs | ForEach-Object { Get-FootprintSample -Program $_ })
    for ($i = 0; $i -lt $second.Count; $i++) {
        $second[$i] | Add-Member -NotePropertyName rest_ms -NotePropertyValue ($second[$i].cpu_ms - $first[$i].cpu_ms)
    }
    $samples += $second
    foreach ($program in $programs) { $null = Wait-FootprintEnd -Program $program }
}

# Use by keyboard and screen reader, then the pictures.
$checks = [ordered]@{}
$afterUse = [ordered]@{}
foreach ($way in $ways.Keys) {
    $program = Open-Prototype -Way $way -Name "$way-use" -Arguments 'ui', '--seconds', '30'
    Wait-FootprintReady -Program $program
    $checks[$way] = @(& $audit $program.Process.Id)
    if ($LASTEXITCODE -ne 0) { $problems[$way].Add("use: $(@($checks[$way] | Where-Object { $_ -like 'FAIL*' }) -join '; ')") }
    $afterUse[$way] = (Get-FootprintSample -Program $program).private_kb
    $null = $program.Process.CloseMainWindow()
    $null = Wait-FootprintEnd -Program $program
    foreach ($theme in $themes) {
        foreach ($scale in $scales) {
            if (-not (Test-Picture -Way $way -Theme $theme -Scale $scale)) { $problems[$way].Add("looks: $theme at $scale") }
        }
    }
}

$summary = Get-FootprintSummary -Sample $samples
$verdict = [ordered]@{}
foreach ($way in $ways.Keys) {
    $scroll = $summary["$way-scroll"]
    if ($scroll.private_kb.median -gt $limits.private_kb) { $problems[$way].Add("memory: $([math]::Round($scroll.private_kb.median / 1024, 1)) MB") }
    if ((Get-Highest $scroll 'startup_ms') -ge $limits.startup_ms) { $problems[$way].Add("start: $(Get-Highest $scroll 'startup_ms') ms") }
    if ($scroll.paint_ms.median * 1000 -ge $limits.paint_us) { $problems[$way].Add("drawing: $($scroll.paint_ms.median) ms") }
    if ($scroll.pictures.min -lt $limits.pictures) { $problems[$way].Add("conditions: only $($scroll.pictures.min) pictures") }
    foreach ($view in 'overview', 'apps') {
        $rest = $summary["$way-$view"].rest_ms.median
        if ($rest -gt $limits.rest_ms) { $problems[$way].Add("rest: $rest ms in the $view") }
    }
    $verdict[$way] = [ordered]@{ pass = $problems[$way].Count -eq 0; problems = @($problems[$way]) }
}
$passing = @($verdict.Keys | Where-Object { $verdict[$_].pass })

$result = [ordered]@{
    poc            = 'PoC-18, native ways'
    pass           = $passing.Count -gt 0
    passing        = $passing
    verdict        = $verdict
    environment    = [ordered]@{ build = [Environment]::OSVersion.Version.Build; processors = [Environment]::ProcessorCount; programs_with_icon = $iconPrograms; mark = (Test-Path -LiteralPath $MarkFile) }
    file_kb        = [ordered]@{ gdi = [math]::Round((Get-Item $ways.gdi.Path).Length / 1KB, 1); d2d = [math]::Round((Get-Item $ways.d2d.Path).Length / 1KB, 1) }
    windows        = $summary
    private_kb_after_use = $afterUse
    checks         = $checks
    seconds        = [int]$clock.Elapsed.TotalSeconds
}
$result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $folder 'summary.json') -Encoding UTF8
[pscustomobject]@{ RunFolder = Split-Path -Parent $folder; Pass = $result.pass; Passing = $passing -join ', '; Seconds = $result.seconds }
