<#
.SYNOPSIS
Shared helpers of PoC-10: start programs that log "ready" and "end" lines, and read what they use.

.DESCRIPTION
Dot-source from Poc10-Footprint.ps1 (inside the sandbox) or Measure-DesktopFootprint.ps1 (on the PC).
Memory comes from GetProcessMemoryInfo with PROCESS_MEMORY_COUNTERS_EX2 (Microsoft Learn, verified
2026-12): private bytes are the memory a program has reserved for itself, the private working set is the
part of it that is in RAM now.

.NOTES
Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
SPDX-License-Identifier: GPL-3.0-only
#>

#Requires -Version 5.1

Set-StrictMode -Version Latest

if (-not ('WardenPoc.Footprint' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
namespace WardenPoc {
    [StructLayout(LayoutKind.Sequential)]
    public struct MemoryCounters {
        public uint Size, PageFaultCount;
        public UIntPtr PeakWorkingSet, WorkingSet, PeakPagedPool, PagedPool, PeakNonPagedPool, NonPagedPool;
        public UIntPtr Commit, PeakCommit, PrivateUsage, PrivateWorkingSet;
        public ulong SharedCommit;
    }
    public static class Footprint {
        [DllImport("kernel32.dll", EntryPoint = "K32GetProcessMemoryInfo", SetLastError = true)]
        static extern bool GetProcessMemoryInfo(IntPtr process, out MemoryCounters counters, uint size);
        [DllImport("user32.dll")]
        public static extern uint GetGuiResources(IntPtr process, uint flags);
        public static MemoryCounters Read(IntPtr process) {
            MemoryCounters counters;
            uint size = (uint)Marshal.SizeOf(typeof(MemoryCounters));
            if (!GetProcessMemoryInfo(process, out counters, size)) throw new Win32Exception();
            return counters;
        }
    }
}
'@
}

function Start-FootprintProgram {
    <# Starts a program with a new log file and returns a record that the other functions take. #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string[]]$Arguments,
        [Parameter(Mandatory)][string]$Log
    )
    if (-not $PSCmdlet.ShouldProcess($Name, 'Start program')) { return }
    $process = Start-Process -FilePath $Path -ArgumentList ($Arguments + @('--log', "`"$Log`"")) -PassThru
    # Reading the handle now keeps the exit code and the times available after the process ends.
    $null = $process.Handle
    [pscustomobject]@{ Name = $Name; Process = $process; Log = $Log }
}

function Get-FootprintLine {
    <# The values of one log line as a hashtable, or $null while the line does not exist. #>
    param([Parameter(Mandatory)]$Program, [Parameter(Mandatory)][string]$Line)
    if (-not (Test-Path -LiteralPath $Program.Log)) { return $null }
    $text = @(Get-Content -LiteralPath $Program.Log | Where-Object { $_ -like "$Line *" }) | Select-Object -First 1
    if (-not $text) { return $null }
    $values = @{}
    foreach ($pair in ($text -split ' ' | Select-Object -Skip 1)) {
        $key, $value = $pair -split '=', 2
        $values[$key] = [uint64]$value
    }
    $values
}

function Wait-FootprintReady {
    <# Waits until every program has logged "ready"; throws when one ends early or takes too long. #>
    param([Parameter(Mandatory)][object[]]$Program, [int]$TimeoutSeconds = 20)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    foreach ($item in $Program) {
        while (-not (Get-FootprintLine -Program $item -Line 'ready')) {
            if ($item.Process.HasExited) { throw "$($item.Name) ended early with exit code $($item.Process.ExitCode)" }
            if ((Get-Date) -gt $deadline) { throw "$($item.Name) was not ready in time" }
            Start-Sleep -Milliseconds 25
        }
    }
}

function Get-FootprintSample {
    param([Parameter(Mandatory)]$Program)
    $process = $Program.Process
    $process.Refresh()
    $memory = [WardenPoc.Footprint]::Read($process.Handle)
    [pscustomobject]@{
        name                = $Program.Name
        private_kb          = [math]::Round($memory.PrivateUsage.ToUInt64() / 1KB)
        peak_private_kb     = [math]::Round($memory.PeakCommit.ToUInt64() / 1KB)
        private_ws_kb       = [math]::Round($memory.PrivateWorkingSet.ToUInt64() / 1KB)
        working_set_kb      = [math]::Round($memory.WorkingSet.ToUInt64() / 1KB)
        cpu_ms              = [math]::Round($process.TotalProcessorTime.TotalMilliseconds, 1)
        handles             = $process.HandleCount
        threads             = $process.Threads.Count
        gdi_objects         = [WardenPoc.Footprint]::GetGuiResources($process.Handle, 0)
        user_objects        = [WardenPoc.Footprint]::GetGuiResources($process.Handle, 1)
    }
}

function Wait-FootprintEnd {
    <# Waits for the end of a program and returns its counters; throws when it failed. #>
    param([Parameter(Mandatory)]$Program, [int]$TimeoutSeconds = 40)
    if (-not $Program.Process.WaitForExit($TimeoutSeconds * 1000)) {
        $Program.Process.Kill()
        throw "$($Program.Name) did not end in time"
    }
    $end = Get-FootprintLine -Program $Program -Line 'end'
    if ($Program.Process.ExitCode -ne 0 -or -not $end) {
        throw "$($Program.Name) failed with exit code $($Program.Process.ExitCode)"
    }
    $end
}

function Get-Median {
    param([Parameter(Mandatory)][double[]]$Value)
    $sorted = @($Value | Sort-Object)
    $middle = [int][math]::Floor($sorted.Count / 2)
    if ($sorted.Count % 2) { return $sorted[$middle] }
    ($sorted[$middle - 1] + $sorted[$middle]) / 2
}

function Get-FootprintSummary {
    <# Median, minimum, and maximum of every measure, by program name. #>
    param([Parameter(Mandatory)][object[]]$Sample)
    $summary = [ordered]@{}
    foreach ($group in ($Sample | Group-Object -Property name)) {
        $measures = [ordered]@{ samples = $group.Count }
        foreach ($property in $group.Group[0].PSObject.Properties) {
            if ($property.Name -eq 'name') { continue }
            $values = [double[]]@($group.Group | ForEach-Object { $_.($property.Name) })
            $range = $values | Measure-Object -Minimum -Maximum
            $measures[$property.Name] = [ordered]@{ median = Get-Median -Value $values; min = $range.Minimum; max = $range.Maximum }
        }
        $summary[$group.Name] = $measures
    }
    $summary
}

function Measure-Startup {
    <# Starts each program alone, one after the other, and returns the time to its "ready" line in ms. #>
    param(
        [Parameter(Mandatory)][hashtable]$Path,
        [Parameter(Mandatory)][string]$OutFolder,
        [Parameter(Mandatory)][string[]]$View,
        [int]$Runs = 5
    )
    $samples = foreach ($run in 1..$Runs) {
        foreach ($item in $View) {
            foreach ($name in ($Path.Keys | Sort-Object)) {
                $log = Join-Path $OutFolder "startup-$name-$item-$run.txt"
                $program = Start-FootprintProgram -Name "$name-$item" -Path $Path[$name] -Arguments 'ui', '--view', $item, '--seconds', '1' -Log $log
                $null = Wait-FootprintEnd -Program $program
                [pscustomobject]@{ name = $program.Name; startup_ms = (Get-FootprintLine -Program $program -Line 'ready')['startup_us'] / 1000 }
            }
        }
    }
    Get-FootprintSummary -Sample $samples
}

function Test-SameWork {
    <# True when both programs of a view logged the same number of rows and drawn cells. Every view with a
       window must have drawn something: in session 0 Windows never draws, and equal zeros prove nothing. #>
    param([Parameter(Mandatory)][hashtable]$End, [Parameter(Mandatory)][string]$View)
    $left = $End["rs-$View"]
    $right = $End["cpp-$View"]
    if ($View -ne 'tray' -and $left['cells_drawn'] -eq 0) { return $false }
    $refreshes = [math]::Abs([double]$left['refreshes'] - [double]$right['refreshes'])
    $cells = [math]::Abs([double]$left['cells_drawn'] - [double]$right['cells_drawn'])
    # One refresh more or less is a matter of timing; its cells are allowed for.
    $perRefresh = 0
    if ($left['refreshes'] -gt 0) { $perRefresh = $left['cells_drawn'] / ($left['refreshes'] + 1) }
    $left['rows'] -eq $right['rows'] -and $refreshes -le 1 -and $cells -le ($refreshes * $perRefresh * 1.05)
}
