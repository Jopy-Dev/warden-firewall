<#
.SYNOPSIS
Reports whether the machine meets the warden test baseline: VBS running, memory integrity running,
Secure Boot on, TPM ready. Records the Windows build for PoC evidence.

.DESCRIPTION
Runs on any Windows machine: this PC or a sandbox. TPM and Secure Boot queries need an elevated session;
unelevated they report null. Win32_DeviceGuard values
follow Microsoft's documentation (verified 2026-12):
- VirtualizationBasedSecurityStatus: 0 not enabled, 1 enabled but not running, 2 running.
- SecurityServicesRunning contains 2 when memory integrity runs.

Returns one object; with -AsJson returns it as JSON. BaselineMet is true only when every check passes.

.NOTES
Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
SPDX-License-Identifier: GPL-3.0-only
#>

#Requires -Version 5.1

[CmdletBinding()]
param(
    [switch]$AsJson
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$os = Get-CimInstance -ClassName Win32_OperatingSystem
$dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace 'root\Microsoft\Windows\DeviceGuard'

$secureBoot = $null
try { $secureBoot = Confirm-SecureBootUEFI } catch { $secureBoot = $null }

$tpmReady = $null
try { $tpmReady = (Get-Tpm).TpmReady } catch { $tpmReady = $null }

$running = @($dg.SecurityServicesRunning)
$configured = @($dg.SecurityServicesConfigured)

$result = [pscustomobject]@{
    ComputerName              = $env:COMPUTERNAME
    Caption                   = $os.Caption
    Build                     = $os.BuildNumber
    Version                   = $os.Version
    VbsStatus                 = $dg.VirtualizationBasedSecurityStatus
    VbsRunning                = ($dg.VirtualizationBasedSecurityStatus -eq 2)
    MemoryIntegrityConfigured = ($configured -contains 2)
    MemoryIntegrityRunning    = ($running -contains 2)
    SecureBoot                = $secureBoot
    TpmReady                  = $tpmReady
    BaselineMet               = $false
    CheckedAt                 = (Get-Date).ToString('o')
}
$result.BaselineMet = ($result.VbsRunning -and $result.MemoryIntegrityRunning -and
    ($secureBoot -eq $true) -and ($tpmReady -eq $true))

if ($AsJson) {
    $result | ConvertTo-Json
}
else {
    $result
}
