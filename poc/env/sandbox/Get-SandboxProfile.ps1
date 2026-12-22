<#
.SYNOPSIS
Records what the Windows Sandbox environment offers the warden PoCs: identity, OS build, security
features, firewall and update services, service hosting, network. Read-only.

.DESCRIPTION
Runs inside the sandbox as SYSTEM through Invoke-SandboxPoc.ps1. Writes C:\poc\out\profile.json and, when
svc-inventory.exe was copied in, C:\poc\out\svc-inventory.json. Exit code 0 when both files are written.

.NOTES
Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
SPDX-License-Identifier: GPL-3.0-only
#>

#Requires -Version 5.1

[CmdletBinding()]
param(
    # Passed by Invoke-SandboxPoc.ps1 to every script it runs; recorded in the profile.
    [int]$Phase = 1,

    # Public host for the outbound TCP 443 reachability check.
    [string]$ReachabilityHost = '1.1.1.1'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'
$out = 'C:\poc\out'

$os = Get-CimInstance -ClassName Win32_OperatingSystem
$cs = Get-CimInstance -ClassName Win32_ComputerSystem
$dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace 'root\Microsoft\Windows\DeviceGuard'

$secureBoot = try { Confirm-SecureBootUEFI } catch { "error: $($_.Exception.Message)" }
$tpmPresent = try { (Get-Tpm).TpmPresent } catch { "error: $($_.Exception.Message)" }

$names = 'BFE', 'mpssvc', 'WinDefend', 'wuauserv', 'UsoSvc', 'DoSvc', 'BITS', 'WaaSMedicSvc',
'DiagTrack', 'CryptSvc', 'Dnscache', 'W32Time', 'InstallService'
$services = foreach ($n in $names) {
    $s = Get-CimInstance -ClassName Win32_Service -Filter "Name='$n'"
    if ($s) {
        [ordered]@{ name = $n; state = $s.State; start = $s.StartMode; pid = $s.ProcessId }
    }
    else {
        [ordered]@{ name = $n; state = 'absent' }
    }
}

$dnsStart = Get-Date
$dns = try { [bool](Resolve-DnsName -Name 'www.microsoft.com' -DnsOnly -ErrorAction Stop) } catch { "error: $($_.Exception.Message)" }
$dnsSeconds = [math]::Round(((Get-Date) - $dnsStart).TotalSeconds, 1)

$addresses = Get-NetIPAddress |
    Where-Object { $_.InterfaceAlias -notmatch 'Loopback' } |
    ForEach-Object { '{0} {1}/{2}' -f $_.AddressFamily, $_.IPAddress, $_.PrefixLength }

$report = [ordered]@{
    phase                        = $Phase
    whoami                       = (whoami)
    caption                      = $os.Caption
    build                        = $os.BuildNumber
    memory_gb                    = [math]::Round($cs.TotalPhysicalMemory / 1GB, 2)
    logical_processors           = $cs.NumberOfLogicalProcessors
    vbs_status                   = $dg.VirtualizationBasedSecurityStatus
    security_services_running    = @($dg.SecurityServicesRunning)
    security_services_configured = @($dg.SecurityServicesConfigured)
    secure_boot                  = $secureBoot
    tpm_present                  = $tpmPresent
    svchost_split_threshold_kb   = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control').SvcHostSplitThresholdInKB
    services                     = @($services)
    firewall_profiles            = @(Get-NetFirewallProfile | ForEach-Object { '{0}={1}' -f $_.Name, $_.Enabled })
    administrators               = @(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { $_.Name })
    addresses                    = @($addresses)
    tcp443_ipv4                  = (Test-NetConnection -ComputerName $ReachabilityHost -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded
    dns_resolve                  = $dns
    dns_seconds                  = $dnsSeconds
}
$report | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $out 'profile.json') -Encoding UTF8

$inventory = 'C:\poc\svc-inventory.exe'
if (Test-Path -LiteralPath $inventory) {
    & $inventory | Set-Content -Path (Join-Path $out 'svc-inventory.json') -Encoding UTF8
    exit $LASTEXITCODE
}
exit 0
