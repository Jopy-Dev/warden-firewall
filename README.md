# warden

Research-stage driverless application firewall for Windows 11. This repository holds the proof-of-concept tools that test per-service network filtering with the user-mode Windows Filtering Platform (WFP) API.

## Overview

Most Windows services run inside shared `svchost.exe` processes, so a firewall that sees only processes cannot allow or block one service at a time. warden investigates how far per-service network control goes with documented user-mode APIs alone: no kernel driver, no callout driver, no packet capture driver. A firewall built this way does not depend on disabling Memory Integrity, Virtualization-Based Security, or Secure Boot.

The project is in its proof-of-concept phase. There is no firewall application yet; the tools below are the experiments that the design is based on.

## Features

- **`svc-inventory`** lists every Win32 service, per-user service templates and instances included, with its hosting process, account, image path, service DLL, service SID and SID type, co-hosted services, services that share its executable, and the enforcement status the design expects. With `--endpoints` it lists the TCP and UDP endpoints instead, each with the service it belongs to and how sure that is: confirmed, inferred, unattributed, or owner gone. It reports local ports only, never addresses. Read-only; runs without elevation, but Windows then withholds the owner of some endpoints.
- **`wfp-lab`** adds, lists, deletes, and recovers WFP filters under a dedicated test provider and sublayer. It works at the layers for outbound, inbound, and listening traffic, each for IPv4 and IPv6. Filter conditions: service SID, account, application path, the SID of an AppContainer, remote address or prefix, remote port, local port, and protocol; optional weight, hard permit, and persistent or boot-time flags. `hold` keeps filters in a dynamic session that Windows removes when the process ends, or when another process ends that it is bound to with `--owner-pid`. It also lists all sublayers with their weights, the number of filters of each product, the conditions that a layer offers, and the SIDs of a process token; accounts of persons are hidden in its output. `renew` measures how long it takes to exchange many filters for as many others. Three commands measure monitoring: `events` receives WFP net events and filter change notifications and lists the programs and accounts behind each filter (with `--own` only for its own filters, without addresses and folders), `etw` receives TCP/IP trace events, and `load` makes connections at a fixed rate. `serve` stands in for the engine of a firewall: it compiles a small policy into filters, switches whole filter sets between modes and profiles, notes each change in a file before and after it, and restores its filters when another program changes them. `watch` probes many connections at a high rate and reports in which order their outcomes occurred, which shows gaps during a change. `sessions`, `crash`, and `lock` show how Windows treats the sessions of a process, also after it was killed during a transaction.
- **`lab-svc`** hosts the test services `WardenLabA` to `WardenLabF` in their own processes or one shared process. Each running service opens a TCP connection to a configured target every second and logs the result. In endpoint mode it keeps connections, listeners, and a UDP socket open, opens connections on different kinds of threads, and logs their local ports, so that a test knows the true owner. With a probe list it sends TCP and UDP probes over IPv4 and IPv6 instead, on new connections and on connections that stay open; as a server it answers such probes. A probe can also impersonate the account NetworkService while it creates or uses its socket, or leave the network work to a started program, the Background Intelligent Transfer Service (BITS), or the DNS Client; small HTTP and DNS servers answer these and log who asked.
- **`ipc-lab`** is a small engine that takes commands over two named pipes, together with the clients that test it. The status pipe only answers questions; the control pipe also takes changes. Three layers of protection can be tested alone or together: Windows rejects clients on other computers, access lists decide who can open each pipe, and the engine checks the token of the caller for every message. The engine also limits the size of a message, the connections of each account, the log lines per second, and, with `--messages-per-second`, the speed of each connection. No filter is behind it: its policy only counts its changes. The clients try every kind of change, send bad and randomly damaged messages, hold or flood the pipes, and take the name of a pipe before the engine does. `run-as` starts a program under a test account, and works only as SYSTEM.
- **`app-lab`** is a test program that gets blocked: it says who it is for Windows, then connects to one target again and again and reports each attempt. `contain` runs it in an AppContainer that it creates for this purpose and deletes afterwards.
- **`skeleton-rs`** and **`skeleton-cpp`** are the smallest useful engine and window of a firewall, written in Rust and in C++ with the same Windows calls, to measure what the language costs. The engine receives WFP net events, keeps the newest 10,000 in memory, and holds the service list. The window shows a tray icon, tabs, and a virtual list with made-up content. Neither changes firewall state.
- **`ui-lab`** draws two views of the planned interface as a native window: an overview and a list of 300 made-up programs with their icons, search, filters, and right-click menus, in light, dark, and contrast colors. `ui-gdi` draws them with GDI, `ui-d2d` with Direct2D and DirectWrite, on the graphics card or, with `--software`, without it. Layout, icons, input, and accessibility are the same code for both. `tray` shows only an icon in the notification area with its menu; a click on the icon opens the window. `ui-audit` checks an open window from another process, as a screen reader and a keyboard would use it. The commands change only what the prototype itself shows: there is no engine behind it, and it opens no network connection.
- **`poc-win`** holds the shared Win32 helpers: UTF-16 strings, registry reads, SID strings and account names, service SIDs, and UTC timestamps.
- **`poc-log`** writes structured JSON Lines logs with UTC timestamps, run IDs, and named Win32, Winsock, and WFP error codes, and replaces the user profile path with `%USERPROFILE%`.
- **`Invoke-SandboxPoc.ps1`** runs a PoC script as SYSTEM in a fresh headless Windows Sandbox, supports restarts between phases and a helper script on the host, and copies all logs, the console output of each phase, and a `summary.json` verdict back to the host. Included PoC scripts:
  - `Poc01-OwnProcessService.ps1`: a filter on one service SID blocks only that own-process service.
  - `Poc02-SharedProcessService.ps1`: a service SID filter in a shared process affects every co-hosted service.
  - `Poc04-ServiceSidOptIn.ps1`: what happens when a service without a service SID is given one: filtering, process tokens, whether Windows services still start (those hosted in `lsass.exe` included), and whether the change can be reverted.
  - `Poc05-Attribution.ps1`: how reliably Windows names the service behind a connection when several services share one process.
  - `Poc06-Events.ps1`: what WFP net events and TCP/IP trace events report about blocked and allowed connections, how late they arrive, and how much CPU time and memory they cost at up to 10,000 connections per second.
  - `Poc07-Precedence.ps1`: filter weights, condition combination, and interaction with Windows Defender Firewall rules.
  - `Poc07-GroupPolicy.ps1`: whether firewall rules from Group Policy and the filters of `wfp-lab serve` respect each other. The rules come from the local Group Policy object of the sandbox, and the script checks that Windows treats them as Group Policy, not as local rules. While 12 outbound connections are probed, the engine moves through its modes on a public network and on a private one, where the policy ignores local firewall rules. A connection got through exactly when both sides allowed it; inbound connections, tested with and without filters, behaved the same. A policy that changes while the engine runs is not tested.
  - `Poc08-Lifetime.ps1`: dynamic-session filters after process termination; persistent and static filters across a restart.
  - `Poc08-ModeChanges.ps1`: whether changes of mode and profile leave a gap. While 17 connections are probed, the engine of `wfp-lab serve` is killed at every step of a change, Windows refuses filters, the mode file is damaged, and another program changes the filters. No case left a gap. A process that is killed during a WFP transaction can keep the transaction lock, so that no program can change filters any more; the engine avoids this by changing filters only in the session it opened last. Replacing 2,000 filters took 0.7 to 1.2 s.
  - `Poc08-RestartCase.ps1`: what is enforced after Windows restarts in the middle of a change, and what blocks while Windows starts. A persistent filter blocks only after the filtering engine of Windows has loaded it, a boot-time filter blocks until then, and both together left no gap.
  - `Poc10-Footprint.ps1`: memory, CPU time, and startup of the two skeleton engines under the same 1,000 blocked connections per second.
  - `Poc14-IpcHardening.ps1`: who can change the policy of the `ipc-lab` engine, for 12 kinds of callers and with all layers of protection, each one alone, and none. Only LocalSystem and an elevated administrator can, and the access list and the check of the caller each ensure this alone. The elevation flag of a token is not enough, because LocalService and NetworkService have it too. The script also shows that an elevated program must not pass its open control pipe to an unelevated window, and that members of the group Network Configuration Operators can change WFP filters without being administrators. A client on another computer is only imitated, by a network sign-in and by the network path of the same computer.
  - `Poc15-ProtocolMatrix.ps1`: whether filters on a service, a program, and an address block the same for TCP and UDP, IPv4 and IPv6, outbound and inbound, also on connections that are already open. IPv6 is tested over loopback only, because the sandbox has no IPv6 route.
  - `Poc16-ServiceCases.ps1`: which traffic a service SID filter reaches when the service runs under another account, has a restricted SID, impersonates an account, starts a program, or uses BITS or the DNS Client. The filter follows the identity that created the socket: it covers started programs and BITS transfers, but not sockets that the service creates while impersonating, nor its name lookups.
  - `Poc16-ServiceMoves.ps1`: whether one unchanged filter stays right while a service moves between its own and a shared process, restarts many times, and loses its process ID to another program.
- **`Send-PeerTraffic.ps1`** runs on the host during `Poc15-ProtocolMatrix.ps1` and `Poc07-GroupPolicy.ps1` and sends TCP and UDP probes into the sandbox, as another computer would. It needs no elevation and changes nothing on the host.
- **`Open-SandboxSession.ps1`** runs on the host during `Poc07-GroupPolicy.ps1`. Windows processes Group Policy only while a sign-in session exists, which a headless sandbox does not have, so the script opens the window of the sandbox for about two seconds. Afterwards it runs `Send-PeerTraffic.ps1`.
- **`Measure-DesktopFootprint.ps1`** measures the two skeleton windows on a desktop, without elevation. Windows Sandbox runs the PoC scripts without a desktop, where windows are never drawn.
- **`Measure-InterfacePrototypes.ps1`** compares the ways to draw of `ui-lab` on a desktop, without elevation: memory, time to the first complete picture, drawing time while the list scrolls, and the checks of `ui-audit`. On the one computer where it ran, the window needed 4.4 MB of private memory with GDI, 55 MB with Direct2D on the graphics card, and 29 MB with Direct2D in software, after scrolling through all 300 programs; with GDI the first picture was there after about 70 ms. An antivirus program can add to these values: on the same computer, one that loads its libraries into every program added about 2.7 MB to each. All passed the checks of `ui-audit`; use with a real screen reader is not tested yet.
- **`Start-PcTestSession.ps1`** tests on a real PC what the sandbox cannot show: filters for a real Windows service, for the services of the signed-in user, and for packaged apps, with Memory Integrity on, and the memory of another firewall. It announces each test and waits for a key. Every filter is temporary and bound to the script, so it is gone when the script ends or its window is closed. At the end, the script searches its logs for the name of the user, the name of the computer, and foreign addresses. On the one PC where it ran, with Memory Integrity, Virtualization-Based Security, and Secure Boot on, filters for Windows Time, for a program in an AppContainer, and for a program with the identity of a full-trust package blocked exactly their target. The first two were recognized by the SID of the service and of the container, the third by its path. None of the 11 running per-user services had a service SID, so WFP cannot tell them apart. The test with a background download gave no result there, because BITS did not work on that PC.
- **`Rehearse-PcSession.ps1`** runs this session twice in the sandbox, once as an administrator and once as SYSTEM, ends another one by force while its filter blocks, and checks that the session stops when its target cannot be reached. After the forced end, the filters were gone within 0.2 s.

## Tech Stack

- Rust 2021 edition, Cargo workspace in `poc/`
- `windows-sys` 0.101.0 for the Win32 and WFP APIs; `serde` and `serde_json` for logs, reports, and the messages of `ipc-lab`
- `windows` 0.62.2 for `ui-lab` only: Direct2D, DirectWrite, and UI Automation
- C++20 with Visual C++ for `skeleton-cpp` only
- C runtime linked statically, so the binaries need no Visual C++ Redistributable
- PowerShell for the sandbox runner and the PoC scripts (Windows PowerShell 5.1 inside the sandbox)

## Getting Started

### Prerequisites

- Windows 11
- Rust with the `x86_64-pc-windows-msvc` target (tested with 1.97.1)
- Visual Studio 2022 with the C++ build tools for the MSVC linker (tested with toolset 14.39)
- For the PoC scripts: Windows 11 version 24H2 or later with Windows Sandbox enabled

### Build

```powershell
cd poc
cargo build --release
```

Build from the `poc` folder: Cargo reads the static C runtime setting in `poc/.cargo/config.toml` only there, and binaries without it do not start in Windows Sandbox.

### Run the service inventory

```powershell
.\target\release\svc-inventory.exe          # summary
.\target\release\svc-inventory.exe --json   # every service
.\target\release\svc-inventory.exe --endpoints --json   # every endpoint with its service
```

### Run a proof of concept in Windows Sandbox

`wfp-lab` and the PoC scripts change firewall state. Run them in Windows Sandbox, which discards every change when it closes. From the repository root, after the build:

```powershell
.\poc\env\Invoke-SandboxPoc.ps1 -PocScript .\poc\env\sandbox\Poc01-OwnProcessService.ps1 -CopyPath .\poc\target\release\wfp-lab.exe, .\poc\target\release\lab-svc.exe, .\poc\env\sandbox\PocCommon.ps1
```

`Poc07-GroupPolicy.ps1` needs `-Phases 2` and `-PeerScript .\poc\env\Open-SandboxSession.ps1`, and no `lab-svc.exe`; it changes the Group Policy of the computer and probes public DNS servers, so run it only in the sandbox. `Poc08-Lifetime.ps1` needs `-Phases 2`. `Poc08-ModeChanges.ps1` needs no `lab-svc.exe`; at its end it leaves WFP locked on purpose, so run it only in the sandbox. `Poc08-RestartCase.ps1` needs `-Phases 2`; it installs a test service that starts with Windows, so run it only in the sandbox. `Poc04-ServiceSidOptIn.ps1` needs `-Phases 3` and `.\poc\target\release\svc-inventory.exe` added to `-CopyPath`; it changes the configuration of Windows services, so run it only in the sandbox. `Poc05-Attribution.ps1` and both `Poc16` scripts need `svc-inventory.exe` as well. `Poc14-IpcHardening.ps1` needs `-Phases 2` and `ipc-lab.exe` instead of `lab-svc.exe`; it creates local accounts and turns on User Account Control, so run it only in the sandbox. `Poc15-ProtocolMatrix.ps1` needs `-PeerScript .\poc\env\Send-PeerTraffic.ps1`; it also probes a public DNS server from inside the sandbox. The run folder under `poc\out\` holds every log and `out\summary.json` with the verdict. `wfp-lab recover` deletes every object of the test provider; while `wfp-lab serve` runs, give it the mode file with `--state`, otherwise the engine restores its filters. `wfp-lab crash` can lock WFP for every program, and how long that lasts is not known, so use it only in the sandbox. `wfp-lab events --keywords` changes a system-wide WFP setting that outlives the process if it is killed, and `wfp-lab load` must only target a blocked or a loopback address; `Poc06-Events.ps1` uses both inside the sandbox. Each script documents its parameters: `Get-Help .\poc\env\Invoke-SandboxPoc.ps1 -Full`.

### Compare the Rust and C++ skeletons

From the repository root, after the build. The measurement shows small windows for about a minute; they do not take the focus:

```powershell
.\poc\skeleton-cpp\Build.ps1
.\poc\env\Measure-DesktopFootprint.ps1
```

The engines need SYSTEM rights and run in the sandbox. The help block of `Poc10-Footprint.ps1` has the full command.

### Test on a real PC

From the repository root, after the build. The preview lists every test with its effect; it needs no elevation and starts nothing:

```powershell
.\poc\env\Start-PcTestSession.ps1 -Preview
```

Without `-Preview`, the script needs a PowerShell window with administrator rights, opened as the signed-in user. The tests take about four minutes, without the time for reading. They connect to a public DNS server, the time server that Windows uses, and the connection test page of Microsoft. While a filter is active, Windows cannot set its clock or finish background downloads of the user, each time for at most about 20 seconds. The last test shows inbound firewall rules named `lab_svc-*`, which an early unit test of this project left on one PC, and removes them only after a yes. If a connection still fails after the session, `wfp-lab recover` deletes every object of the test provider. `-OtherFirewall` takes the process name of another firewall whose memory is to be measured, and `-Test` runs single tests.

Rehearse it in the sandbox first; this takes about nine minutes:

```powershell
.\poc\env\Invoke-SandboxPoc.ps1 -PocScript .\poc\env\sandbox\Rehearse-PcSession.ps1 -CopyPath .\poc\target\release\wfp-lab.exe, .\poc\target\release\app-lab.exe, .\poc\target\release\svc-inventory.exe, .\poc\target\release\skeleton-rs.exe, .\poc\env\sandbox\FootprintCommon.ps1, .\poc\env\Get-LabSecurityBaseline.ps1, .\poc\env\Start-PcTestSession.ps1
```

### Try the interface prototype

From the repository root, after the build. The first command opens the window, the second one shows only the icon in the notification area; "Quit" in the menu of the icon ends it:

```powershell
.\poc\target\release\ui-gdi.exe ui
.\poc\target\release\ui-gdi.exe tray
```

`--theme light`, `--theme dark`, or `--theme contrast` replaces the theme of Windows. The measurement shows windows for about a minute and a half; they do not take the focus:

```powershell
.\poc\env\Measure-InterfacePrototypes.ps1
```

## Running Tests

The 128 unit tests cover the parts that need no elevation or WFP access: filter keys, address and protocol parsing, the policy, its filter sets, and the mode file of `wfp-lab serve`, service classification and attribution, connections from different threads, TCP and UDP probes over loopback, the test servers for downloads and lookups, event decoding, the event history and its queue, latency statistics, the messages, limits, and caller rules of `ipc-lab`, the drawing, layout, contrast, keyboard control, menus, and list of `ui-lab`, what the private event report of `wfp-lab` leaves out, the commands of `app-lab`, error names, and the service stop signal. The PoC scripts above test the filtering itself.

```powershell
cd poc
cargo test --release --locked --workspace
```

Every change also passes these checks:

```powershell
cd poc
cargo fmt --all -- --check
cargo clippy --release --locked --workspace --all-targets -- -D warnings
cargo deny check
```

- clippy runs with the `pedantic` group and requires a `SAFETY` comment on every `unsafe` block (`[workspace.lints]` in `poc/Cargo.toml`).
- `cargo deny check` needs [cargo-deny](https://github.com/EmbarkStudios/cargo-deny). `poc/deny.toml` checks RustSec advisories, licenses, wildcard versions, and crate sources.
- The PowerShell scripts are checked with PSScriptAnalyzer, including syntax compatibility with Windows PowerShell 5.1. From the repository root:

```powershell
Get-ChildItem poc/env, poc/skeleton-cpp -Recurse -Include *.ps1, *.psd1 |
    ForEach-Object { Invoke-ScriptAnalyzer -Path $_.FullName -Settings poc/env/PSScriptAnalyzerSettings.psd1 }
```

## Project Structure

```text
poc/svc-inventory/   Service inventory tool
poc/wfp-lab/         WFP filter lab tool
poc/lab-svc/         Test service host
poc/ipc-lab/         Engine with named pipes, and the clients that test it
poc/app-lab/         Test program that gets blocked, also inside an AppContainer
poc/skeleton-rs/     Smallest engine and window in Rust
poc/skeleton-cpp/    The same in C++, with its build script
poc/ui-lab/          Interface prototype, drawn with GDI and with Direct2D
poc/poc-log/         Structured logging library
poc/poc-win/         Shared Win32 helper library
poc/env/             Windows Sandbox runner, host-side helpers, test session for a real PC, desktop measurements, and environment check
poc/env/sandbox/     PoC scripts that run inside the sandbox
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues as described in [SECURITY.md](SECURITY.md).

## License

Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.

warden is free software under the terms of the GNU General Public License version 3 (`GPL-3.0-only`); see [LICENSE](LICENSE) and [NOTICE](NOTICE). Anyone who conveys copies or modified versions must keep the copyright and license notices in each source file, the NOTICE file, and the LICENSE file intact.
