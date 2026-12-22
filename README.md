# warden

Research-stage driverless application firewall for Windows 11. This repository holds the proof-of-concept tools that test per-service network filtering with the user-mode Windows Filtering Platform (WFP) API.

## Overview

Most Windows services run inside shared `svchost.exe` processes, so a firewall that sees only processes cannot allow or block one service at a time. warden investigates how far per-service network control goes with documented user-mode APIs alone: no kernel driver, no callout driver, no packet capture driver. A firewall built this way does not depend on disabling Memory Integrity, Virtualization-Based Security, or Secure Boot.

The project is in its proof-of-concept phase. There is no firewall application yet; the tools below are the experiments that the design is based on.

## Features

- **`svc-inventory`** lists every Win32 service, per-user service templates and instances included, with its hosting process, account, image path, service DLL, service SID and SID type, co-hosted services, services that share its executable, and the enforcement status the design expects. With `--endpoints` it lists the TCP and UDP endpoints instead, each with the service it belongs to and how sure that is: confirmed, inferred, unattributed, or owner gone. It reports local ports only, never addresses. Read-only; runs without elevation, but Windows then withholds the owner of some endpoints.
- **`wfp-lab`** adds, lists, deletes, and recovers WFP filters under a dedicated test provider and sublayer. Filter conditions: service SID, application path, remote IPv4 address or prefix, remote port, and protocol; optional weight, hard permit, and persistent flags. `hold` keeps a filter in a dynamic session that Windows removes when the process ends. It also lists all sublayers with their weights and dumps the SIDs of a process token. Three commands measure monitoring: `events` receives WFP net events and filter change notifications, `etw` receives TCP/IP trace events, and `load` makes connections at a fixed rate.
- **`lab-svc`** hosts the test services `WardenLabA`, `WardenLabB`, and `WardenLabC` in their own processes or one shared process. Each running service opens a TCP connection to a configured target every second and logs the result. In endpoint mode it keeps connections, listeners, and a UDP socket open, opens connections on different kinds of threads, and logs their local ports, so that a test knows the true owner.
- **`poc-win`** holds the shared Win32 helpers: UTF-16 strings, registry reads, SID strings and account names, service SIDs, and UTC timestamps.
- **`poc-log`** writes structured JSON Lines logs with UTC timestamps, run IDs, and named Win32, Winsock, and WFP error codes, and replaces the user profile path with `%USERPROFILE%`.
- **`Invoke-SandboxPoc.ps1`** runs a PoC script as SYSTEM in a fresh headless Windows Sandbox, supports restarts between phases, and copies all logs, the console output of each phase, and a `summary.json` verdict back to the host. Included PoC scripts:
  - `Poc01-OwnProcessService.ps1`: a filter on one service SID blocks only that own-process service.
  - `Poc02-SharedProcessService.ps1`: a service SID filter in a shared process affects every co-hosted service.
  - `Poc04-ServiceSidOptIn.ps1`: what happens when a service without a service SID is given one: filtering, process tokens, whether Windows services still start (those hosted in `lsass.exe` included), and whether the change can be reverted.
  - `Poc05-Attribution.ps1`: how reliably Windows names the service behind a connection when several services share one process.
  - `Poc06-Events.ps1`: what WFP net events and TCP/IP trace events report about blocked and allowed connections, how late they arrive, and how much CPU time and memory they cost at up to 10,000 connections per second.
  - `Poc07-Precedence.ps1`: filter weights, condition combination, and interaction with Windows Defender Firewall rules.
  - `Poc08-Lifetime.ps1`: dynamic-session filters after process termination; persistent and static filters across a restart.

## Tech Stack

- Rust 2021 edition, Cargo workspace in `poc/`
- `windows-sys` 0.101.0 for the Win32 and WFP APIs; `serde` and `serde_json` for logs and reports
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

`Poc08-Lifetime.ps1` needs `-Phases 2`. `Poc04-ServiceSidOptIn.ps1` needs `-Phases 3` and `.\poc\target\release\svc-inventory.exe` added to `-CopyPath`; it changes the configuration of Windows services, so run it only in the sandbox. `Poc05-Attribution.ps1` needs `svc-inventory.exe` as well. The run folder under `poc\out\` holds every log and `out\summary.json` with the verdict. `wfp-lab recover` deletes every object of the test provider. `wfp-lab events --keywords` changes a system-wide WFP setting that outlives the process if it is killed, and `wfp-lab load` must only target a blocked or a loopback address; `Poc06-Events.ps1` uses both inside the sandbox. Each script documents its parameters: `Get-Help .\poc\env\Invoke-SandboxPoc.ps1 -Full`.

## Running Tests

The 42 unit tests cover the parts that need no elevation or WFP access: filter keys, address and protocol parsing, service classification and attribution, connections from different threads, event decoding, latency statistics, error names, and the service stop signal. The PoC scripts above test the filtering itself.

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
Get-ChildItem poc/env -Recurse -Include *.ps1, *.psd1 |
    ForEach-Object { Invoke-ScriptAnalyzer -Path $_.FullName -Settings poc/env/PSScriptAnalyzerSettings.psd1 }
```

## Project Structure

```text
poc/svc-inventory/   Service inventory tool
poc/wfp-lab/         WFP filter lab tool
poc/lab-svc/         Test service host
poc/poc-log/         Structured logging library
poc/poc-win/         Shared Win32 helper library
poc/env/             Windows Sandbox runner and environment check
poc/env/sandbox/     PoC scripts that run inside the sandbox
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues as described in [SECURITY.md](SECURITY.md).

## License

Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.

warden is free software under the terms of the GNU General Public License version 3 (`GPL-3.0-only`); see [LICENSE](LICENSE) and [NOTICE](NOTICE). Anyone who conveys copies or modified versions must keep the copyright and license notices in each source file, the NOTICE file, and the LICENSE file intact.
