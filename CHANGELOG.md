# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `svc-inventory`: lists every Win32 service with its hosting process, service SID, SID type, and expected enforcement status.
- `wfp-lab`: adds, lists, holds, deletes, and recovers WFP filters under a dedicated test provider; lists sublayers and process token SIDs.
- `lab-svc`: test service host for own-process and shared-process filtering experiments.
- `poc-log`: structured JSON Lines logging with named Win32, Winsock, and WFP error codes.
- `poc-win`: shared Win32 helpers for strings, registry reads, SIDs, and timestamps.
- Windows Sandbox runner and PoC scripts for own-process and shared-process service filtering, filter precedence, and filter lifetimes.
- PoC script `Poc04-ServiceSidOptIn.ps1`: tests giving a service SID to services that have none, across two restarts and a revert.
- `wfp-lab` commands `events`, `etw`, and `load`: receive WFP net events, filter changes, and TCP/IP trace events, and generate a fixed connection load.
- PoC script `Poc06-Events.ps1`: measures content, delay, and cost of these events.
- `svc-inventory --endpoints`: lists TCP and UDP endpoints with the service each one belongs to and how sure that is.
- `lab-svc` endpoint mode and PoC script `Poc05-Attribution.ps1`: measure how often the attribution is right.
- `skeleton-rs` and `skeleton-cpp`: the smallest useful engine and window of a firewall in Rust and in C++, with the same Windows calls.
- `Poc10-Footprint.ps1` and `Measure-DesktopFootprint.ps1`: measure memory, CPU time, and startup of both skeletons and check that they did the same work.
- `wfp-lab`: IPv6 addresses and prefixes, listen layers, a local-port condition, and events with IPv6 endpoints, protocol, and layer.
- `lab-svc` probe lists for TCP and UDP over IPv4 and IPv6, with new and with open connections, and an echo server that answers them.
- PoC script `Poc15-ProtocolMatrix.ps1`: tests service, program, and address filters for both protocols, both IP versions, and both directions.
- The Windows Sandbox runner starts a script on the host with `-PeerScript`; `Send-PeerTraffic.ps1` uses this to send inbound traffic to the sandbox.
- `lab-svc`: six test services instead of three; probes that impersonate an account, start a program, use BITS, or look up names; HTTP and DNS servers that answer them.
- `wfp-lab events` lists the programs and accounts behind each filter.
- PoC scripts `Poc16-ServiceCases.ps1` and `Poc16-ServiceMoves.ps1`: test service filters with other accounts, a restricted SID, impersonation, delegated traffic, changed hosting, restarts, and reused process IDs.
- `ipc-lab`: a small engine that takes commands over two named pipes, and clients that try to change its policy or to disturb it, also under other accounts.
- PoC script `Poc14-IpcHardening.ps1`: tests who can control this engine, and how it copes with bad messages, floods, and a pipe name that another program has taken.
- `wfp-lab serve` and `wfp-lab watch`: an engine that switches whole filter sets between modes and profiles and repairs them, and a prober that reports the order of outcomes per connection.
- `wfp-lab`: boot-time filters, the commands `sessions`, `crash`, `lock`, and `others`, and `recover --state`, which also turns off a running `serve`.
- PoC scripts `Poc08-ModeChanges.ps1` and `Poc08-RestartCase.ps1`: test changes of mode and profile with kills, refused changes, damaged files, and changes by other programs, a restart of Windows in the middle of a change, and boot-time filters.
- PoC script `Poc07-GroupPolicy.ps1`: tests firewall rules from Group Policy against the filters of `wfp-lab serve` in every mode, also when the policy ignores local rules, and against inbound filters.
- `Open-SandboxSession.ps1`: gives a headless sandbox a short sign-in session, which Windows needs to process Group Policy.
- The Windows Sandbox runner saves the console output of each phase.
- `ui-lab`: a native prototype of the planned interface with an overview, a list of 300 made-up programs, right-click menus, and a tray icon, drawn with GDI (`ui-gdi`) and with Direct2D (`ui-d2d`), and `ui-audit`, which checks an open window through UI Automation and key messages.
- `Measure-InterfacePrototypes.ps1`: compares memory, start, and drawing time of both ways to draw and runs `ui-audit` on each.
- `Start-PcTestSession.ps1`: tests on a real PC for filters on a Windows service, the services of the user, and packaged apps, with a preview, a key before each test, and filters that end with the script.
- `Rehearse-PcSession.ps1`: rehearses this session in Windows Sandbox, a forced end included.
- `app-lab`: a test program that connects to one target again and again, also inside an AppContainer that it creates and deletes.
- `wfp-lab`: a condition for the SID of an AppContainer, `--sid user`, several layers in one command, `hold --owner-pid`, `events --own`, and the commands `products`, `conditions`, and `renew`.
- Unit tests, clippy pedantic workspace lints, a cargo-deny policy, and PSScriptAnalyzer settings.
- GPL-3.0 license, NOTICE file, and license headers in every source file.

### Changed

- `lab-svc` probes at most every 10 ms instead of every 100 ms.
- `wfp-lab recover` also deletes boot-time filters.
- `wfp-lab` no longer writes the SIDs and names of personal accounts into its output and logs.

### Fixed

- `svc-inventory` no longer reports a service without a service SID as independent when another service uses the same executable.
- `Get-SandboxProfile.ps1` now runs through the sandbox runner: it accepts the phase parameter, and its DNS time covers the lookup alone.
- The Windows Sandbox runner waits for the shared folder before it starts a phase.
- `Poc01-OwnProcessService.ps1` and `Poc02-SharedProcessService.ps1` no longer count a probe that ran during a filter change for the phase before it.
