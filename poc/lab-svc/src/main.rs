// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! M1 proof of concept: a Windows service host for controlled service-SID experiments.
//!
//! One executable hosts the services `WardenLabA` to `WardenLabF`. Register them with
//! `sc.exe create <name> type= own|share binPath= "<path>\lab-svc.exe own|shared"`; services with the
//! same binPath and `type= share` run in one process. While running, each service connects to the TCP
//! endpoint in `HKLM\SYSTEM\CurrentControlSet\Services\<name>\Parameters\Target` (`ip:port`, default
//! `8.8.4.4:443`) every `IntervalMs` (default 1000) and logs each attempt to
//! `<LogDir>\lab-svc-<name>.jsonl` (`LogDir` default `C:\poc\out`).
//!
//! With `Endpoints` = 1 the service keeps its connections open, opens them in turn on its own
//! thread, a thread pool thread, and a helper thread shared by all services of the process, and also
//! opens two TCP listeners and a UDP socket. It logs the local port of each, so that a test knows
//! which service really owns it (PoC-05).
//!
//! With `Probes`, a list such as `tcp:127.0.0.1:5503 udp-open:[::1]:5503`, the service probes these
//! targets instead of `Target`, each on its own thread. With `ServePort` it answers TCP and UDP on
//! that port, IPv4 and IPv6 (PoC-15).
//!
//! Probes can also impersonate `NetworkService` or leave the network work to the DNS Client, a child
//! program, or BITS; `target` describes them. With `Responders`, a list such as
//! `http:127.0.0.1:5580 dns:127.0.0.1:53`, the service answers downloads and lookups (PoC-16).
//!
//! Started outside the Service Control Manager, it prints usage and exits with code 2.

use std::ffi::c_void;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use poc_log::Logger;
use serde_json::json;
use windows_sys::core::PWSTR;
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SERVICE_WIN32_SHARE_PROCESS,
};

const SERVICE_NAMES: [&str; 6] = [
    "WardenLabA",
    "WardenLabB",
    "WardenLabC",
    "WardenLabD",
    "WardenLabE",
    "WardenLabF",
];
const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;
const NO_ERROR: u32 = 0;
const CONNECT_TIMEOUT: Duration = Duration::from_millis(1500);
const DEFAULT_TARGET: &str = "8.8.4.4:443";
const DEFAULT_INTERVAL_MS: u32 = 1000;
const MIN_INTERVAL_MS: u32 = 100;
const DEFAULT_LOG_DIR: &str = r"C:\poc\out";
/// Wait hint reported to the SCM while starting or stopping.
const PENDING_WAIT_HINT_MS: u32 = 3000;
/// Longest single wait; the loop keeps waiting until a stop arrives.
const STOP_WAIT_SLICE: Duration = Duration::from_hours(1);
const EXIT_USAGE: i32 = 2;

mod delegate;
mod exchange;
mod identity;
mod opener;
mod responder;
mod server;
mod socket;
mod target;
#[cfg(test)]
mod tests;

use opener::Opener;
use responder::Responder;
use target::{parse_list, Probe};

static SERVICE_TYPE: AtomicU32 = AtomicU32::new(SERVICE_WIN32_OWN_PROCESS);

struct ServiceState {
    name: String,
    status_handle: AtomicUsize,
    stop: (Mutex<bool>, Condvar),
}

impl ServiceState {
    fn new(name: String) -> ServiceState {
        ServiceState {
            name,
            status_handle: AtomicUsize::new(0),
            stop: (Mutex::new(false), Condvar::new()),
        }
    }

    fn set_status(&self, state: u32) {
        let running = state == SERVICE_RUNNING;
        let settled = running || state == SERVICE_STOPPED;
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_TYPE.load(Ordering::Relaxed),
            dwCurrentState: state,
            dwControlsAccepted: if running {
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
            } else {
                0
            },
            dwWin32ExitCode: NO_ERROR,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: if settled { 0 } else { PENDING_WAIT_HINT_MS },
        };
        let handle: SERVICE_STATUS_HANDLE =
            self.status_handle.load(Ordering::Acquire) as SERVICE_STATUS_HANDLE;
        // SAFETY: the handle came from RegisterServiceCtrlHandlerExW; `status` is a valid local.
        unsafe { SetServiceStatus(handle, &raw const status) };
    }

    fn request_stop(&self) {
        let (lock, signal) = &self.stop;
        *lock.lock().unwrap_or_else(PoisonError::into_inner) = true;
        signal.notify_all();
    }

    /// Waits up to `timeout`; returns true when a stop was requested.
    fn wait_stop(&self, timeout: Duration) -> bool {
        let (lock, signal) = &self.stop;
        let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let (guard, _timeout) = signal
            .wait_timeout_while(guard, timeout, |stopped| !*stopped)
            .unwrap_or_else(PoisonError::into_inner);
        *guard
    }

    fn wait_until_stopped(&self) {
        while !self.wait_stop(STOP_WAIT_SLICE) {}
    }
}

/// Probe settings from `HKLM\SYSTEM\CurrentControlSet\Services\<name>\Parameters`.
struct ProbeConfig {
    target_text: String,
    interval: Duration,
    log_dir: String,
    keep_endpoints: bool,
    probes: Result<Vec<Probe>, String>,
    serve_port: Option<u16>,
    responders: Result<Vec<Responder>, String>,
}

impl ProbeConfig {
    fn read(service: &str) -> ProbeConfig {
        let key = format!(r"SYSTEM\CurrentControlSet\Services\{service}\Parameters");
        let interval_ms =
            poc_win::registry_dword(&key, "IntervalMs").unwrap_or(DEFAULT_INTERVAL_MS);
        ProbeConfig {
            target_text: poc_win::registry_string(&key, "Target")
                .unwrap_or_else(|| DEFAULT_TARGET.into()),
            interval: Duration::from_millis(u64::from(interval_ms.max(MIN_INTERVAL_MS))),
            log_dir: poc_win::registry_string(&key, "LogDir")
                .unwrap_or_else(|| DEFAULT_LOG_DIR.into()),
            keep_endpoints: poc_win::registry_dword(&key, "Endpoints") == Some(1),
            probes: parse_list(&poc_win::registry_string(&key, "Probes").unwrap_or_default()),
            serve_port: poc_win::registry_dword(&key, "ServePort")
                .and_then(|port| u16::try_from(port).ok()),
            responders: parse_list(
                &poc_win::registry_string(&key, "Responders").unwrap_or_default(),
            ),
        }
    }

    /// True when the service has a probe list or answers others, and not the single `Target`.
    fn has_exchanges(&self) -> bool {
        self.serve_port.is_some()
            || self.probes != Ok(Vec::new())
            || self.responders != Ok(Vec::new())
    }
}

/// The sockets a service keeps open next to its connections.
type KeptSockets = (TcpListener, TcpListener, UdpSocket);

/// Opens the sockets on loopback and logs the local port of each.
fn open_sockets(log: &Logger, service: &str) -> std::io::Result<KeptSockets> {
    let tcp4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let tcp6 = TcpListener::bind((Ipv6Addr::LOCALHOST, 0))?;
    let udp4 = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let ports = [
        ("tcp4", tcp4.local_addr()?.port()),
        ("tcp6", tcp6.local_addr()?.port()),
        ("udp4", udp4.local_addr()?.port()),
    ];
    for (protocol, port) in ports {
        log.event(
            "endpoint",
            "open",
            json!({ "service": service, "protocol": protocol, "local_port": port, "opener": Opener::Worker.name() }),
        );
    }
    Ok((tcp4, tcp6, udp4))
}

/// One connection attempt, logged as a `probe` event. Returns the open connection.
fn probe_once(
    log: &Logger,
    service: &str,
    attempt: u64,
    (target, target_text): (SocketAddr, &str),
    opener: Opener,
) -> Option<TcpStream> {
    let started = Instant::now();
    let result = opener.connect(target, CONNECT_TIMEOUT);
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    match result {
        Ok(stream) => {
            log.event(
                "probe",
                "connected",
                json!({
                    "service": service,
                    "attempt": attempt,
                    "target": target_text,
                    "elapsed_ms": elapsed_ms,
                    "local_port": stream.local_addr().ok().map(|address| address.port()),
                    "opener": opener.name(),
                }),
            );
            Some(stream)
        }
        Err(error) => {
            let code = error.raw_os_error().and_then(|c| u32::try_from(c).ok());
            log.event(
                "probe",
                "failed",
                json!({
                    "service": service,
                    "attempt": attempt,
                    "target": target_text,
                    "elapsed_ms": elapsed_ms,
                    "error": code.map(poc_log::error_value),
                    "kind": format!("{:?}", error.kind()),
                }),
            );
            None
        }
    }
}

/// Probes until the service stops; returns the number of attempts.
fn probe_until_stopped(
    state: &ServiceState,
    log: &Logger,
    config: &ProbeConfig,
    target: SocketAddr,
) -> u64 {
    let openers = if config.keep_endpoints {
        &Opener::ALL[..]
    } else {
        &[Opener::Worker]
    };
    let mut kept = Vec::new();
    for (attempt, opener) in (1..).zip(openers.iter().cycle()) {
        let target = (target, config.target_text.as_str());
        let connection = probe_once(log, &state.name, attempt, target, *opener);
        if config.keep_endpoints {
            // One open connection per opener: the oldest closes when its successor is open.
            kept.extend(connection);
            if kept.len() > openers.len() {
                kept.remove(0);
            }
        }
        if state.wait_stop(config.interval) {
            return attempt;
        }
    }
    0
}

fn start_responders(state: &ServiceState, log: &Arc<Logger>, responders: &[Responder]) {
    for responder in responders {
        let (outcome, details) = match responder::start(log, &state.name, *responder) {
            Ok(address) => ("ok", json!({ "address": address.to_string() })),
            Err(error) => ("error", json!({ "error": error.to_string() })),
        };
        log.event("responder", outcome, details);
    }
}

/// The work of a service with a probe list or a server role.
fn run_exchanges(state: &ServiceState, log: &Arc<Logger>, config: &ProbeConfig) {
    let (outcome, targets) = match &config.probes {
        Ok(targets) => ("ok", targets.as_slice()),
        Err(_) => ("error", &[][..]),
    };
    log.event(
        "service.start",
        outcome,
        json!({
            "service": state.name,
            "probes": targets.len(),
            "error": config.probes.as_ref().err(),
            "serve_port": config.serve_port,
        }),
    );
    if let Some(port) = config.serve_port {
        server::serve(log, &state.name, server::ANY_HOST, port);
    }
    match &config.responders {
        Ok(responders) => start_responders(state, log, responders),
        Err(error) => log.event("responder", "error", json!({ "error": error })),
    }
    exchange::probe_all(state, log, targets, config.interval);
    state.wait_until_stopped();
    log.event("service.stop", "ok", json!({ "service": state.name }));
}

fn probe_loop(state: &ServiceState) {
    let config = ProbeConfig::read(&state.name);
    let log_path = PathBuf::from(&config.log_dir).join(format!("lab-svc-{}.jsonl", state.name));
    let log = Arc::new(Logger::open(Some(&log_path), "lab-svc"));
    if config.has_exchanges() {
        run_exchanges(state, &log, &config);
        return;
    }
    let target: Option<SocketAddr> = config.target_text.parse().ok();
    log.event(
        "service.start",
        if target.is_some() { "ok" } else { "error" },
        json!({
            "service": state.name,
            "target": config.target_text,
            "interval_ms": u64::try_from(config.interval.as_millis()).unwrap_or(u64::MAX),
            "service_type": SERVICE_TYPE.load(Ordering::Relaxed),
        }),
    );
    let Some(target) = target else {
        state.wait_until_stopped();
        return;
    };
    let sockets = config
        .keep_endpoints
        .then(|| open_sockets(&log, &state.name));
    if let Some(Err(error)) = &sockets {
        log.event(
            "endpoint",
            "error",
            json!({ "service": state.name, "error": error.to_string() }),
        );
    }
    let attempts = probe_until_stopped(state, &log, &config, target);
    log.event(
        "service.stop",
        "ok",
        json!({ "service": state.name, "attempts": attempts }),
    );
}

unsafe extern "system" fn control_handler(
    control: u32,
    _event: u32,
    _data: *mut c_void,
    context: *mut c_void,
) -> u32 {
    // SAFETY: `context` is the leaked Arc<ServiceState> registered in service_main; it lives until
    // the process exits.
    let state = unsafe { &*context.cast::<ServiceState>() };
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            state.set_status(SERVICE_STOP_PENDING);
            state.request_stop();
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

unsafe extern "system" fn service_main(arg_count: u32, args: *mut PWSTR) {
    let name = if arg_count > 0 && !args.is_null() {
        // SAFETY: the SCM passes at least one argument, the NUL-terminated service name.
        unsafe { poc_win::from_wide(*args) }
    } else {
        String::from("unknown")
    };
    let state = Arc::new(ServiceState::new(name.clone()));
    // Leaked on purpose: the control handler may run until the process exits.
    let context = Arc::into_raw(Arc::clone(&state)).cast::<c_void>();
    let service_name = poc_win::wide(&name);
    // SAFETY: NUL-terminated name, a valid handler, and a context that outlives the registration.
    let handle = unsafe {
        RegisterServiceCtrlHandlerExW(service_name.as_ptr(), Some(control_handler), context)
    };
    if handle.is_null() {
        return;
    }
    state
        .status_handle
        .store(handle as usize, Ordering::Release);
    state.set_status(SERVICE_START_PENDING);

    let worker_state = Arc::clone(&state);
    let worker = std::thread::spawn(move || probe_loop(&worker_state));
    state.set_status(SERVICE_RUNNING);
    state.wait_until_stopped();
    let _ = worker.join();
    state.set_status(SERVICE_STOPPED);
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("own") => SERVICE_TYPE.store(SERVICE_WIN32_OWN_PROCESS, Ordering::Relaxed),
        Some("shared") => SERVICE_TYPE.store(SERVICE_WIN32_SHARE_PROCESS, Ordering::Relaxed),
        _ => {
            eprintln!("usage: lab-svc.exe own|shared   (started by the Service Control Manager)");
            std::process::exit(EXIT_USAGE);
        }
    }

    let mut names: Vec<Vec<u16>> = SERVICE_NAMES.iter().map(|n| poc_win::wide(n)).collect();
    let mut table: Vec<SERVICE_TABLE_ENTRYW> = names
        .iter_mut()
        .map(|n| SERVICE_TABLE_ENTRYW {
            lpServiceName: n.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        })
        .collect();
    table.push(SERVICE_TABLE_ENTRYW {
        lpServiceName: null_mut(),
        lpServiceProc: None,
    });

    // SAFETY: the table and its names live until the dispatcher returns; the table is NULL-terminated.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        eprintln!(
            "lab-svc: StartServiceCtrlDispatcherW failed: {}",
            poc_log::error_value(poc_win::last_error())
        );
        eprintln!("usage: register with sc.exe; see the source header");
        std::process::exit(EXIT_USAGE);
    }
}
