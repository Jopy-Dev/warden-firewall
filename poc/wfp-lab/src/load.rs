// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Connection load for event measurements.
//!
//! Aim it only at a target that a local block filter covers, or at a loopback address with
//! `--listen`: then no packet leaves the machine.

use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::engine::Failure;
use crate::stats::{system_busy_ms, Usage};

const CONNECT_TIMEOUT: Duration = Duration::from_millis(500);
const CHUNK_BYTES: usize = 64 * 1024;
const CHUNKS_PER_MB: u64 = 16;
/// Win32 `ERROR_GEN_FAILURE`, for I/O errors that carry no system code.
const ERROR_GEN_FAILURE: u32 = 31;

pub struct LoadOptions {
    pub target: SocketAddr,
    /// Attempts per second and duration of the connection load.
    pub rate: u32,
    pub seconds: u64,
    /// Threads that share the rate; one blocked TCP attempt takes about 5 ms (PoC-06).
    pub threads: u32,
    /// One UDP datagram from a new socket per attempt instead of a TCP connection.
    pub udp: bool,
    /// Accept the connections or datagrams in this process.
    pub listen: bool,
    /// Send this many megabytes over one TCP connection instead of the connection load.
    pub bulk_mb: Option<u64>,
}

/// Attempts by outcome name.
type Outcomes = BTreeMap<String, u64>;

pub fn failure(api: &'static str, error: &std::io::Error) -> Failure {
    let code = error.raw_os_error().map(i32::cast_unsigned);
    Failure {
        api,
        code: code.unwrap_or(ERROR_GEN_FAILURE),
    }
}

/// Reads until the peer closes; the content is discarded.
fn discard(mut stream: TcpStream) {
    let mut buffer = vec![0u8; CHUNK_BYTES];
    while matches!(stream.read(&mut buffer), Ok(read) if read > 0) {}
}

/// Receives the load on a background thread that lives until the process exits.
fn listen(options: &LoadOptions) -> Result<(), Failure> {
    if options.udp {
        let socket = UdpSocket::bind(options.target).map_err(|e| failure("bind", &e))?;
        std::thread::spawn(move || {
            let mut buffer = [0u8; 16];
            while socket.recv(&mut buffer).is_ok() {}
        });
    } else {
        let listener = TcpListener::bind(options.target).map_err(|e| failure("bind", &e))?;
        std::thread::spawn(move || listener.incoming().flatten().for_each(discard));
    }
    Ok(())
}

fn attempt(options: &LoadOptions) -> std::io::Result<()> {
    if options.udp {
        // A new local port each time, so that WFP authorizes every datagram as a new flow.
        UdpSocket::bind("0.0.0.0:0")?
            .send_to(b"x", options.target)
            .map(drop)
    } else {
        TcpStream::connect_timeout(&options.target, CONNECT_TIMEOUT).map(drop)
    }
}

pub fn outcome_name(result: &std::io::Result<()>) -> String {
    match result {
        Ok(()) => String::from("ok"),
        Err(error) if error.kind() == ErrorKind::TimedOut => String::from("timeout"),
        Err(error) => match error.raw_os_error().map(i32::cast_unsigned) {
            Some(code) => format!("{} {code}", poc_log::error_name(code)),
            None => format!("{:?}", error.kind()),
        },
    }
}

/// Makes attempts at a steady rate; returns how many had each outcome.
fn steady_load(options: &LoadOptions, start: Instant, interval: Duration) -> Outcomes {
    let mut outcomes = Outcomes::new();
    let end = start + Duration::from_secs(options.seconds);
    let mut due = start;
    while due < end && Instant::now() < end {
        if let Some(wait) = due.checked_duration_since(Instant::now()) {
            std::thread::sleep(wait);
        }
        *outcomes.entry(outcome_name(&attempt(options))).or_default() += 1;
        due += interval;
    }
    outcomes
}

/// Splits the rate over the threads and adds up their outcomes.
fn connection_load(options: &LoadOptions) -> Outcomes {
    let threads = options.threads.max(1);
    let interval = Duration::from_secs(1) * threads / options.rate.max(1);
    let start = Instant::now();
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..threads)
            .map(|index| {
                let offset = interval * index / threads;
                scope.spawn(move || steady_load(options, start + offset, interval))
            })
            .collect();
        let mut total = Outcomes::new();
        for (name, count) in workers
            .into_iter()
            .flat_map(|w| w.join().unwrap_or_default())
        {
            *total.entry(name).or_default() += count;
        }
        total
    })
}

fn bulk_load(target: SocketAddr, megabytes: u64) -> std::io::Result<()> {
    let mut stream = TcpStream::connect_timeout(&target, CONNECT_TIMEOUT)?;
    let chunk = vec![0u8; CHUNK_BYTES];
    for _ in 0..megabytes * CHUNKS_PER_MB {
        stream.write_all(&chunk)?;
    }
    Ok(())
}

/// Generates the load and reports attempts, outcomes, and the CPU time of the whole system.
pub fn run(options: &LoadOptions) -> Result<Value, Failure> {
    if options.listen {
        listen(options)?;
    }
    let (usage, busy, started) = (Usage::now()?, system_busy_ms(), Instant::now());
    let outcomes = match options.bulk_mb {
        Some(megabytes) => {
            let result = bulk_load(options.target, megabytes);
            Outcomes::from([(outcome_name(&result), 1)])
        }
        None => connection_load(options),
    };
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(json!({
        "target": options.target.to_string(),
        "protocol": if options.udp { "udp" } else { "tcp" },
        "requested_rate": options.rate,
        "threads": options.threads,
        "bulk_mb": options.bulk_mb,
        "attempts": outcomes.values().sum::<u64>(),
        "outcomes": outcomes,
        "elapsed_ms": elapsed_ms,
        "system_cpu_ms": system_busy_ms().saturating_sub(busy),
        "usage": Usage::now()?.since(usage),
    }))
}
