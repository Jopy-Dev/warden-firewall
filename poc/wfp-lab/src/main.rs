// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! M1 proof-of-concept tool for WFP experiments. Every operation is logged as JSON Lines.
//!
//! ```text
//! wfp-lab setup     [--persistent] [--sublayer-weight N]
//! wfp-lab add       --name N --layer connect4|connect6|accept4|accept6 --action block|permit
//!                   [--hard] [--persistent] [--weight N]
//!                   [--service NAME] [--sid SID] [--app PATH]
//!                   [--remote-ip A.B.C.D[/LEN][,...]] [--remote-port N] [--protocol tcp|udp|N]
//! wfp-lab hold      --seconds N  <add options>    dynamic session: filters vanish when the process ends
//! wfp-lab delete    --name N
//! wfp-lab list
//! wfp-lab sublayers
//! wfp-lab recover                                 deletes every object of the PoC provider
//! wfp-lab token     --pid N
//! wfp-lab events    --seconds N [--keywords N] [--queue N] [--callback-delay-ms N]
//!                                                 receives net events and filter changes
//! wfp-lab etw       --seconds N                   receives TCP/IP trace events
//! wfp-lab load      --target IP:PORT [--rate N] [--seconds N] [--threads N] [--udp]
//!                   [--listen] [--bulk-mb N]      only at a blocked or a loopback target
//! Global: --log PATH (default: $WARDEN_POC_LOG, else wfp-lab.jsonl in the current folder)
//! ```
//! Results are printed to standard output as JSON. Exit code 0 on success, 1 on a failed call,
//! 2 on invalid arguments.

mod engine;
mod etw;
mod events;
mod filter;
mod keys;
mod load;
mod net_event;
mod sid;
mod stats;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use poc_log::Logger;
use serde_json::{json, Value};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT,
};

use engine::{Engine, Failure};
use events::EventOptions;
use filter::FilterSpec;
use load::LoadOptions;

const COMMANDS: &[&str] = &[
    "setup",
    "add",
    "hold",
    "delete",
    "list",
    "sublayers",
    "recover",
    "token",
    "events",
    "etw",
    "load",
];
const FLAGS: &[&str] = &["--persistent", "--hard", "--udp", "--listen"];
const DEFAULT_SUBLAYER_WEIGHT: u16 = 0x8000;
const DEFAULT_HOLD_SECONDS: u64 = 60;
const DEFAULT_MEASURE_SECONDS: u64 = 5;
const DEFAULT_QUEUE: usize = 4096;
const DEFAULT_RATE: u32 = 1000;
const IPV4_BITS: u32 = 32;
const PROTOCOL_TCP: u8 = 6;
const PROTOCOL_UDP: u8 = 17;
/// Win32 `ERROR_INVALID_PARAMETER`, reported for arguments rejected after parsing.
const INVALID_ARGUMENT: Failure = Failure {
    api: "arguments",
    code: 87,
};
const EXIT_FAILED_CALL: i32 = 1;
const EXIT_INVALID_ARGUMENTS: i32 = 2;

struct Args {
    command: String,
    options: HashMap<String, String>,
    flags: Vec<String>,
}

impl Args {
    fn parse() -> Result<Args, String> {
        let mut raw = std::env::args().skip(1);
        let command = raw.next().ok_or("missing command")?;
        let mut options = HashMap::new();
        let mut flags = Vec::new();
        while let Some(arg) = raw.next() {
            if FLAGS.contains(&arg.as_str()) {
                flags.push(arg);
            } else if arg.starts_with("--") {
                let value = raw.next().ok_or(format!("missing value for {arg}"))?;
                options.insert(arg, value);
            } else {
                return Err(format!("unexpected argument {arg}"));
            }
        }
        Ok(Args {
            command,
            options,
            flags,
        })
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.options.get(key).map(String::as_str)
    }

    fn flag(&self, key: &str) -> bool {
        self.flags.iter().any(|f| f == key)
    }

    fn number<T: std::str::FromStr>(&self, key: &str) -> Result<Option<T>, String> {
        self.get(key)
            .map(|v| {
                v.parse::<T>()
                    .map_err(|_| format!("invalid number for {key}: {v}"))
            })
            .transpose()
    }
}

/// One `A.B.C.D[/LEN]` item as (address, mask) in host byte order.
fn parse_address(item: &str) -> Result<(u32, u32), String> {
    let (ip, len) = match item.split_once('/') {
        Some((ip, len)) => (
            ip,
            len.parse::<u32>()
                .map_err(|_| format!("invalid prefix in {item}"))?,
        ),
        None => (item, IPV4_BITS),
    };
    if len > IPV4_BITS {
        return Err(format!("invalid prefix in {item}"));
    }
    let address: Ipv4Addr = ip
        .parse()
        .map_err(|_| format!("invalid IPv4 address {ip}"))?;
    let mask = u32::MAX.checked_shl(IPV4_BITS - len).unwrap_or(0);
    // u32::from gives the host-order value that FWP_V4_ADDR_AND_MASK expects.
    Ok((u32::from(address) & mask, mask))
}

fn parse_protocol(text: Option<&str>) -> Result<Option<u8>, String> {
    match text {
        None => Ok(None),
        Some("tcp") => Ok(Some(PROTOCOL_TCP)),
        Some("udp") => Ok(Some(PROTOCOL_UDP)),
        Some(n) => n
            .parse::<u8>()
            .map(Some)
            .map_err(|_| format!("invalid protocol {n}")),
    }
}

fn filter_spec(args: &Args) -> Result<FilterSpec, String> {
    let layer_text = args.get("--layer").ok_or("--layer is required")?;
    let action = match args.get("--action").ok_or("--action is required")? {
        "block" => FWP_ACTION_BLOCK,
        "permit" => FWP_ACTION_PERMIT,
        other => return Err(format!("unknown action {other}")),
    };
    let remote = match args.get("--remote-ip") {
        Some(list) => list
            .split(',')
            .map(parse_address)
            .collect::<Result<Vec<_>, _>>()?,
        None => Vec::new(),
    };
    Ok(FilterSpec {
        name: args.get("--name").ok_or("--name is required")?.to_owned(),
        layer: keys::layer_from_name(layer_text).ok_or(format!("unknown layer {layer_text}"))?,
        action,
        hard: args.flag("--hard"),
        persistent: args.flag("--persistent"),
        weight: args.number::<u64>("--weight")?,
        service: args.get("--service").map(str::to_owned),
        sid: args.get("--sid").map(str::to_owned),
        app: args.get("--app").map(str::to_owned),
        remote,
        remote_port: args.number::<u16>("--remote-port")?,
        protocol: parse_protocol(args.get("--protocol"))?,
    })
}

/// Runs `body` inside one WFP transaction; aborts on failure.
fn in_transaction(
    engine: &Engine,
    body: impl FnOnce(&Engine) -> Result<Value, Failure>,
) -> Result<Value, Failure> {
    engine.begin()?;
    match body(engine) {
        Ok(value) => {
            engine.commit()?;
            Ok(value)
        }
        Err(failure) => {
            let _ = engine.abort();
            Err(failure)
        }
    }
}

fn hold(args: &Args, log: &Logger) -> Result<Value, Failure> {
    let spec = filter_spec(args).map_err(|_| INVALID_ARGUMENT)?;
    let seconds = args
        .number::<u64>("--seconds")
        .ok()
        .flatten()
        .unwrap_or(DEFAULT_HOLD_SECONDS);
    let engine = Engine::open(true)?;
    let added = in_transaction(&engine, |e| {
        let setup = e.setup(false, DEFAULT_SUBLAYER_WEIGHT)?;
        let filter = e.add_filter(&spec)?;
        Ok(json!({ "setup": setup, "filter": filter }))
    })?;
    log.event(
        "hold.start",
        "ok",
        json!({ "seconds": seconds, "added": added }),
    );
    println!("{}", json!({ "holding": added, "seconds": seconds }));
    std::thread::sleep(Duration::from_secs(seconds));
    log.event("hold.end", "ok", json!({ "seconds": seconds }));
    // The dynamic session closes when `engine` drops; BFE then deletes its objects.
    Ok(json!({ "held_seconds": seconds }))
}

fn event_options(args: &Args) -> Result<EventOptions, String> {
    let delay_ms = args.number::<u64>("--callback-delay-ms")?.unwrap_or(0);
    Ok(EventOptions {
        seconds: args.number("--seconds")?.unwrap_or(DEFAULT_MEASURE_SECONDS),
        keywords: args.number("--keywords")?,
        queue: args.number("--queue")?.unwrap_or(DEFAULT_QUEUE),
        callback_delay: Duration::from_millis(delay_ms),
    })
}

fn load_options(args: &Args) -> Result<LoadOptions, String> {
    Ok(LoadOptions {
        target: args.number("--target")?.ok_or("--target is required")?,
        rate: args.number("--rate")?.unwrap_or(DEFAULT_RATE),
        threads: args.number("--threads")?.unwrap_or(1),
        seconds: args.number("--seconds")?.unwrap_or(DEFAULT_MEASURE_SECONDS),
        udp: args.flag("--udp"),
        listen: args.flag("--listen"),
        bulk_mb: args.number("--bulk-mb")?,
    })
}

/// The commands that measure instead of changing filters.
fn measure(args: &Args, log: &Logger) -> Result<Value, Failure> {
    match args.command.as_str() {
        "events" => events::run(&event_options(args).map_err(|_| INVALID_ARGUMENT)?, log),
        "etw" => {
            let seconds = args.number("--seconds").map_err(|_| INVALID_ARGUMENT)?;
            etw::run(seconds.unwrap_or(DEFAULT_MEASURE_SECONDS), log)
        }
        "load" => load::run(&load_options(args).map_err(|_| INVALID_ARGUMENT)?),
        _ => Err(INVALID_ARGUMENT),
    }
}

fn run(args: &Args, log: &Logger) -> Result<Value, Failure> {
    match args.command.as_str() {
        "setup" => {
            let weight = args
                .number::<u16>("--sublayer-weight")
                .ok()
                .flatten()
                .unwrap_or(DEFAULT_SUBLAYER_WEIGHT);
            in_transaction(&Engine::open(false)?, |e| {
                e.setup(args.flag("--persistent"), weight)
            })
        }
        "add" => {
            let spec = filter_spec(args).map_err(|_| INVALID_ARGUMENT)?;
            in_transaction(&Engine::open(false)?, |e| e.add_filter(&spec))
        }
        "hold" => hold(args, log),
        "delete" => {
            let name = args.get("--name").ok_or(INVALID_ARGUMENT)?.to_owned();
            in_transaction(&Engine::open(false)?, |e| e.delete_filter(&name))
        }
        "list" => Engine::open(false)?.list_filters().map(Value::from),
        "sublayers" => Engine::open(false)?.list_sublayers().map(Value::from),
        "recover" => in_transaction(&Engine::open(false)?, Engine::recover),
        "token" => {
            let pid = args
                .number::<u32>("--pid")
                .ok()
                .flatten()
                .ok_or(INVALID_ARGUMENT)?;
            sid::process_token(pid)
        }
        _ => measure(args, log),
    }
}

/// Checks the options of commands that need more than one of them.
fn validate(args: &Args) -> Result<(), String> {
    match args.command.as_str() {
        "add" | "hold" => filter_spec(args).map(drop),
        "events" => event_options(args).map(drop),
        "load" => load_options(args).map(drop),
        _ => Ok(()),
    }
}

/// Parses and validates the arguments, or exits with code 2.
fn parse_or_exit() -> Args {
    let args = Args::parse().unwrap_or_else(|message| {
        eprintln!("wfp-lab: {message}");
        std::process::exit(EXIT_INVALID_ARGUMENTS);
    });
    if !COMMANDS.contains(&args.command.as_str()) {
        eprintln!("wfp-lab: unknown command {}", args.command);
        std::process::exit(EXIT_INVALID_ARGUMENTS);
    }
    if let Err(message) = validate(&args) {
        eprintln!("wfp-lab: {message}");
        std::process::exit(EXIT_INVALID_ARGUMENTS);
    }
    args
}

fn main() {
    let args = parse_or_exit();
    let log_path = args
        .get("--log")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("WARDEN_POC_LOG").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("wfp-lab.jsonl"));
    let log = Logger::open(Some(&log_path), "wfp-lab");
    let options: HashMap<&str, String> = args
        .options
        .iter()
        .map(|(k, v)| (k.as_str(), poc_log::redact(v)))
        .collect();
    log.event(
        &format!("{}.request", args.command),
        "start",
        json!({ "options": options, "flags": args.flags }),
    );

    let started = Instant::now();
    let duration_ms = || u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    match run(&args, &log) {
        Ok(result) => {
            log.event(
                &args.command,
                "ok",
                json!({ "duration_ms": duration_ms(), "result": result }),
            );
            println!("{result}");
        }
        Err(failure) => {
            log.event(
                &args.command,
                "error",
                json!({ "duration_ms": duration_ms(), "failure": failure.to_json() }),
            );
            eprintln!(
                "wfp-lab: {} failed: {}",
                failure.api,
                poc_log::error_value(failure.code)
            );
            std::process::exit(EXIT_FAILED_CALL);
        }
    }
}
