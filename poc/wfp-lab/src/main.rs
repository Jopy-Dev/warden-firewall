// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! M1 proof-of-concept tool for WFP experiments. Every operation is logged as JSON Lines.
//!
//! ```text
//! wfp-lab setup     [--persistent] [--sublayer-weight N]
//! wfp-lab add       --name N --layer connect4|connect6|accept4|accept6|listen4|listen6
//!                   --action block|permit [--hard] [--persistent] [--weight N]
//!                   [--service NAME] [--sid SID] [--app PATH]
//!                   [--remote-ip ADDRESS[/LEN][,...]] [--remote-port N] [--local-port N]
//!                   [--protocol tcp|udp|N]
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

mod address;
mod args;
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
use std::path::PathBuf;
use std::time::{Duration, Instant};

use poc_log::Logger;
use serde_json::{json, Value};

use args::{
    event_options, filter_spec, load_options, parse_or_exit, Args, DEFAULT_MEASURE_SECONDS,
};
use engine::{Engine, Failure};

const DEFAULT_SUBLAYER_WEIGHT: u16 = 0x8000;
const DEFAULT_HOLD_SECONDS: u64 = 60;
/// Win32 `ERROR_INVALID_PARAMETER`, reported for arguments rejected after parsing.
const INVALID_ARGUMENT: Failure = Failure {
    api: "arguments",
    code: 87,
};
const EXIT_FAILED_CALL: i32 = 1;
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
