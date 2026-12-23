// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! M1 proof-of-concept tool for WFP experiments. Every operation is logged as JSON Lines.
//!
//! ```text
//! wfp-lab setup     [--persistent] [--sublayer-weight N]
//! wfp-lab add       --name N --layer connect4|connect6|accept4|accept6|listen4|listen6
//!                   --action block|permit [--hard] [--persistent | --boot-time] [--weight N]
//!                   [--service NAME] [--sid SID] [--app PATH]
//!                   [--remote-ip ADDRESS[/LEN][,...]] [--remote-port N] [--local-port N]
//!                   [--protocol tcp|udp|N]
//! wfp-lab hold      --seconds N  <add options>    dynamic session: filters vanish when the process ends
//! wfp-lab delete    --name N
//! wfp-lab list      [--boot-time]                 all filters of the PoC provider, or only those
//! wfp-lab sublayers
//! wfp-lab recover   [--state FILE]                deletes every object of the PoC provider; with a
//!                                                 mode file, also tells a running `serve` to stay off
//! wfp-lab others                                  keys of the filters of everyone else
//! wfp-lab sessions                                what one session may do with objects of another
//! wfp-lab crash     --layout fixed-first|dynamic-first|single [--wait-ms N]
//!                                                 waits in an open transaction to be killed
//! wfp-lab lock      [--wait-ms N] [--seconds N]   how long the cleanup after it takes
//! wfp-lab token     --pid N
//! wfp-lab events    --seconds N [--keywords N] [--queue N] [--callback-delay-ms N]
//!                                                 receives net events and filter changes
//! wfp-lab etw       --seconds N                   receives TCP/IP trace events
//! wfp-lab load      --target IP:PORT [--rate N] [--seconds N] [--threads N] [--udp]
//!                   [--listen] [--bulk-mb N]      only at a blocked or a loopback target
//! wfp-lab serve     --policy FILE --state FILE [--arm "WORD..."]
//!                                                 stand-in for an engine, see `serve`
//! wfp-lab watch     --cells FILE [--interval-us N]
//!                                                 order of outcomes per connection, see `watch`
//! Global: --log PATH (default: $WARDEN_POC_LOG, else wfp-lab.jsonl in the current folder)
//! ```
//! Results are printed to standard output as JSON. Exit code 0 on success, 1 on a failed call,
//! 2 on invalid arguments.

mod address;
mod args;
mod engine;
mod etw;
mod events;
mod exchange;
mod filter;
mod keys;
mod load;
mod net_event;
mod policy;
mod serve;
mod sessions;
mod sid;
mod state;
mod stats;
#[cfg(test)]
mod tests;
mod watch;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use poc_log::Logger;
use serde_json::{json, Value};

use args::{
    event_options, filter_spec, load_options, parse_or_exit, serve_options, watch_options, Args,
    DEFAULT_MEASURE_SECONDS,
};
use engine::{Engine, Failure, DEFAULT_SUBLAYER_WEIGHT};
use policy::Mode;
use state::{State, Wish};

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

/// Removes everything of this tool. A mode file is set to Disable first: a running engine restores
/// deleted filters, and it reads the file before it does.
fn recover(state_file: Option<&str>) -> Result<Value, Failure> {
    if let Some(path) = state_file.map(Path::new) {
        let profile = State::load(path).map_or_else(|_| String::new(), |state| state.done.profile);
        State::settled(Wish::new(Mode::Disable, &profile, None))
            .store(path)
            .map_err(|error| load::failure("store the mode file", &error))?;
    }
    in_transaction(&Engine::open(false)?, Engine::recover)
}

/// How long to wait for the transaction lock; 0 is the default of Windows.
fn wait_ms(args: &Args) -> Result<u32, Failure> {
    let wait_ms = args.number("--wait-ms").map_err(|_| INVALID_ARGUMENT)?;
    Ok(wait_ms.unwrap_or_default())
}

/// The commands that show how Windows treats sessions and the filters of others.
fn examine(args: &Args) -> Result<Value, Failure> {
    match args.command.as_str() {
        "sessions" => sessions::run(),
        "crash" => {
            let layout = args.get("--layout").and_then(sessions::Layout::parse);
            sessions::crash(layout.ok_or(INVALID_ARGUMENT)?, wait_ms(args)?)
        }
        "lock" => {
            let seconds = args.number("--seconds").map_err(|_| INVALID_ARGUMENT)?;
            sessions::lock(wait_ms(args)?, seconds.unwrap_or(DEFAULT_MEASURE_SECONDS))
        }
        "others" => Engine::open(false)?.other_filters().map(Value::from),
        _ => Err(INVALID_ARGUMENT),
    }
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
        "watch" => watch::run(&watch_options(args).map_err(|_| INVALID_ARGUMENT)?),
        "serve" => serve::run(serve_options(args).map_err(|_| INVALID_ARGUMENT)?, log),
        _ => examine(args),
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
        "list" => Engine::open(false)?
            .list_filters(args.flag("--boot-time"))
            .map(Value::from),
        "sublayers" => Engine::open(false)?.list_sublayers().map(Value::from),
        "recover" => recover(args.get("--state")),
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
