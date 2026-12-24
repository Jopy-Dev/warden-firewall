// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! M1 proof-of-concept tool for WFP experiments. Every operation is logged as JSON Lines.
//!
//! ```text
//! wfp-lab setup     [--persistent] [--sublayer-weight N]
//! wfp-lab add       --name N --layer connect4|connect6|accept4|accept6|listen4|listen6
//!                   --action block|permit [--hard] [--persistent | --boot-time] [--weight N]
//!                   [--service NAME] [--sid SID|user] [--app PATH] [--package SID]
//!                   [--remote-ip ADDRESS[/LEN][,...]] [--remote-port N] [--local-port N]
//!                   [--protocol tcp|udp|N]
//!                                                 `--sid user` is the account that runs this tool;
//!                                                 `--layer connect4,connect6` adds one for each
//! wfp-lab hold      --seconds N [--owner-pid N] <add options>
//!                                                 dynamic session: filters vanish when the process
//!                                                 ends, at the latest with the owner process
//! wfp-lab delete    --name N
//! wfp-lab list      [--boot-time]                 all filters of the PoC provider, or only those
//! wfp-lab sublayers
//! wfp-lab recover   [--state FILE]                deletes every object of the PoC provider; with a
//!                                                 mode file, also tells a running `serve` to stay off
//! wfp-lab others                                  keys of the filters of everyone else
//! wfp-lab products                                number of filters of each product
//! wfp-lab conditions [--layer NAME]               conditions that Windows offers at a layer
//! wfp-lab renew     [--filters N] [--rounds N] [--persistent]
//!                                                 time to exchange many filters for as many others
//! wfp-lab sessions                                what one session may do with objects of another
//! wfp-lab crash     --layout fixed-first|dynamic-first|single [--wait-ms N]
//!                                                 waits in an open transaction to be killed
//! wfp-lab lock      [--wait-ms N] [--seconds N]   how long the cleanup after it takes
//! wfp-lab token     --pid N
//! wfp-lab events    --seconds N [--own [--program NAME]] [--keywords N] [--queue N]
//!                   [--callback-delay-ms N]       receives net events and filter changes; `--own`
//!                                                 describes only those of this tool's filters and
//!                                                 of one test program
//! wfp-lab etw       --seconds N                   receives TCP/IP trace events
//! wfp-lab load      --target IP:PORT [--rate N] [--seconds N] [--threads N] [--udp]
//!                   [--listen] [--bulk-mb N]      only at a blocked or a loopback target
//! wfp-lab serve     --policy FILE --state FILE [--arm "WORD..."]
//!                                                 stand-in for an engine, see `serve`
//! wfp-lab watch     --cells FILE [--interval-us N]
//!                                                 order of outcomes per connection, see `watch`
//! Global: --log PATH (default: $WARDEN_POC_LOG, else wfp-lab.jsonl in the current folder)
//! ```
//! Accounts of persons appear in no output, only that it was one. Results are printed to standard
//! output as JSON. Exit code 0 on success, 1 on a failed call,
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
mod renew;
mod serve;
mod sessions;
mod sid;
mod state;
mod stats;
mod survey;
#[cfg(test)]
mod tests;
mod watch;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use poc_log::Logger;
use serde_json::{json, Value};
use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{
    OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE,
};

use args::{
    event_options, filter_specs, layer, load_options, parse_or_exit, renew_options, serve_options,
    watch_options, Args, DEFAULT_MEASURE_SECONDS,
};
use engine::{Engine, Failure, DEFAULT_SUBLAYER_WEIGHT};
use filter::FilterSpec;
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

/// Waits until a process ends, at most for `time`; returns whether it ended.
fn wait_for_process(pid: u32, time: Duration) -> Result<bool, Failure> {
    let milliseconds = u32::try_from(time.as_millis()).unwrap_or(u32::MAX - 1);
    // SAFETY: a plain handle-returning call; the handle is checked, used here, and closed once.
    unsafe {
        let process = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if process.is_null() {
            return Err(Failure {
                api: "OpenProcess",
                code: poc_win::last_error(),
            });
        }
        let ended = WaitForSingleObject(process, milliseconds) == WAIT_OBJECT_0;
        CloseHandle(process);
        Ok(ended)
    }
}

fn add_all(engine: &Engine, specs: &[FilterSpec]) -> Result<Vec<Value>, Failure> {
    specs.iter().map(|spec| engine.add_filter(spec)).collect()
}

fn hold(args: &Args, log: &Logger) -> Result<Value, Failure> {
    let specs = filter_specs(args).map_err(|_| INVALID_ARGUMENT)?;
    let seconds = args
        .number::<u64>("--seconds")
        .ok()
        .flatten()
        .unwrap_or(DEFAULT_HOLD_SECONDS);
    let engine = Engine::open(true)?;
    let added = in_transaction(&engine, |e| {
        let setup = e.setup(false, DEFAULT_SUBLAYER_WEIGHT)?;
        let filters = add_all(e, &specs)?;
        Ok(json!({ "setup": setup, "filters": filters }))
    })?;
    log.event(
        "hold.start",
        "ok",
        json!({ "seconds": seconds, "added": added }),
    );
    println!("{}", json!({ "holding": added, "seconds": seconds }));
    let time = Duration::from_secs(seconds);
    let owner = args.number::<u32>("--owner-pid").ok().flatten();
    let owner_ended = if let Some(pid) = owner {
        wait_for_process(pid, time)?
    } else {
        std::thread::sleep(time);
        false
    };
    log.event(
        "hold.end",
        "ok",
        json!({ "seconds": seconds, "owner_ended": owner_ended }),
    );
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
        "products" => survey::products(&Engine::open(false)?),
        "conditions" => {
            let key = layer(args).map_err(|_| INVALID_ARGUMENT)?;
            survey::conditions(&Engine::open(false)?, &key)
        }
        "renew" => renew::run(&renew_options(args).map_err(|_| INVALID_ARGUMENT)?),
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
            let specs = filter_specs(args).map_err(|_| INVALID_ARGUMENT)?;
            in_transaction(&Engine::open(false)?, |e| {
                let mut added = add_all(e, &specs)?;
                // One filter is reported by itself, several as a list.
                Ok(if added.len() == 1 {
                    added.remove(0)
                } else {
                    Value::from(added)
                })
            })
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
