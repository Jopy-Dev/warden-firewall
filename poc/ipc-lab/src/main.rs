// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! M1 proof of concept (PoC-14): can a program without administrator rights change the policy
//! through the pipe of the engine, or disturb the engine with its messages?
//!
//! ```text
//! ipc-lab serve    --layers all|reject-remote|access-list|caller-check|none --log <file>
//!                  [--messages-per-second <n>]
//! ipc-lab run-as   --account <name> [--program <path>] -- <arguments>
//! ipc-lab handover
//!
//! ipc-lab identity | anonymous
//! ipc-lab questions | changes | levels | bad-messages | status  --pipe status|control [--host <name>]
//! ipc-lab fuzz      --pipe <pipe> --count <n>
//! ipc-lab poll      --pipe <pipe> --seconds <n>
//! ipc-lab hold | flood | send-only  --pipe <pipe> --seconds <n> --threads <n>
//! ipc-lab add-instance --pipe <pipe> --instances <n>
//! ipc-lab impostor  --pipe <pipe> --seconds <n>
//! ```
//!
//! `serve` runs until its process is ended. `run-as` starts any of the clients as another caller
//! (`account`), and `handover` starts its own. The clients print JSON lines. The accounts of
//! `run-as` exist only in the sandbox; see `poc/env/sandbox/Poc14-IpcHardening.ps1`.

mod account;
mod caller;
mod cases;
mod channel;
mod client;
mod desk;
mod engine;
mod handle;
mod handover;
mod load;
mod pace;
mod pipe;
mod protocol;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::path::PathBuf;
use std::str::FromStr;

use poc_log::Logger;
use serde_json::json;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Security::{ImpersonateAnonymousToken, RevertToSelf};
use windows_sys::Win32::System::Threading::GetCurrentThread;

use account::{Account, Child};
use client::Route;
use protocol::{Command, Mode};

const EXIT_FAILED: i32 = 1;
const EXIT_USAGE: i32 = 2;
const DEFAULT_SECONDS: u64 = 3;
const DEFAULT_THREADS: u64 = 8;
const DEFAULT_FUZZ: u64 = 1000;
const DEFAULT_INSTANCES: u32 = 8;

/// The options of the command line. Everything after `--` belongs to the program of `run-as`.
struct Options {
    values: HashMap<String, String>,
    rest: Vec<String>,
}

impl Options {
    fn parse(mut raw: impl Iterator<Item = String>) -> Result<Options, String> {
        let mut values = HashMap::new();
        while let Some(name) = raw.next() {
            if name == "--" {
                break;
            }
            let value = raw.next().ok_or(format!("missing value for {name}"))?;
            values.insert(name, value);
        }
        Ok(Options {
            values,
            rest: raw.collect(),
        })
    }

    fn text(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }

    fn value<T: FromStr>(&self, name: &str, default: T) -> Result<T, String> {
        self.text(name).map_or(Ok(default), |text| {
            text.parse()
                .map_err(|_| format!("invalid value for {name}: {text}"))
        })
    }

    fn required<T: FromStr>(&self, name: &str) -> Result<T, String> {
        let text = self.text(name).ok_or(format!("missing {name}"))?;
        text.parse()
            .map_err(|_| format!("invalid value for {name}: {text}"))
    }

    fn route(&self) -> Result<Route, String> {
        let pipe = self.text("--pipe").unwrap_or("control");
        let mut route = Route::new(self.text("--host").unwrap_or("."), pipe)?;
        route.trust_anyone = self.value("--trust-anyone", false)?;
        Ok(route)
    }
}

fn program() -> PathBuf {
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("ipc-lab.exe"))
}

fn run_as(options: &Options) -> Result<i32, String> {
    let account: Account = options.required("--account")?;
    let program = options
        .text("--program")
        .map_or_else(program, PathBuf::from);
    let child = Child::start(account, &program, &options.rest)
        .map_err(|code| format!("starting as {account:?} failed: {code}"))?;
    let (output, code) = child.finish();
    print!("{output}");
    Ok(code.cast_signed())
}

fn serve(options: &Options) -> Result<(), String> {
    let layers = options.required("--layers")?;
    let path: PathBuf = options.required("--log")?;
    let speed = options.value("--messages-per-second", 0)?;
    engine::run(layers, speed, Logger::open(Some(&path), "ipc-lab"))
        .map_err(|code| format!("the engine cannot open its pipes: {code}"))
}

/// Who this process is, so that the test knows that the caller is what it is meant to be.
fn show_identity() -> Result<(), String> {
    let caller = caller::Caller::of_self().map_err(|code| format!("reading the token: {code}"))?;
    println!("{}", json!(caller));
    Ok(())
}

fn as_anonymous(route: &Route) -> Result<(), String> {
    // SAFETY: a pseudo handle; the thread returns to its own account below.
    if unsafe { ImpersonateAnonymousToken(GetCurrentThread() as HANDLE) } == 0 {
        return Err(format!("no anonymous token: {}", poc_win::last_error()));
    }
    let outcome = route.ask(&protocol::message(1, &Command::ResetPresets {}));
    // SAFETY: a plain call on the calling thread.
    unsafe { RevertToSelf() };
    println!(
        "{}",
        json!({ "case": "anonymous", "outcome": outcome.text() })
    );
    Ok(())
}

/// A question on the status pipe, a harmless change on the control pipe.
fn poll(options: &Options) -> Result<(), String> {
    let route = options.route()?;
    let command = if options.text("--pipe") == Some("status") {
        Command::Status {}
    } else {
        Command::SetMode {
            mode: Mode::Enable,
            minutes: None,
        }
    };
    load::poll(
        &route,
        options.value("--seconds", DEFAULT_SECONDS)?,
        &command,
    );
    Ok(())
}

/// The clients that keep the engine busy.
fn press(command: &str, options: &Options) -> Result<(), String> {
    let route = options.route()?;
    let seconds = options.value("--seconds", DEFAULT_SECONDS)?;
    let threads = options.value("--threads", DEFAULT_THREADS)?;
    match command {
        "hold" => load::hold(&route, seconds, threads),
        "flood" => load::flood(&route, seconds, threads),
        _ => load::send_only(&route, seconds, threads),
    }
    Ok(())
}

fn hand_over(command: &str, options: &Options) -> Result<(), String> {
    match command {
        "window" => handover::window(),
        "elevated-window" => handover::elevated_window(&options.route()?),
        "give" => handover::give(
            &options.route()?,
            options.required("--pid")?,
            options.text("--tracking") == Some("dynamic"),
        ),
        "take" => handover::take(options.required("--pid")?, options.required("--handle")?),
        _ => {
            let result = handover::compare(&program())
                .map_err(|code| format!("starting the programs failed: {code}"))?;
            println!("{result}");
        }
    }
    Ok(())
}

/// The clients that send single messages.
fn ask(command: &str, options: &Options) -> Result<(), String> {
    let route = options.route()?;
    match command {
        "questions" => client::ask_each(&route, &protocol::questions()),
        "changes" => client::ask_each(&route, &protocol::changes()),
        "levels" => client::try_levels(&route),
        "bad-messages" => client::send_bad(&route),
        "status" => client::status(&route),
        "anonymous" => as_anonymous(&route)?,
        _ => return interfere(command, &route, options),
    }
    Ok(())
}

/// The clients that send many messages or use the name of a pipe for themselves.
fn interfere(command: &str, route: &Route, options: &Options) -> Result<(), String> {
    match command {
        "fuzz" => load::fuzz(route, options.value("--count", DEFAULT_FUZZ)?),
        "add-instance" => {
            load::add_instance(route, options.value("--instances", DEFAULT_INSTANCES)?);
        }
        "impostor" => load::impostor(route, options.value("--seconds", DEFAULT_SECONDS)?),
        other => return Err(format!("unknown command {other}")),
    }
    Ok(())
}

fn run() -> Result<i32, String> {
    let mut raw = std::env::args().skip(1);
    let command = raw.next().ok_or("missing command")?;
    let options = Options::parse(raw)?;
    match command.as_str() {
        "serve" => serve(&options)?,
        "run-as" => return run_as(&options),
        "identity" => show_identity()?,
        "poll" => poll(&options)?,
        "hold" | "flood" | "send-only" => press(&command, &options)?,
        "handover" | "window" | "elevated-window" | "give" | "take" => {
            hand_over(&command, &options)?;
        }
        other => ask(other, &options)?,
    }
    Ok(0)
}

fn main() {
    match run() {
        Ok(code) => std::process::exit(code),
        Err(message) => {
            eprintln!("ipc-lab: {message}");
            let usage = message.starts_with("missing") || message.starts_with("unknown");
            std::process::exit(if usage { EXIT_USAGE } else { EXIT_FAILED });
        }
    }
}
