// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! M1 proof of concept: a program with a known identity that connects to one target again and again,
//! so that a test sees which filter stops it.
//!
//! ```text
//! app-lab probe   --target IP:PORT --seconds N [--interval-ms N] [--log FILE]
//! app-lab contain --name NAME --target IP:PORT --seconds N [--interval-ms N]
//! app-lab clean   --name NAME
//! ```
//! `probe` first says who it is (a line "identity"), then reports every attempt and a total.
//! `contain` creates an `AppContainer` for the current user, starts a copy of this program in it with
//! the right to reach the internet, passes its output on, and deletes the container. `clean` deletes
//! a container that was left behind. Every line is a JSON object. The program sends no data: it only
//! opens a connection and closes it.
//!
//! Exit codes: 0 done, 1 a Windows call failed, 2 invalid arguments.

mod container;
mod identity;
mod probe;
#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use serde_json::json;

const EXIT_FAILED_CALL: i32 = 1;
const EXIT_INVALID_ARGUMENTS: i32 = 2;
const DEFAULT_INTERVAL_MS: u64 = 500;
/// A forgotten test ends by itself.
const MOST_SECONDS: u64 = 300;

/// A failed call: its name, and the Win32 error or `HRESULT` that it returned.
#[derive(Debug)]
pub struct Failure {
    pub api: &'static str,
    pub code: u32,
}

impl Failure {
    /// For calls that keep their error code in the thread.
    #[must_use]
    pub fn last(api: &'static str) -> Failure {
        Failure {
            api,
            code: poc_win::last_error(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub target: SocketAddr,
    pub time: Duration,
    pub interval: Duration,
    pub log: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Probe(Plan),
    Contain { name: String, plan: Plan },
    Clean { name: String },
}

fn option<'a>(words: &'a [String], key: &str) -> Option<&'a str> {
    let at = words.iter().position(|word| word == key)?;
    words.get(at + 1).map(String::as_str)
}

/// Names of containers are part of a path and a registry key, so only simple ones are taken.
fn name(words: &[String]) -> Option<String> {
    let name = option(words, "--name")?;
    let simple = name
        .chars()
        .all(|letter| letter.is_ascii_alphanumeric() || letter == '.');
    (simple && (1..=50).contains(&name.len())).then(|| name.to_owned())
}

fn plan(words: &[String]) -> Option<Plan> {
    let seconds: u64 = option(words, "--seconds")?.parse().ok()?;
    let interval = match option(words, "--interval-ms") {
        Some(text) => text.parse().ok()?,
        None => DEFAULT_INTERVAL_MS,
    };
    (1..=MOST_SECONDS).contains(&seconds).then_some(Plan {
        target: option(words, "--target")?.parse().ok()?,
        time: Duration::from_secs(seconds),
        interval: Duration::from_millis(interval),
        log: option(words, "--log").map(PathBuf::from),
    })
}

pub fn parse(words: &[String]) -> Option<Command> {
    match words.first()?.as_str() {
        "probe" => plan(words).map(Command::Probe),
        "contain" => Some(Command::Contain {
            name: name(words)?,
            plan: plan(words)?,
        }),
        "clean" => name(words).map(|name| Command::Clean { name }),
        _ => None,
    }
}

fn main() {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = parse(&words) else {
        eprintln!("app-lab: invalid arguments, see the head of main.rs");
        std::process::exit(EXIT_INVALID_ARGUMENTS);
    };
    let result = match command {
        Command::Probe(plan) => probe::run(&plan),
        Command::Contain { name, plan } => container::run(&name, &plan),
        Command::Clean { name } => container::delete(&name),
    };
    if let Err(failure) = result {
        let code = format!("{:#010x}", failure.code);
        println!(
            "{}",
            json!({ "event": "error", "api": failure.api, "code": code })
        );
        std::process::exit(EXIT_FAILED_CALL);
    }
}
