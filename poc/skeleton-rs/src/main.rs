// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! M1 proof of concept: the smallest useful engine and window of a firewall, in Rust.
//!
//! `skeleton-cpp` does the same work with the same Windows calls, so the difference between the two
//! is what the language costs. Neither changes any firewall state.
//!
//! ```text
//! skeleton-rs engine --seconds N --log FILE                                        (needs SYSTEM or admin)
//! skeleton-rs ui --view tray|apps|connections|closed --seconds N --log FILE
//! ```
//!
//! The log holds one line when the program is ready and one with counters at the end, so that a
//! test can check that both programs did the same work. Exit codes: 0 done, 1 a Windows call
//! failed, 2 invalid arguments.

#![windows_subsystem = "windows"]

mod controls;
mod engine;
mod history;
mod queue;
mod report;
mod rows;
mod services;
#[cfg(test)]
mod tests;
mod ui;

use report::Report;
use ui::View;

const DEFAULT_SECONDS: u64 = 10;
const EXIT_FAILED_CALL: i32 = 1;
const EXIT_INVALID_ARGUMENTS: i32 = 2;

fn option<'a>(args: &'a [String], key: &str) -> Option<&'a str> {
    let position = args.iter().position(|arg| arg == key)?;
    args.get(position + 1).map(String::as_str)
}

fn seconds(args: &[String]) -> Option<u64> {
    option(args, "--seconds").map_or(Some(DEFAULT_SECONDS), |text| text.parse().ok())
}

/// Runs the chosen mode; `None` means that the arguments are invalid.
fn run(args: &[String]) -> Option<Result<(), u32>> {
    let seconds = seconds(args)?;
    let mut report = Report::open(option(args, "--log"));
    match args.first()?.as_str() {
        "engine" => Some(engine::run(seconds, &mut report)),
        "ui" => {
            let view = View::from_name(option(args, "--view")?)?;
            Some(ui::run(view, seconds, &mut report))
        }
        _ => None,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Some(Ok(())) => {}
        Some(Err(code)) => {
            Report::open(option(&args, "--log")).line("error", &[("code", u64::from(code))]);
            std::process::exit(EXIT_FAILED_CALL);
        }
        None => std::process::exit(EXIT_INVALID_ARGUMENTS),
    }
}
