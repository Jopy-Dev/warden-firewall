// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Opens a connection again and again, and reports what became of each attempt.

use std::fs::File;
use std::io::Write;
use std::net::TcpStream;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::{identity, Failure, Plan};

const TIMEOUT: Duration = Duration::from_millis(1500);

/// Standard output, or a file for a program that has none.
struct Report {
    file: Option<File>,
}

impl Report {
    fn new(plan: &Plan) -> Report {
        let file = plan.log.as_ref().and_then(|path| File::create(path).ok());
        Report { file }
    }

    fn line(&mut self, value: &Value) {
        match &mut self.file {
            Some(file) => {
                let _ = writeln!(file, "{value}");
            }
            None => println!("{value}"),
        }
    }
}

pub fn run(plan: &Plan) -> Result<(), Failure> {
    let mut report = Report::new(plan);
    report.line(&identity::describe()?);
    let (mut connected, mut failed) = (0u32, 0u32);
    let deadline = Instant::now() + plan.time;
    while Instant::now() < deadline {
        let started = poc_win::utc_timestamp();
        let clock = Instant::now();
        let result = TcpStream::connect_timeout(&plan.target, TIMEOUT);
        let elapsed = clock.elapsed();
        let (outcome, code) = match &result {
            Ok(_) => ("connected", None),
            Err(error) => ("failed", error.raw_os_error()),
        };
        if result.is_ok() {
            connected += 1;
        } else {
            failed += 1;
        }
        report.line(&json!({
            "event": "probe",
            "started": started,
            "ts": poc_win::utc_timestamp(),
            "outcome": outcome,
            "code": code,
            "elapsed_ms": elapsed.as_millis(),
        }));
        std::thread::sleep(plan.interval.saturating_sub(elapsed));
    }
    report.line(&json!({ "event": "end", "connected": connected, "failed": failed }));
    Ok(())
}
