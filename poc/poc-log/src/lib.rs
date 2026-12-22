// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Structured JSON Lines logging for the proof-of-concept tools.
//!
//! One event per line:
//! `{"ts","seq","run_id","pid","component","event","outcome","details"}`.
//! `ts` is UTC with milliseconds. `run_id` comes from `WARDEN_POC_RUN_ID` so that every tool of one
//! test run shares it. Text passed through [`redact`] has the user profile path replaced by
//! `%USERPROFILE%`. No credentials or packet contents are ever logged.

mod fwp_errors;

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Map, Value};

use fwp_errors::FWP_ERRORS;

pub use poc_win::utc_timestamp;

/// Win32 and Winsock codes the tools report; WFP codes are in [`FWP_ERRORS`].
const WIN32_ERRORS: &[(u32, &str)] = &[
    (0, "ERROR_SUCCESS"),
    (2, "ERROR_FILE_NOT_FOUND"),
    (5, "ERROR_ACCESS_DENIED"),
    (6, "ERROR_INVALID_HANDLE"),
    (87, "ERROR_INVALID_PARAMETER"),
    (122, "ERROR_INSUFFICIENT_BUFFER"),
    (1056, "ERROR_SERVICE_ALREADY_RUNNING"),
    (1060, "ERROR_SERVICE_DOES_NOT_EXIST"),
    (1062, "ERROR_SERVICE_NOT_ACTIVE"),
    (1063, "ERROR_FAILED_SERVICE_CONTROLLER_CONNECT"),
    (1225, "ERROR_CONNECTION_REFUSED"),
    (1332, "ERROR_NONE_MAPPED"),
    (10013, "WSAEACCES"),
    (10051, "WSAENETUNREACH"),
    (10053, "WSAECONNABORTED"),
    (10054, "WSAECONNRESET"),
    (10060, "WSAETIMEDOUT"),
    (10061, "WSAECONNREFUSED"),
    (10065, "WSAEHOSTUNREACH"),
];

fn lookup(table: &[(u32, &'static str)], code: u32) -> Option<&'static str> {
    table
        .iter()
        .find(|(known, _)| *known == code)
        .map(|(_, name)| *name)
}

/// Readable name of a Win32, Winsock, or WFP error code; `UNKNOWN` when the code is not listed.
#[must_use]
pub fn error_name(code: u32) -> &'static str {
    lookup(FWP_ERRORS, code)
        .or_else(|| lookup(WIN32_ERRORS, code))
        .unwrap_or("UNKNOWN")
}

/// `{"code": <u32>, "hex": "0x...", "name": "..."}` for a log record.
#[must_use]
pub fn error_value(code: u32) -> Value {
    json!({ "code": code, "hex": format!("{code:#010x}"), "name": error_name(code) })
}

/// Replaces the user profile path (case-insensitive) with `%USERPROFILE%`.
#[must_use]
pub fn redact(text: &str) -> String {
    let Ok(profile) = std::env::var("USERPROFILE") else {
        return text.to_owned();
    };
    // Lower-casing keeps byte offsets only for ASCII; Windows profile paths are ASCII in practice.
    if profile.len() < 4 || !text.is_ascii() || !profile.is_ascii() {
        return text.to_owned();
    }
    match text
        .to_ascii_lowercase()
        .find(&profile.to_ascii_lowercase())
    {
        Some(start) => format!(
            "{}%USERPROFILE%{}",
            &text[..start],
            &text[start + profile.len()..]
        ),
        None => text.to_owned(),
    }
}

fn default_run_id(pid: u32) -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        });
    format!("{pid}-{millis}")
}

struct Sink {
    file: Option<File>,
    seq: u64,
}

/// Appends events to a JSON Lines file. Logging failures never stop the tool: when the file
/// cannot be opened, events go to standard error instead.
pub struct Logger {
    component: String,
    run_id: String,
    pid: u32,
    sink: Mutex<Sink>,
}

impl Logger {
    /// Opens (appends to) the log at `path`; `None` or an unopenable path logs to standard error.
    #[must_use]
    pub fn open(path: Option<&Path>, component: &str) -> Logger {
        let file = path.and_then(|p| {
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            OpenOptions::new().create(true).append(true).open(p).ok()
        });
        let pid = std::process::id();
        let run_id = std::env::var("WARDEN_POC_RUN_ID").unwrap_or_else(|_| default_run_id(pid));
        Logger {
            component: component.to_owned(),
            run_id,
            pid,
            sink: Mutex::new(Sink { file, seq: 0 }),
        }
    }

    /// Writes one event. `details` should be a JSON object.
    pub fn event(&self, event: &str, outcome: &str, details: Value) {
        let mut sink = self
            .sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sink.seq += 1;
        let mut record = Map::new();
        record.insert("ts".into(), Value::String(utc_timestamp()));
        record.insert("seq".into(), Value::from(sink.seq));
        record.insert("run_id".into(), Value::String(self.run_id.clone()));
        record.insert("pid".into(), Value::from(self.pid));
        record.insert("component".into(), Value::String(self.component.clone()));
        record.insert("event".into(), Value::String(event.to_owned()));
        record.insert("outcome".into(), Value::String(outcome.to_owned()));
        record.insert("details".into(), details);
        let line = Value::Object(record).to_string();
        match sink.file.as_mut() {
            Some(file) => {
                let _ = writeln!(file, "{line}");
                let _ = file.flush();
            }
            None => eprintln!("{line}"),
        }
    }
}

#[cfg(test)]
mod tests;
