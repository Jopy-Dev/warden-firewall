// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! What the engine does with a message: check the caller, read the request, answer. The policy is a
//! stand-in that counts its changes; no filter is touched.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use poc_log::Logger;
use serde_json::{json, Value};

use crate::caller::Caller;
use crate::channel::Channel;
use crate::pace::Pace;
use crate::pipe::Endpoint;
use crate::protocol::{parse, Refusal, Request};

/// Events that the log takes per second; the others are only counted. Without a limit, a client could
/// make the engine write to the disk as fast as it can connect.
const LOGGED_PER_SECOND: u32 = 100;

fn count(counter: &AtomicU64) -> u64 {
    counter.fetch_add(1, Ordering::Relaxed) + 1
}

/// The log, which cannot grow without limit, and the numbers that the engine reports about itself.
pub struct Journal {
    log: Logger,
    log_pace: Mutex<Pace>,
    not_logged: AtomicU64,
    messages: AtomicU64,
    changes: AtomicU64,
    refused: AtomicU64,
    busy: AtomicU64,
}

impl Journal {
    pub fn new(log: Logger) -> Journal {
        Journal {
            log,
            log_pace: Mutex::new(Pace::new(LOGGED_PER_SECOND, Instant::now())),
            not_logged: AtomicU64::new(0),
            messages: AtomicU64::new(0),
            changes: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            busy: AtomicU64::new(0),
        }
    }

    pub fn note(&self, event: &str, outcome: &str, details: Value) {
        let mut pace = self.log_pace.lock().unwrap_or_else(PoisonError::into_inner);
        let has_room = pace.delay(Instant::now()).is_zero();
        drop(pace);
        if has_room {
            self.log.event(event, outcome, details);
        } else {
            count(&self.not_logged);
        }
    }

    pub fn count_message(&self) {
        count(&self.messages);
    }

    fn change(&self, name: &str) {
        let revision = count(&self.changes);
        self.note(
            "change",
            "ok",
            json!({ "command": name, "revision": revision }),
        );
    }

    fn numbers(&self) -> Value {
        json!({
            "changes": self.changes.load(Ordering::Relaxed),
            "messages": self.messages.load(Ordering::Relaxed),
            "refused": self.refused.load(Ordering::Relaxed),
            "busy": self.busy.load(Ordering::Relaxed),
            "not_logged": self.not_logged.load(Ordering::Relaxed),
        })
    }

    /// Counts and logs a refusal, and gives the answer for it.
    pub fn refuse(&self, id: u32, reason: Refusal, details: &Value) -> Vec<u8> {
        if reason == Refusal::Busy {
            count(&self.busy);
        } else {
            count(&self.refused);
        }
        self.note(
            "refused",
            "refused",
            json!({ "reason": reason, "details": details }),
        );
        json!({ "id": id, "refused": reason })
            .to_string()
            .into_bytes()
    }
}

/// Whether the caller may use the control pipe. Asked again for every message.
fn check_caller(connection: &Endpoint) -> Result<(), (Refusal, Value)> {
    match Caller::of_client(connection.raw()) {
        Ok(caller) => caller
            .may_change()
            .map_err(|reason| (reason, json!(caller))),
        Err(code) => Err((Refusal::NotIdentified, json!({ "code": code }))),
    }
}

pub struct Desk {
    pub journal: Journal,
    pub caller_check: bool,
}

impl Desk {
    fn execute(&self, channel: Channel, request: &Request) -> Result<Value, Refusal> {
        if request.command.is_change() {
            if channel == Channel::Status {
                return Err(Refusal::NotOffered);
            }
            self.journal.change(&request.command.name());
        }
        Ok(self.journal.numbers())
    }

    /// The answer to one message. On the control pipe the caller is checked before anything of the
    /// message is read, so that other programs never reach the parser there.
    pub fn answer(&self, channel: Channel, connection: &Endpoint, message: &[u8]) -> Vec<u8> {
        self.journal.count_message();
        if channel == Channel::Control && self.caller_check {
            if let Err((reason, caller)) = check_caller(connection) {
                return self.journal.refuse(0, reason, &caller);
            }
        }
        let request = match parse(message) {
            Ok(request) => request,
            Err(reason) => return self.journal.refuse(0, reason, &Value::Null),
        };
        match self.execute(channel, &request) {
            Ok(data) => json!({ "id": request.id, "result": "ok", "data": data })
                .to_string()
                .into_bytes(),
            Err(reason) => self.journal.refuse(request.id, reason, &Value::Null),
        }
    }
}
