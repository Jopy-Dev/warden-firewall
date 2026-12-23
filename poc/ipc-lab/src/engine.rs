// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! The engine process: one thread for each instance of a pipe, with a time limit on every step and
//! a limit on the connections of one account, so that no client can keep the others out.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use poc_log::Logger;
use serde_json::{json, Value};

use crate::caller::Caller;
use crate::channel::{Channel, Layers};
use crate::desk::{Desk, Journal};
use crate::pace::Pace;
use crate::pipe::{Endpoint, Received};
use crate::protocol::{Refusal, MAX_MESSAGE};

/// Connections that one account may have at the same time on one pipe.
const CONNECTIONS_PER_USER: u32 = 3;
const FIRST_MESSAGE: Duration = Duration::from_secs(2);
const NEXT_MESSAGE: Duration = Duration::from_secs(5);
const ANSWER: Duration = Duration::from_secs(1);
/// Time in which the rest of a too long message is thrown away, so that the client gets its answer.
const DRAIN: Duration = Duration::from_millis(500);

/// Pause after refusing a connection, when the engine has a speed limit.
const BUSY_PAUSE: Duration = Duration::from_millis(10);

/// Connections per pipe and account.
#[derive(Default)]
pub struct Seats(Mutex<HashMap<String, u32>>);

/// One connection that counts for its account until this is dropped.
pub struct Seat<'a> {
    seats: &'a Seats,
    key: String,
}

impl Seats {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, u32>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn take(&self, key: String) -> Option<Seat<'_>> {
        let mut seats = self.lock();
        let used = seats.entry(key.clone()).or_default();
        if *used >= CONNECTIONS_PER_USER {
            return None;
        }
        *used += 1;
        Some(Seat { seats: self, key })
    }
}

impl Drop for Seat<'_> {
    fn drop(&mut self) {
        let mut seats = self.seats.lock();
        if let Some(used) = seats.get_mut(&self.key) {
            *used -= 1;
            if *used == 0 {
                seats.remove(&self.key);
            }
        }
    }
}

struct Engine {
    desk: Desk,
    seats: Seats,
    messages_per_second: u32,
}

/// Throws the rest of a too long message away, for a limited time and in the same buffer.
fn drain(connection: &Endpoint, buffer: &mut [u8]) {
    let end = Instant::now() + DRAIN;
    loop {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() || connection.read(buffer, left).is_err() {
            return;
        }
    }
}

impl Engine {
    fn converse(&self, channel: Channel, connection: &Endpoint, buffer: &mut [u8]) {
        let mut limit = FIRST_MESSAGE;
        let mut pace = Pace::new(self.messages_per_second, Instant::now());
        while let Ok(received) = connection.read(buffer, limit) {
            std::thread::sleep(pace.delay(Instant::now()));
            let (answer, goes_on) = match received {
                Received::Message(length) => (
                    self.desk.answer(channel, connection, &buffer[..length]),
                    true,
                ),
                Received::TooLarge => {
                    self.desk.journal.count_message();
                    let reason = Refusal::TooLarge;
                    (self.desk.journal.refuse(0, reason, &Value::Null), false)
                }
            };
            if connection.write(&answer, ANSWER).is_err() {
                return;
            }
            if !goes_on {
                drain(connection, buffer);
                return;
            }
            limit = NEXT_MESSAGE;
        }
    }

    /// Serves one connection. The account is only used to share the connections fairly here, so an
    /// unknown one is good enough: all unknown callers share the same few seats.
    fn serve(&self, channel: Channel, connection: &Endpoint, buffer: &mut [u8]) {
        let (user, code) = match Caller::of_client(connection.raw()) {
            Ok(caller) => (caller.user, 0),
            Err(code) => (String::from("unknown"), code),
        };
        let details = json!({
            "pipe": channel.pipe(),
            "user": user,
            "code": code,
            "process": connection.client_process(),
        });
        if let Some(_seat) = self.seats.take(format!("{} {user}", channel.pipe())) {
            self.desk.journal.note("connection", "open", details);
            self.converse(channel, connection, buffer);
        } else {
            let answer = self.desk.journal.refuse(0, Refusal::Busy, &details);
            // A client that does not read must not keep the instance, so nothing waits here.
            let _ = connection.write(&answer, Duration::ZERO);
            if self.messages_per_second > 0 {
                std::thread::sleep(BUSY_PAUSE);
            }
        }
    }

    fn work(&self, channel: Channel, connection: &Endpoint) {
        let mut buffer = vec![0u8; MAX_MESSAGE];
        loop {
            // An error means that the client has already gone; the instance is used again.
            if connection.accept(None).is_ok() {
                self.serve(channel, connection, &mut buffer);
            }
            connection.disconnect();
        }
    }
}

/// Runs the engine until the process is ended from outside. Returns only when it cannot start.
/// `messages_per_second` limits the speed of each connection; 0 for no limit.
pub fn run(layers: Layers, messages_per_second: u32, log: Logger) -> Result<(), u32> {
    let mut endpoints = Vec::new();
    for channel in Channel::ALL {
        let created = channel.open(layers).inspect_err(|code| {
            log.event(
                "engine.start",
                "error",
                json!({ "pipe": channel.pipe(), "error": poc_log::error_value(*code) }),
            );
        })?;
        endpoints.extend(created.into_iter().map(|end| (channel, end)));
    }
    log.event(
        "engine.ready",
        "ok",
        json!({ "layers": format!("{layers:?}"), "instances": endpoints.len() }),
    );
    let engine = Arc::new(Engine {
        desk: Desk {
            journal: Journal::new(log),
            caller_check: layers.caller_check,
        },
        seats: Seats::default(),
        messages_per_second,
    });
    let workers: Vec<_> = endpoints
        .into_iter()
        .map(|(channel, connection)| {
            let engine = Arc::clone(&engine);
            std::thread::spawn(move || engine.work(channel, &connection))
        })
        .collect();
    for worker in workers {
        let _ = worker.join();
    }
    Ok(())
}
