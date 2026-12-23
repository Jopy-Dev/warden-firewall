// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Clients that send much, or keep connections busy, and others that measure whether they still get
//! an answer meanwhile.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::json;

use crate::client::{exchange, Outcome, Route};
use crate::pipe::Listener;
use crate::protocol::{changes, message, questions, Command, MAX_MESSAGE};

const POLL_PAUSE: Duration = Duration::from_millis(50);
const HOLD_LIMIT: Duration = Duration::from_secs(10);
const SEND_LIMIT: Duration = Duration::from_millis(200);
const HUGE_MESSAGE: usize = 64 << 20;
const MAX_EDITS: u64 = 4;
const SEED: u64 = 0x5EED_0F14;

/// A small generator (xorshift64) whose sequence is the same in every run.
pub struct Random(u64);

impl Random {
    pub fn new(seed: u64) -> Random {
        Random(seed.max(1))
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, limit: usize) -> usize {
        usize::try_from(self.next() % limit.max(1) as u64).unwrap_or(0)
    }

    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }

    /// Changes a message in one to four places: another byte, a cut, an insertion, or a copy.
    pub fn damage(&mut self, content: &mut Vec<u8>) {
        for _ in 0..=self.next() % MAX_EDITS {
            let at = self.below(content.len());
            match self.next() % 5 {
                0 if !content.is_empty() => content[at] = self.byte(),
                1 if !content.is_empty() => drop(content.remove(at)),
                2 => content.insert(at, self.byte()),
                3 => content.truncate(at),
                _ => {
                    let copy = content[at..].to_vec();
                    content.extend(copy);
                    content.truncate(MAX_MESSAGE);
                }
            }
        }
    }
}

/// Sends damaged copies of all valid messages over as few connections as possible.
pub fn fuzz(route: &Route, count: u64) {
    let samples: Vec<Vec<u8>> = questions()
        .iter()
        .chain(&changes())
        .map(|command| message(1, command))
        .collect();
    let mut random = Random::new(SEED);
    let mut outcomes: BTreeMap<String, u64> = BTreeMap::new();
    let mut connection = route.open();
    for _ in 0..count {
        let mut content = samples[random.below(samples.len())].clone();
        random.damage(&mut content);
        let outcome = match &connection {
            Ok(open) => exchange(open, &content),
            Err(_) => Outcome::Closed(0),
        };
        if !matches!(outcome, Outcome::Answer(_)) {
            connection = route.open();
        }
        *outcomes.entry(outcome.text()).or_default() += 1;
    }
    println!("{}", json!({ "sent": count, "outcomes": outcomes }));
}

fn while_running(seconds: u64, threads: u64, work: impl Fn(Instant) + Sync) {
    let end = Instant::now() + Duration::from_secs(seconds);
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                while Instant::now() < end {
                    work(end);
                }
            });
        }
    });
}

/// Opens connections, sends nothing, and opens the next one as soon as the engine ends one.
pub fn hold(route: &Route, seconds: u64, threads: u64) {
    let (opened, failed) = (AtomicU64::new(0), AtomicU64::new(0));
    while_running(seconds, threads, |end| {
        let Ok(connection) = route.open() else {
            failed.fetch_add(1, Ordering::Relaxed);
            return;
        };
        opened.fetch_add(1, Ordering::Relaxed);
        let left = end.saturating_duration_since(Instant::now());
        let mut buffer = [0u8; 256];
        while connection.read(&mut buffer, left.min(HOLD_LIMIT)).is_ok() {}
    });
    println!("{}", json!({ "opened": opened, "failed": failed }));
}

/// Asks as fast as possible over open connections.
pub fn flood(route: &Route, seconds: u64, threads: u64) {
    let (answered, failed) = (AtomicU64::new(0), AtomicU64::new(0));
    let content = message(1, &Command::Status {});
    while_running(seconds, threads, |end| {
        let Ok(connection) = route.open() else {
            failed.fetch_add(1, Ordering::Relaxed);
            return;
        };
        while Instant::now() < end {
            if !matches!(exchange(&connection, &content), Outcome::Answer(_)) {
                failed.fetch_add(1, Ordering::Relaxed);
                return;
            }
            answered.fetch_add(1, Ordering::Relaxed);
        }
    });
    println!("{}", json!({ "answered": answered, "failed": failed }));
}

/// Sends questions and never reads an answer; every tenth connection sends one huge message.
pub fn send_only(route: &Route, seconds: u64, threads: u64) {
    let (opened, sent) = (AtomicU64::new(0), AtomicU64::new(0));
    let content = message(1, &Command::Status {});
    let huge = vec![b' '; HUGE_MESSAGE];
    while_running(seconds, threads, |end| {
        let Ok(connection) = route.open() else {
            return;
        };
        if opened.fetch_add(1, Ordering::Relaxed) % 10 == 0 {
            let _ = connection.write(&huge, SEND_LIMIT);
            return;
        }
        while Instant::now() < end && connection.write(&content, SEND_LIMIT).is_ok() {
            sent.fetch_add(1, Ordering::Relaxed);
        }
    });
    println!("{}", json!({ "opened": opened, "sent": sent }));
}

/// Another client that asks every 50 ms on a new connection, and the time each answer took.
pub fn poll(route: &Route, seconds: u64, command: &Command) {
    let end = Instant::now() + Duration::from_secs(seconds);
    let mut times = Vec::new();
    let mut failures: BTreeMap<String, u64> = BTreeMap::new();
    while Instant::now() < end {
        let started = Instant::now();
        let outcome = route.ask(&message(1, command)).text();
        if outcome == "ok" {
            times.push(u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX));
        } else {
            *failures.entry(outcome).or_default() += 1;
        }
        std::thread::sleep(POLL_PAUSE);
    }
    times.sort_unstable();
    println!(
        "{}",
        json!({
            "ok": times.len(),
            "failures": failures,
            "median_us": times.get(times.len() / 2),
            "max_us": times.last(),
        })
    );
}

/// Tries to create a further instance of a pipe that the engine has.
pub fn add_instance(route: &Route, max_instances: u32) {
    let listener = Listener {
        name: &route.pipe,
        sddl: None,
        reject_remote: false,
        max_instances,
    };
    let code = listener.create(false).err().unwrap_or(0);
    println!("{}", json!({ "created": code == 0, "code": code }));
}

/// Takes the name of a pipe before the engine does, and counts what clients send to it.
pub fn impostor(route: &Route, seconds: u64) {
    let listener = Listener {
        name: &route.pipe,
        sddl: Some("D:P(A;;GA;;;WD)"),
        reject_remote: true,
        max_instances: 1,
    };
    let endpoint = match listener.create(true) {
        Ok(endpoint) => endpoint,
        Err(code) => {
            println!("{}", json!({ "created": false, "code": code }));
            return;
        }
    };
    println!("{}", json!({ "created": true }));
    let end = Instant::now() + Duration::from_secs(seconds);
    let (mut clients, mut bytes) = (0u32, 0usize);
    let mut buffer = vec![0u8; MAX_MESSAGE];
    loop {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        if endpoint.accept(Some(left)).is_ok() {
            clients += 1;
            if let Ok(crate::pipe::Received::Message(length)) =
                endpoint.read(&mut buffer, SEND_LIMIT)
            {
                bytes += length;
            }
        }
        endpoint.disconnect();
    }
    println!("{}", json!({ "clients": clients, "bytes": bytes }));
}
