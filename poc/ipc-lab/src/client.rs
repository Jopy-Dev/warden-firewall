// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! The client side: one message and its outcome, and the series of messages that a caller tries.

use std::time::Duration;

use serde_json::{json, Value};
use windows_sys::Win32::Storage::FileSystem::{
    SECURITY_ANONYMOUS, SECURITY_IDENTIFICATION, SECURITY_IMPERSONATION,
};

use crate::cases::bad_messages;
use crate::channel::{CONTROL_PIPE, STATUS_PIPE};
use crate::pipe::{connect, Endpoint, Received};
use crate::protocol::{message, Command};

pub const OPEN_LIMIT: Duration = Duration::from_secs(2);
const ANSWER_LIMIT: Duration = Duration::from_secs(3);
const MAX_ANSWER: usize = 4096;

/// What became of a message.
pub enum Outcome {
    Answer(Value),
    /// The pipe could not be opened.
    NotOpened(u32),
    /// The pipe does not belong to `LocalSystem`; nothing was sent.
    NotTrusted,
    /// The connection ended without an answer.
    Closed(u32),
}

impl Outcome {
    pub fn text(&self) -> String {
        match self {
            Outcome::Answer(answer) if answer["result"] == "ok" => "ok".into(),
            Outcome::Answer(answer) => {
                format!("refused:{}", answer["refused"].as_str().unwrap_or("?"))
            }
            Outcome::NotOpened(code) => format!("not_opened:{code}"),
            Outcome::NotTrusted => "not_trusted".into(),
            Outcome::Closed(code) => format!("closed:{code}"),
        }
    }
}

/// Where and how a client connects.
#[derive(Clone)]
pub struct Route {
    pub host: String,
    pub pipe: String,
    pub quality: u32,
    /// Send even to a pipe that is not the engine's, to show what the check prevents.
    pub trust_anyone: bool,
}

impl Route {
    pub fn new(host: &str, pipe: &str) -> Result<Route, String> {
        let pipe = match pipe {
            "status" => STATUS_PIPE,
            "control" => CONTROL_PIPE,
            other => return Err(format!("unknown pipe {other}")),
        };
        Ok(Route {
            host: host.into(),
            pipe: pipe.into(),
            quality: SECURITY_IDENTIFICATION,
            trust_anyone: false,
        })
    }

    /// Opens the pipe. Before anything is sent, a local pipe must prove that it is the engine's.
    pub fn open(&self) -> Result<Endpoint, Outcome> {
        let connection = connect(&self.host, &self.pipe, self.quality, OPEN_LIMIT)
            .map_err(Outcome::NotOpened)?;
        let is_checked = self.host == "." && !self.trust_anyone;
        if is_checked {
            // An error means that the engine has ended the connection already, because it is busy.
            match connection.belongs_to_system() {
                Ok(true) => {}
                Ok(false) => return Err(Outcome::NotTrusted),
                Err(code) => return Err(Outcome::Closed(code)),
            }
        }
        Ok(connection)
    }

    /// One message on a connection of its own.
    pub fn ask(&self, content: &[u8]) -> Outcome {
        match self.open() {
            Ok(connection) => exchange(&connection, content),
            Err(outcome) => outcome,
        }
    }
}

/// Sends a message and reads the answer. The answer is read even when sending failed, because the
/// engine may have refused the message before its end.
pub fn exchange(connection: &Endpoint, content: &[u8]) -> Outcome {
    let sent = connection.write(content, ANSWER_LIMIT);
    let mut buffer = vec![0u8; MAX_ANSWER];
    match connection.read(&mut buffer, ANSWER_LIMIT) {
        Ok(Received::Message(length)) => {
            Outcome::Answer(serde_json::from_slice(&buffer[..length]).unwrap_or(Value::Null))
        }
        Ok(Received::TooLarge) => Outcome::Answer(Value::Null),
        Err(code) => Outcome::Closed(sent.err().unwrap_or(code)),
    }
}

fn report(case: &str, outcome: &Outcome) {
    println!("{}", json!({ "case": case, "outcome": outcome.text() }));
}

/// Sends each command on a connection of its own.
pub fn ask_each(route: &Route, commands: &[Command]) {
    for (id, command) in (1..).zip(commands) {
        report(&command.name(), &route.ask(&message(id, command)));
    }
}

/// The number of accepted changes, as the engine reports it.
pub fn status(route: &Route) {
    match route.ask(&message(1, &Command::Status {})) {
        Outcome::Answer(answer) => println!("{}", answer["data"]),
        outcome => println!("{}", json!({ "outcome": outcome.text() })),
    }
}

/// The same change with each level of identification that a client can grant the engine.
pub fn try_levels(route: &Route) {
    for (name, quality) in [
        ("anonymous", SECURITY_ANONYMOUS),
        ("identification", SECURITY_IDENTIFICATION),
        ("impersonation", SECURITY_IMPERSONATION),
    ] {
        let route = Route {
            quality,
            ..route.clone()
        };
        report(name, &route.ask(&message(1, &Command::ResetPresets {})));
    }
}

/// Sends every bad message, and one that is exactly as long as allowed.
pub fn send_bad(route: &Route) {
    let valid = if route.pipe == CONTROL_PIPE {
        Command::ResetPresets {}
    } else {
        Command::Status {}
    };
    for bad in bad_messages(&valid) {
        let outcome = route.ask(&bad.content).text();
        println!(
            "{}",
            json!({
                "case": bad.case,
                "bytes": bad.content.len(),
                "outcome": outcome,
                "parser": bad.expected,
            })
        );
    }
}
