// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! The messages of the pipe: one JSON object per message, with a fixed set of commands. Everything
//! that arrives is treated as hostile: unknown commands and fields, wrong types, and values out of
//! range are refused before a command runs.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Upper limit of one message in bytes. A longer one is refused without being parsed.
pub const MAX_MESSAGE: usize = 64 * 1024;
const VERSION: u32 = 1;
const MAX_NAME: usize = 128;
const MAX_PATH: usize = 1024;
const MAX_POLICY: usize = 48 * 1024;
const MAX_PAUSE_MINUTES: u32 = 24 * 60;
const MAX_EVENTS: u32 = 1000;

/// Why the engine did not do what a message asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    /// Longer than [`MAX_MESSAGE`].
    TooLarge,
    /// Not a request: no JSON, an unknown command or field, or a wrong type.
    Malformed,
    WrongVersion,
    /// A well-formed request with a value that is not allowed.
    InvalidValue,
    /// A change on the pipe that only answers questions.
    NotOffered,
    /// Windows does not say who the caller is.
    NotIdentified,
    Remote,
    AppContainer,
    NotAdministrator,
    NotElevated,
    LowIntegrity,
    /// The account of the caller already uses all connections it may have.
    Busy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Enable,
    Pause,
    Disable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    Allow,
    Block,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protection {
    Privacy,
    WindowsUpdate,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Target {
    Program { path: String },
    Service { name: String },
    Package { family: String },
}

/// One command for each kind of question or change that the design has.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Status {},
    ListRules {},
    RecentEvents {
        count: u32,
    },
    SetMode {
        mode: Mode,
        minutes: Option<u32>,
    },
    SelectProfile {
        profile: u32,
    },
    SaveProfile {
        profile: u32,
        name: String,
    },
    DeleteProfile {
        profile: u32,
        replacement: u32,
    },
    ResetPresets {},
    SaveRule {
        rule: u32,
        name: String,
        target: Target,
        access: Access,
    },
    DeleteRule {
        rule: u32,
    },
    SetAccess {
        target: Target,
        access: Access,
    },
    SetProtection {
        protection: Protection,
        enabled: bool,
    },
    ImportPolicy {
        policy: String,
    },
    RestoreBackup {
        backup: u32,
    },
    RecordAllowedEvents {
        enabled: bool,
    },
    RemoveAllFilters {},
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    version: u32,
    pub id: u32,
    pub command: Command,
}

/// A name that can be shown and logged: not empty, not too long, and without control characters.
fn is_name(text: &str) -> bool {
    !text.trim().is_empty() && text.len() <= MAX_NAME && !text.chars().any(char::is_control)
}

/// A full path on a local drive letter. Windows opens a file to find its application ID, and the
/// engine must not be led to a network share or a device by that.
fn is_local_path(text: &str) -> bool {
    let bytes = text.as_bytes();
    text.len() <= MAX_PATH
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1..3) == Some(br":\")
        && !text.chars().any(char::is_control)
        && !text.contains('/')
        && text
            .split('\\')
            .skip(1)
            .all(|part| !matches!(part, "" | "." | ".."))
}

/// Only a pause can end by itself.
fn is_duration_valid(mode: Mode, minutes: Option<u32>) -> bool {
    match minutes {
        Some(minutes) => mode == Mode::Pause && (1..=MAX_PAUSE_MINUTES).contains(&minutes),
        None => true,
    }
}

fn is_policy(text: &str) -> bool {
    !text.is_empty() && text.len() <= MAX_POLICY
}

impl Target {
    fn is_valid(&self) -> bool {
        match self {
            Target::Program { path } => is_local_path(path),
            Target::Service { name } => is_name(name),
            Target::Package { family } => is_name(family),
        }
    }
}

impl Command {
    /// True for a command that changes the policy, false for a question.
    pub fn is_change(&self) -> bool {
        !matches!(
            self,
            Command::Status {} | Command::ListRules {} | Command::RecentEvents { .. }
        )
    }

    /// The limits of the values. A command that is not listed has none.
    fn is_valid(&self) -> bool {
        match self {
            Command::RecentEvents { count } => (1..=MAX_EVENTS).contains(count),
            Command::SetMode { mode, minutes } => is_duration_valid(*mode, *minutes),
            Command::SaveProfile { name, .. } => is_name(name),
            Command::DeleteProfile {
                profile,
                replacement,
            } => profile != replacement,
            Command::SaveRule { name, target, .. } => is_name(name) && target.is_valid(),
            Command::SetAccess { target, .. } => target.is_valid(),
            Command::ImportPolicy { policy } => is_policy(policy),
            _ => true,
        }
    }

    /// The name of the command as it stands in a message.
    pub fn name(&self) -> String {
        match serde_json::to_value(self) {
            Ok(Value::Object(object)) => object.keys().next().cloned().unwrap_or_default(),
            _ => String::new(),
        }
    }
}

/// Reads one message. The caller has made sure that it is not longer than [`MAX_MESSAGE`].
pub fn parse(message: &[u8]) -> Result<Request, Refusal> {
    let request: Request = serde_json::from_slice(message).map_err(|_| Refusal::Malformed)?;
    if request.version != VERSION {
        return Err(Refusal::WrongVersion);
    }
    if !request.command.is_valid() {
        return Err(Refusal::InvalidValue);
    }
    Ok(request)
}

/// The message for a command.
pub fn message(id: u32, command: &Command) -> Vec<u8> {
    json!({ "version": VERSION, "id": id, "command": command })
        .to_string()
        .into_bytes()
}

pub fn questions() -> Vec<Command> {
    vec![
        Command::Status {},
        Command::ListRules {},
        Command::RecentEvents { count: 10 },
    ]
}

/// One valid example of every change, so that a test can try them all.
pub fn changes() -> Vec<Command> {
    let program = Target::Program {
        path: r"C:\Program Files\Lab\app.exe".into(),
    };
    vec![
        Command::SetMode {
            mode: Mode::Disable,
            minutes: None,
        },
        Command::SelectProfile { profile: 2 },
        Command::SaveProfile {
            profile: 7,
            name: "Lab".into(),
        },
        Command::DeleteProfile {
            profile: 7,
            replacement: 1,
        },
        Command::ResetPresets {},
        Command::SaveRule {
            rule: 1,
            name: "Lab".into(),
            target: program.clone(),
            access: Access::Allow,
        },
        Command::DeleteRule { rule: 1 },
        Command::SetAccess {
            target: program,
            access: Access::Allow,
        },
        Command::SetProtection {
            protection: Protection::WindowsUpdate,
            enabled: false,
        },
        Command::ImportPolicy {
            policy: "{}".into(),
        },
        Command::RestoreBackup { backup: 1 },
        Command::RecordAllowedEvents { enabled: true },
        Command::RemoveAllFilters {},
    ]
}
