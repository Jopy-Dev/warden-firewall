// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! The mode file: which mode and profile are in effect, and which change is under way.
//!
//! A change writes its intent, changes the filters, and then marks the intent as done. A reader
//! that finds an intent knows that the writer ended in between, and completes the change.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use crate::policy::Mode;

/// Version of the file format; a file with another one is not used.
const SCHEMA: u64 = 1;

/// Milliseconds since 1970 (UTC).
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

/// When a pause ends. The length bounds the wait when the clock was set back meanwhile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limit {
    pub until_ms: u64,
    pub length_ms: u64,
}

/// What the user asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wish {
    pub mode: Mode,
    pub profile: String,
    /// Only for a pause; without it the pause lasts until the user ends it.
    pub limit: Option<Limit>,
}

impl Wish {
    pub fn new(mode: Mode, profile: &str, pause: Option<Duration>) -> Wish {
        let length_ms = pause.map(|length| u64::try_from(length.as_millis()).unwrap_or(u64::MAX));
        Wish {
            mode,
            profile: profile.to_owned(),
            limit: length_ms
                .filter(|_| mode == Mode::Pause)
                .map(|length_ms| Limit {
                    until_ms: now_ms().saturating_add(length_ms),
                    length_ms,
                }),
        }
    }

    /// Time until a limited pause ends; zero when it is over, `None` when nothing ends by itself.
    pub fn time_left(&self, now_ms: u64) -> Option<Duration> {
        self.limit.map(|limit| {
            let left = limit.until_ms.saturating_sub(now_ms);
            // More time left than the pause ever had: the clock was set back.
            let left = if left > limit.length_ms { 0 } else { left };
            Duration::from_millis(left)
        })
    }

    /// The wish as it counts now: a pause that is over means Enable.
    pub fn at(self, now_ms: u64) -> Wish {
        if self.time_left(now_ms) == Some(Duration::ZERO) {
            Wish::new(Mode::Enable, &self.profile, None)
        } else {
            self
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "mode": self.mode.name(),
            "profile": self.profile,
            "until_ms": self.limit.map(|limit| limit.until_ms),
            "length_ms": self.limit.map(|limit| limit.length_ms),
        })
    }

    fn parse(value: &Value) -> Option<Wish> {
        let mode = Mode::parse(value["mode"].as_str()?)?;
        let numbers = value["until_ms"].as_u64().zip(value["length_ms"].as_u64());
        Some(Wish {
            mode,
            profile: value["profile"].as_str()?.to_owned(),
            limit: numbers
                .filter(|_| mode == Mode::Pause)
                .map(|(until_ms, length_ms)| Limit {
                    until_ms,
                    length_ms,
                }),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub done: Wish,
    /// A change that was started and not marked as done.
    pub intent: Option<Wish>,
}

impl State {
    pub fn settled(done: Wish) -> State {
        State { done, intent: None }
    }

    /// What to enforce now: a change that was started is completed, not taken back.
    pub fn wanted(&self, now_ms: u64) -> Wish {
        self.intent
            .as_ref()
            .unwrap_or(&self.done)
            .clone()
            .at(now_ms)
    }

    pub fn parse(text: &str) -> Result<State, String> {
        let value: Value = serde_json::from_str(text).map_err(|error| error.to_string())?;
        if value["schema"].as_u64() != Some(SCHEMA) {
            return Err(format!("schema {} is not supported", value["schema"]));
        }
        let intent = match &value["intent"] {
            Value::Null => None,
            intent => Some(Wish::parse(intent).ok_or("the intent is incomplete")?),
        };
        Ok(State {
            done: Wish::parse(&value["done"]).ok_or("the completed state is incomplete")?,
            intent,
        })
    }

    pub fn load(path: &Path) -> Result<State, String> {
        let text = std::fs::read_to_string(path).map_err(|error| error.to_string())?;
        State::parse(&text)
    }

    pub fn to_json(&self) -> Value {
        json!({
            "schema": SCHEMA,
            "done": self.done.to_json(),
            "intent": self.intent.as_ref().map(Wish::to_json),
        })
    }

    /// Replaces the file in one step: a reader sees the old or the new content, never a part.
    pub fn store(&self, path: &Path) -> std::io::Result<()> {
        let mut draft = path.as_os_str().to_owned();
        draft.push(".tmp");
        let draft = PathBuf::from(draft);
        let mut file = File::create(&draft)?;
        file.write_all(self.to_json().to_string().as_bytes())?;
        // On the disk before the filters change, so that a power failure cannot lose the intent.
        file.sync_all()?;
        drop(file);
        std::fs::rename(&draft, path)
    }
}
