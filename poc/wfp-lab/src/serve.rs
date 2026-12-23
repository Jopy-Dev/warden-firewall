// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! A stand-in for the engine of a firewall: it keeps the filters in the state that the mode file
//! names, across changes, crashes, and the actions of other programs.
//!
//! It waits for lines on standard input, for changes of filters, and for the end of a pause, and
//! does nothing in between. Every answer is one JSON line on standard output:
//!
//! ```text
//! set enable|pause|disable PROFILE [SECONDS]   changes mode and profile; "changed"
//! arm WORD...                                  faults for the next change (see `Drill::arm`); "armed"
//! check                                        compares installed and wanted filters; "checked"
//! quit
//! ```
//! On its own it reports "started", "repaired", "resumed" (a pause ended), and "adopted" (another
//! program wrote the mode file).

use std::ffi::c_void;
use std::io::BufRead;
use std::mem::zeroed;
use std::path::PathBuf;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::time::{Duration, Instant};

use poc_log::Logger;
use serde_json::{json, Value};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmFilterSubscribeChanges0, FWPM_FILTER_CHANGE0, FWPM_FILTER_SUBSCRIPTION0,
    FWPM_SUBSCRIPTION_FLAG_NOTIFY_ON_ADD, FWPM_SUBSCRIPTION_FLAG_NOTIFY_ON_DELETE,
};

use crate::engine::{check, Engine, Failure};
use crate::exchange::{Drill, Sessions, Tally};
use crate::policy::{Mode, Policy, Wanted};
use crate::state::{now_ms, State, Wish};

/// Win32 `ERROR_GEN_FAILURE`, for file errors that carry no system code.
const ERROR_GEN_FAILURE: u32 = 31;
/// Commands and notifications that may wait; notifications beyond the first are merged.
const QUEUE: usize = 16;
/// Pause between two attempts to end a pause that Windows refused.
const RETRY: Duration = Duration::from_secs(1);

enum Signal {
    Command(String),
    FiltersChanged,
}

/// What the notification callback needs. One waiting notification is enough, because the engine
/// then compares all filters.
struct Bell {
    sender: SyncSender<Signal>,
    waiting: AtomicBool,
}

unsafe extern "system" fn on_filter_change(
    context: *mut c_void,
    _change: *const FWPM_FILTER_CHANGE0,
) {
    // SAFETY: `context` is the leaked Bell from `subscribe`.
    let bell = unsafe { &*context.cast::<Bell>() };
    if !bell.waiting.swap(true, Ordering::AcqRel)
        && bell.sender.try_send(Signal::FiltersChanged).is_err()
    {
        bell.waiting.store(false, Ordering::Release);
    }
}

fn subscribe(session: &Engine, sender: SyncSender<Signal>) -> Result<&'static Bell, Failure> {
    // Lives until the process ends, like the subscription.
    let bell: &'static Bell = Box::leak(Box::new(Bell {
        sender,
        waiting: AtomicBool::new(false),
    }));
    let mut handle: HANDLE = null_mut();
    // SAFETY: a zeroed subscription with flags means "all filters"; the context is never freed.
    let code = unsafe {
        let mut changes: FWPM_FILTER_SUBSCRIPTION0 = zeroed();
        changes.flags =
            FWPM_SUBSCRIPTION_FLAG_NOTIFY_ON_ADD | FWPM_SUBSCRIPTION_FLAG_NOTIFY_ON_DELETE;
        FwpmFilterSubscribeChanges0(
            session.handle,
            &raw const changes,
            Some(on_filter_change),
            (&raw const *bell).cast_mut().cast(),
            &raw mut handle,
        )
    };
    check("FwpmFilterSubscribeChanges0", code)?;
    Ok(bell)
}

fn read_commands(sender: &SyncSender<Signal>) {
    for line in std::io::stdin().lock().lines().map_while(Result::ok) {
        if sender.send(Signal::Command(line)).is_err() {
            return;
        }
    }
    let _ = sender.send(Signal::Command(String::from("quit")));
}

pub struct ServeOptions {
    pub policy: Policy,
    pub state_path: PathBuf,
    /// Faults for the change that the start itself makes.
    pub drill: Drill,
}

struct Server<'a> {
    sessions: Sessions,
    policy: Policy,
    state_path: PathBuf,
    /// `None` until a readable file or a command says what to enforce.
    state: Option<State>,
    drill: Drill,
    /// The end of a pause could not be applied; it is tried again after [`RETRY`].
    pause_overdue: bool,
    /// Comparisons after notifications, to show that the engine rests when nothing happens.
    comparisons: u64,
    log: &'a Logger,
}

fn describe(tallies: &[Tally]) -> Vec<Value> {
    tallies.iter().map(Tally::to_json).collect()
}

impl Server<'_> {
    fn say(&self, event: &str, mut details: Value) {
        details["event"] = Value::from(event);
        details["ts_ms"] = Value::from(now_ms());
        println!("{details}");
        self.log.event(&format!("serve.{event}"), "ok", details);
    }

    fn wanted(&self, wish: &Wish) -> Wanted<'_> {
        self.policy.wanted(wish.mode, &wish.profile)
    }

    fn store(&self, state: &State) -> Result<(), Failure> {
        state.store(&self.state_path).map_err(|error| Failure {
            api: "store the mode file",
            code: error
                .raw_os_error()
                .map_or(ERROR_GEN_FAILURE, i32::cast_unsigned),
        })
    }

    /// Completes what the file names. Without a usable file, the installed filters stay.
    fn start(&mut self) {
        let drill = std::mem::take(&mut self.drill);
        let state = match State::load(&self.state_path) {
            Ok(state) => state,
            Err(reason) => return self.say("started", json!({ "ok": false, "reason": reason })),
        };
        let wish = state.wanted(now_ms());
        self.state = Some(state);
        let started = Instant::now();
        let result = self
            .sessions
            .converge(&self.wanted(&wish), &drill)
            .and_then(|tallies| {
                self.store(&State::settled(wish.clone()))?;
                self.state = Some(State::settled(wish.clone()));
                Ok(tallies)
            });
        self.report("started", &wish, started, result);
    }

    fn report(
        &self,
        event: &str,
        wish: &Wish,
        started: Instant,
        result: Result<Vec<Tally>, Failure>,
    ) {
        let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        let mut details = json!({ "wish": wish.to_json(), "elapsed_us": elapsed_us });
        match result {
            Ok(tallies) => {
                details["ok"] = Value::from(true);
                details["parts"] = Value::from(describe(&tallies));
            }
            Err(failure) => {
                details["ok"] = Value::from(false);
                details["failure"] = failure.to_json();
            }
        }
        self.say(event, details);
    }

    /// Writes the intent, changes the filters, and marks the intent as done. When Windows refuses
    /// the change, the filters and the file go back to the state before.
    fn change(&mut self, wish: &Wish) -> Result<Vec<Tally>, Failure> {
        let drill = std::mem::take(&mut self.drill);
        let before = self.state.clone();
        let done = before.as_ref().map_or(wish, |state| &state.done).clone();
        self.store(&State {
            done,
            intent: Some(wish.clone()),
        })?;
        drill.reach("intent");
        match self.sessions.converge(&self.wanted(wish), &drill) {
            Ok(tallies) => {
                let settled = State::settled(wish.clone());
                self.store(&settled)?;
                self.state = Some(settled);
                Ok(tallies)
            }
            Err(failure) => {
                if let Some(state) = &before {
                    let old = state.wanted(now_ms());
                    self.sessions
                        .converge(&self.wanted(&old), &Drill::default())?;
                    self.store(state)?;
                }
                Err(failure)
            }
        }
    }

    fn set(&mut self, words: &[&str]) -> Result<(), String> {
        let (mode, profile, seconds) = match words {
            [mode, profile] => (mode, profile, None),
            [mode, profile, seconds] => {
                let seconds: u64 = seconds.parse().map_err(|_| "invalid number of seconds")?;
                (mode, profile, Some(Duration::from_secs(seconds)))
            }
            _ => return Err(String::from("set needs a mode and a profile")),
        };
        let mode = Mode::parse(mode).ok_or("unknown mode")?;
        if !self.policy.has(profile) {
            return Err(String::from("unknown profile"));
        }
        let wish = Wish::new(mode, profile, seconds);
        let started = Instant::now();
        let result = self.change(&wish);
        self.report("changed", &wish, started, result);
        Ok(())
    }

    fn compare(&self) -> Result<Value, Failure> {
        let wish = self.state.as_ref().map(|state| state.wanted(now_ms()));
        let (installed, differences) = match &wish {
            Some(wish) => self.sessions.differences(&self.wanted(wish))?,
            None => (self.sessions.listener.own_filters()?.len(), 0),
        };
        Ok(json!({
            "ok": true,
            "installed": installed,
            "differences": differences,
            "comparisons": self.comparisons,
            "wish": wish.map(|wish| wish.to_json()),
        }))
    }

    /// Runs one command; false ends the engine.
    fn command(&mut self, line: &str) -> bool {
        // Some writers start their output with a byte order mark.
        let words: Vec<&str> = line
            .trim_start_matches('\u{feff}')
            .split_whitespace()
            .collect();
        let result = match words.as_slice() {
            ["quit"] => return false,
            ["set", rest @ ..] => self.set(rest),
            ["arm", rest @ ..] => {
                let armed = rest.iter().try_for_each(|word| self.drill.arm(word));
                armed.map(|()| self.say("armed", json!({ "ok": true })))
            }
            ["check"] => {
                let compared = self.compare();
                self.say(
                    "checked",
                    compared.unwrap_or_else(
                        |failure| json!({ "ok": false, "failure": failure.to_json() }),
                    ),
                );
                Ok(())
            }
            _ => Err(String::from("unknown command")),
        };
        if let Err(reason) = result {
            self.say("refused", json!({ "ok": false, "reason": reason }));
        }
        true
    }

    /// Another program, or this one, changed a filter: brings everything back to the wanted state.
    fn repair(&mut self) {
        self.comparisons += 1;
        let Some(known) = self.state.clone() else {
            return;
        };
        // The recovery command writes the file before it deletes the filters.
        let adopted = State::load(&self.state_path)
            .ok()
            .filter(|state| *state != known);
        let state = adopted.clone().unwrap_or(known);
        let wish = state.wanted(now_ms());
        self.state = Some(state);
        let started = Instant::now();
        let result = self
            .sessions
            .converge(&self.wanted(&wish), &Drill::default());
        let changed = result
            .as_ref()
            .map_or(true, |tallies| tallies.iter().any(|t| t.changes() > 0));
        if adopted.is_some() {
            self.report("adopted", &wish, started, result);
        } else if changed {
            self.report("repaired", &wish, started, result);
        }
    }

    /// The pause is over. The filters come first: the file already names the end of the pause, so a
    /// file that cannot be written must not keep the protection off.
    fn resume(&mut self) {
        let Some(state) = self.state.clone() else {
            return;
        };
        let wish = state.wanted(now_ms());
        if wish.mode == Mode::Pause {
            // Woken a moment too early; the loop waits for the rest.
            return;
        }
        let late_ms = state
            .done
            .limit
            .map(|limit| now_ms().saturating_sub(limit.until_ms));
        let started = Instant::now();
        let changed = self
            .sessions
            .converge(&self.wanted(&wish), &Drill::default());
        self.pause_overdue = changed.is_err();
        let result = changed.and_then(|tallies| {
            let settled = State::settled(wish.clone());
            let stored = self.store(&settled);
            self.state = Some(settled);
            stored.map(|()| tallies)
        });
        self.report("resumed", &wish, started, result);
        self.log
            .event("serve.late", "ok", json!({ "late_ms": late_ms }));
    }

    fn next(&self, receiver: &Receiver<Signal>) -> Result<Signal, RecvTimeoutError> {
        let left = self
            .state
            .as_ref()
            .and_then(|state| state.done.time_left(now_ms()));
        match left {
            Some(left) if self.pause_overdue => receiver.recv_timeout(left.max(RETRY)),
            Some(left) => receiver.recv_timeout(left),
            None => receiver.recv().map_err(|_| RecvTimeoutError::Disconnected),
        }
    }

    fn work(&mut self, receiver: &Receiver<Signal>, bell: &Bell) {
        loop {
            match self.next(receiver) {
                Ok(Signal::Command(line)) => {
                    if !self.command(&line) {
                        return;
                    }
                }
                Ok(Signal::FiltersChanged) => {
                    // Before the comparison, so that a change during it rings again.
                    bell.waiting.store(false, Ordering::Release);
                    self.repair();
                }
                Err(RecvTimeoutError::Timeout) => self.resume(),
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }
}

/// Runs until `quit`, the end of standard input, or a kill. The persistent filters stay.
pub fn run(options: ServeOptions, log: &Logger) -> Result<Value, Failure> {
    let (sender, receiver) = sync_channel(QUEUE);
    let sessions = Sessions::open()?;
    // Before the first comparison, so that no change by another program is missed.
    let bell = subscribe(&sessions.listener, sender.clone())?;
    std::thread::spawn(move || read_commands(&sender));
    let mut server = Server {
        sessions,
        policy: options.policy,
        state_path: options.state_path,
        state: None,
        drill: options.drill,
        pause_overdue: false,
        comparisons: 0,
        log,
    };
    server.start();
    server.work(&receiver, bell);
    Ok(json!({ "event": "stopped", "comparisons": server.comparisons }))
}
