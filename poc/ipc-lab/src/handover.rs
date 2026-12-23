// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! What happens when an elevated program passes its open control pipe to the window of the same user,
//! so that the window needs no elevation itself, and another program of that user takes it from there.

use std::io::BufRead;
use std::path::Path;
use std::ptr::null_mut;

use poc_win::last_error;
use serde_json::{json, Value};
use windows_sys::Win32::Foundation::{DuplicateHandle, DUPLICATE_SAME_ACCESS, HANDLE};
use windows_sys::Win32::Storage::FileSystem::SECURITY_CONTEXT_TRACKING;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcess, PROCESS_DUP_HANDLE};

use crate::account::{Account, Child};
use crate::client::{exchange, Outcome, Route};
use crate::handle::Handle;
use crate::pipe::Endpoint;
use crate::protocol::{message, Command};

fn copy_handle(from: HANDLE, handle: HANDLE, to: HANDLE) -> Result<HANDLE, u32> {
    let mut copy: HANDLE = null_mut();
    // SAFETY: two process handles with the right to copy handles, and a local out-pointer.
    let ok =
        unsafe { DuplicateHandle(from, handle, to, &raw mut copy, 0, 0, DUPLICATE_SAME_ACCESS) };
    if ok == 0 {
        Err(last_error())
    } else {
        Ok(copy)
    }
}

fn open_process(pid: u32) -> Result<Handle, u32> {
    // SAFETY: a plain handle-returning call.
    Handle::new(unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, pid) })
}

fn change_over(pipe: Handle) -> String {
    match Endpoint::new(pipe) {
        Ok(connection) => exchange(&connection, &message(1, &Command::ResetPresets {})),
        Err(code) => Outcome::Closed(code),
    }
    .text()
}

/// The window: uses the handle whose number it is told, and stays open until its input ends.
pub fn window() {
    let mut lines = std::io::stdin().lock().lines();
    let number = lines
        .next()
        .and_then(Result::ok)
        .and_then(|line| line.trim().parse::<usize>().ok())
        .unwrap_or_default();
    // SAFETY: a pseudo handle. The copy leaves the original open, so that others can take it.
    let own = unsafe { GetCurrentProcess() };
    let outcome = match copy_handle(own, number as HANDLE, own).and_then(Handle::new) {
        Ok(pipe) => change_over(pipe),
        Err(code) => format!("no_handle:{code}"),
    };
    println!("{}", json!({ "outcome": outcome }));
    for _ in lines {}
}

/// The elevated window: opens the control pipe itself and stays open until its input ends.
pub fn elevated_window(route: &Route) {
    let connection = route.open();
    let number = connection
        .as_ref()
        .map_or(0, |connection| connection.raw() as usize);
    println!("{}", json!({ "handle": number }));
    for _ in std::io::stdin().lock().lines() {}
}

/// The elevated helper: opens the control pipe and puts it into the window.
pub fn give(route: &Route, pid: u32, follow_caller: bool) {
    let mut route = route.clone();
    if follow_caller {
        route.quality |= SECURITY_CONTEXT_TRACKING;
    }
    let result = route
        .open()
        .map_err(|outcome| outcome.text())
        .and_then(|connection| {
            let window = open_process(pid).map_err(|code| format!("open_process:{code}"))?;
            // SAFETY: a pseudo handle.
            let own = unsafe { GetCurrentProcess() };
            copy_handle(own, connection.raw(), window.raw())
                .map_err(|code| format!("copy_handle:{code}"))
        });
    match result {
        Ok(handle) => println!("{}", json!({ "handle": handle as usize })),
        Err(error) => println!("{}", json!({ "error": error })),
    }
}

/// Another program: takes the handle out of the window and uses it.
pub fn take(pid: u32, number: usize) {
    // SAFETY: a pseudo handle.
    let own = unsafe { GetCurrentProcess() };
    let outcome = match open_process(pid) {
        Err(code) => format!("open_process:{code}"),
        Ok(window) => {
            match copy_handle(window.raw(), number as HANDLE, own).and_then(Handle::new) {
                Err(code) => format!("copy_handle:{code}"),
                Ok(pipe) => change_over(pipe),
            }
        }
    };
    println!("{}", json!({ "outcome": outcome }));
}

fn words(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_owned).collect()
}

struct Stage<'a> {
    program: &'a Path,
}

impl Stage<'_> {
    fn start(&self, account: Account, arguments: &str) -> Result<Child, u32> {
        Child::start(account, self.program, &words(arguments))
    }

    fn ask(&self, account: Account, arguments: &str) -> Result<Value, u32> {
        let (output, _) = self.start(account, arguments)?.finish();
        Ok(serde_json::from_str(output.trim()).unwrap_or(Value::String(output)))
    }

    /// The two other programs that try to use the handle of the window.
    fn thieves(&self, pid: u32, handle: u64) -> Result<Value, u32> {
        let arguments = format!("take --pid {pid} --handle {handle}");
        Ok(json!({
            "same_user": self.ask(Account::AdminUnelevated, &arguments)?["outcome"],
            "other_user": self.ask(Account::User, &arguments)?["outcome"],
        }))
    }

    fn passed_on(&self, tracking: &str) -> Result<Value, u32> {
        let mut window = self.start(Account::AdminUnelevated, "window")?;
        let given = self.ask(
            Account::Admin,
            &format!("give --pid {} --tracking {tracking}", window.pid),
        )?;
        let handle = given["handle"].as_u64().unwrap_or_default();
        let _ = window.say(&handle.to_string());
        let used: Value = serde_json::from_str(&window.hear()).unwrap_or(Value::Null);
        let others = self.thieves(window.pid, handle)?;
        window.finish();
        Ok(json!({ "given": given, "window": used["outcome"], "others": others }))
    }

    fn elevated(&self) -> Result<Value, u32> {
        let mut window = self.start(Account::Admin, "elevated-window")?;
        let opened: Value = serde_json::from_str(&window.hear()).unwrap_or(Value::Null);
        let handle = opened["handle"].as_u64().unwrap_or_default();
        let others = self.thieves(window.pid, handle)?;
        window.finish();
        Ok(json!({ "opened": opened, "others": others }))
    }
}

/// Plays all three ways of giving a window the right to change the policy. Needs `LocalSystem`.
pub fn compare(program: &Path) -> Result<Value, u32> {
    let stage = Stage { program };
    Ok(json!({
        "passed_on": stage.passed_on("static")?,
        "passed_on_with_tracking": stage.passed_on("dynamic")?,
        "elevated_window": stage.elevated()?,
    }))
}
