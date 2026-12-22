// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! The result file: `name key=value key=value` per line, the same format as in `skeleton-cpp`.

use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::Write as _;

use poc_win::filetime_ticks;
use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::SystemInformation::GetSystemTimePreciseAsFileTime;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

const TICKS_PER_US: u64 = 10;

pub struct Report {
    file: Option<File>,
}

impl Report {
    /// Appends to `path`; without a path the lines are discarded.
    pub fn open(path: Option<&str>) -> Report {
        let file = path.and_then(|p| OpenOptions::new().create(true).append(true).open(p).ok());
        Report { file }
    }

    pub fn line(&mut self, name: &str, values: &[(&str, u64)]) {
        let mut text = String::from(name);
        for (key, value) in values {
            let _ = write!(text, " {key}={value}");
        }
        if let Some(file) = &mut self.file {
            let _ = writeln!(file, "{text}");
        }
    }

    /// The line a test waits for: everything is set up and the first paint is done.
    pub fn ready(&mut self) {
        self.line("ready", &[("startup_us", since_process_start_us())]);
    }
}

/// Time since Windows created this process.
fn since_process_start_us() -> u64 {
    let (mut created, mut exited) = (FILETIME::default(), FILETIME::default());
    let (mut kernel, mut user) = (FILETIME::default(), FILETIME::default());
    let mut now = FILETIME::default();
    // SAFETY: the pseudo handle is always valid; all out-pointers are valid locals.
    unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &raw mut created,
            &raw mut exited,
            &raw mut kernel,
            &raw mut user,
        );
        GetSystemTimePreciseAsFileTime(&raw mut now);
    }
    filetime_ticks(now).saturating_sub(filetime_ticks(created)) / TICKS_PER_US
}
