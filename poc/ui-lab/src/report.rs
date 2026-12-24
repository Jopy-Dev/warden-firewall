// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Lines for the test that measures the program: `ready` with the time to the first complete
//! picture, and `end` with counters.

use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::Write as _;

use windows::Win32::Foundation::FILETIME;
use windows::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};
use windows::Win32::System::SystemInformation::GetSystemTimePreciseAsFileTime;
use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

const TICKS_PER_US: u64 = 10;
const US_PER_SECOND: i64 = 1_000_000;

pub struct Report {
    path: Option<String>,
    /// Time of each paint in microseconds.
    pub paints: Vec<u32>,
}

impl Report {
    pub fn new(path: Option<&str>) -> Report {
        Report {
            path: path.map(String::from),
            paints: Vec::new(),
        }
    }

    pub fn line(&self, name: &str, values: &[(&str, u64)]) {
        let Some(path) = &self.path else {
            return;
        };
        let mut text = String::from(name);
        for (key, value) in values {
            let _ = write!(text, " {key}={value}");
        }
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(file, "{text}");
        }
    }

    pub fn ready(&self) {
        self.line("ready", &[("startup_us", since_start_us())]);
    }

    /// The paint time that this share of all paints stays under.
    pub fn percentile(&self, percent: usize) -> u64 {
        let mut sorted = self.paints.clone();
        sorted.sort_unstable();
        let at = (sorted.len() * percent / 100).min(sorted.len().saturating_sub(1));
        sorted.get(at).copied().map_or(0, u64::from)
    }
}

fn ticks(time: FILETIME) -> u64 {
    (u64::from(time.dwHighDateTime) << u32::BITS) | u64::from(time.dwLowDateTime)
}

/// Time since Windows created this process.
fn since_start_us() -> u64 {
    let mut times = [FILETIME::default(); 4];
    let [created, exited, kernel, user] = &mut times;
    // SAFETY: the pseudo handle is always valid; the out-pointers are valid locals.
    let now = unsafe {
        let _ = GetProcessTimes(GetCurrentProcess(), created, exited, kernel, user);
        GetSystemTimePreciseAsFileTime()
    };
    ticks(now).saturating_sub(ticks(times[0])) / TICKS_PER_US
}

/// A clock for short times, in microseconds.
pub fn clock_us() -> i64 {
    let (mut now, mut frequency) = (0, 1);
    // SAFETY: the out-pointers are valid locals; both calls cannot fail on this version of Windows.
    unsafe {
        let _ = QueryPerformanceCounter(&raw mut now);
        let _ = QueryPerformanceFrequency(&raw mut frequency);
    }
    now * US_PER_SECOND / frequency.max(1)
}
