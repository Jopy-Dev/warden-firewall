// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Resource use of this process and of the whole system, and latency statistics with fixed memory.

use std::mem::zeroed;

use poc_win::last_error;
use serde_json::{json, Value};
use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::ProcessStatus::{
    K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
};
use windows_sys::Win32::System::SystemInformation::GetSystemTimePreciseAsFileTime;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes, GetSystemTimes};

use crate::engine::Failure;

/// `FILETIME` counts 100 ns ticks.
const TICKS_PER_US: u64 = 10;
const TICKS_PER_MS: u64 = 10_000;
/// Histogram resolution and range: 100 us steps up to 2 s, the longest delay an event may have.
const BUCKET_US: u64 = 100;
const BUCKETS: usize = 20_000;

const EMPTY_TIME: FILETIME = FILETIME {
    dwLowDateTime: 0,
    dwHighDateTime: 0,
};

pub fn ticks(time: FILETIME) -> u64 {
    (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
}

/// Microseconds from an event's `FILETIME` ticks until now; 0 when the event clock is ahead.
pub fn age_us(event_ticks: u64) -> u64 {
    let mut now = EMPTY_TIME;
    // SAFETY: valid out-pointer.
    unsafe { GetSystemTimePreciseAsFileTime(&raw mut now) };
    ticks(now).saturating_sub(event_ticks) / TICKS_PER_US
}

/// CPU time and memory of this process.
#[derive(Clone, Copy)]
pub struct Usage {
    cpu_ms: u64,
    private_bytes: usize,
    peak_private_bytes: usize,
}

impl Usage {
    pub fn now() -> Result<Usage, Failure> {
        let (mut created, mut exited) = (EMPTY_TIME, EMPTY_TIME);
        let (mut kernel, mut user) = (EMPTY_TIME, EMPTY_TIME);
        // SAFETY: the pseudo handle is always valid and all out-pointers are locals.
        let ok = unsafe {
            GetProcessTimes(
                GetCurrentProcess(),
                &raw mut created,
                &raw mut exited,
                &raw mut kernel,
                &raw mut user,
            )
        };
        if ok == 0 {
            return Err(Failure {
                api: "GetProcessTimes",
                code: last_error(),
            });
        }
        let size = u32::try_from(size_of::<PROCESS_MEMORY_COUNTERS_EX>()).unwrap_or(0);
        // SAFETY: a zeroed counter structure is valid; `cb` tells the call its real size.
        let mut memory: PROCESS_MEMORY_COUNTERS_EX = unsafe { zeroed() };
        memory.cb = size;
        // SAFETY: the EX structure starts with PROCESS_MEMORY_COUNTERS and `size` covers all of it.
        let ok = unsafe {
            K32GetProcessMemoryInfo(
                GetCurrentProcess(),
                (&raw mut memory).cast::<PROCESS_MEMORY_COUNTERS>(),
                size,
            )
        };
        if ok == 0 {
            return Err(Failure {
                api: "K32GetProcessMemoryInfo",
                code: last_error(),
            });
        }
        Ok(Usage {
            cpu_ms: (ticks(kernel) + ticks(user)) / TICKS_PER_MS,
            private_bytes: memory.PrivateUsage,
            peak_private_bytes: memory.PeakPagefileUsage,
        })
    }

    /// Use since `start`: CPU time spent, and private memory before, after, and at its peak.
    pub fn since(self, start: Usage) -> Value {
        json!({
            "cpu_ms": self.cpu_ms.saturating_sub(start.cpu_ms),
            "private_bytes_start": start.private_bytes,
            "private_bytes_end": self.private_bytes,
            "private_bytes_peak": self.peak_private_bytes,
        })
    }
}

/// Busy CPU time of all processors since boot, in milliseconds.
pub fn system_busy_ms() -> u64 {
    let (mut idle, mut kernel, mut user) = (EMPTY_TIME, EMPTY_TIME, EMPTY_TIME);
    // SAFETY: all out-pointers are locals. On failure they stay 0 and the result is 0.
    unsafe { GetSystemTimes(&raw mut idle, &raw mut kernel, &raw mut user) };
    // Kernel time includes idle time.
    (ticks(kernel) + ticks(user)).saturating_sub(ticks(idle)) / TICKS_PER_MS
}

/// Latency counts in fixed-size buckets, so that a long run does not grow the process.
pub struct Histogram {
    buckets: Vec<u32>,
    count: u64,
    max_us: u64,
}

impl Histogram {
    pub fn new() -> Histogram {
        Histogram {
            buckets: vec![0; BUCKETS],
            count: 0,
            max_us: 0,
        }
    }

    pub fn record(&mut self, us: u64) {
        let index = usize::try_from(us / BUCKET_US).unwrap_or(usize::MAX);
        self.buckets[index.min(BUCKETS - 1)] += 1;
        self.count += 1;
        self.max_us = self.max_us.max(us);
    }

    /// Upper bound of the bucket that holds the given percentile; `None` without samples.
    pub fn percentile_us(&self, percent: u64) -> Option<u64> {
        let rank = (self.count * percent).div_ceil(100).max(1);
        let mut seen = 0;
        self.buckets
            .iter()
            .zip(1u64..)
            .find_map(|(bucket, position)| {
                seen += u64::from(*bucket);
                (seen >= rank).then_some(position * BUCKET_US)
            })
    }

    pub fn to_json(&self) -> Value {
        json!({
            "count": self.count,
            "p50": self.percentile_us(50),
            "p99": self.percentile_us(99),
            "max": self.max_us,
        })
    }
}
