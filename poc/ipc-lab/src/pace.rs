// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! A speed limit: so many units per second, and how long the next one has to wait.

use std::time::{Duration, Instant};

const ONE_SECOND: Duration = Duration::from_secs(1);

pub struct Pace {
    per_second: u32,
    since: Instant,
    used: u32,
}

impl Pace {
    /// `per_second` 0 means no limit.
    pub fn new(per_second: u32, now: Instant) -> Pace {
        Pace {
            per_second,
            since: now,
            used: 0,
        }
    }

    /// How long the next unit has to wait; zero while the current second has room for it.
    pub fn delay(&mut self, now: Instant) -> Duration {
        let age = now.saturating_duration_since(self.since);
        if age >= ONE_SECOND {
            self.since = now;
            self.used = 0;
        }
        self.used = self.used.saturating_add(1);
        if self.per_second == 0 || self.used <= self.per_second {
            Duration::ZERO
        } else {
            ONE_SECOND.saturating_sub(age)
        }
    }
}
