// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Brings the installed filters to a wanted set.
//!
//! Persistent filters and the filters of a pause need two sessions, because objects of a dynamic
//! session end with it, and a transaction belongs to one session. A change that touches both is
//! therefore two transactions. The order hides the time between them: the permits of a pause are
//! added before the other filters change and removed after them. With all other filters gone or
//! suspended, the permits alone decide nothing that the states before and after do not decide too.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use windows_sys::core::GUID;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_TYPE,
};

use crate::engine::{Engine, Failure, DEFAULT_SUBLAYER_WEIGHT};
use crate::filter::FilterSpec;
use crate::keys::{filter_key, guid_string};
use crate::policy::{pause_filters, Wanted};

/// Time between two notes of a process that waits to be killed.
const TRACE_INTERVAL: Duration = Duration::from_millis(200);

/// The two parts of a change, each with a transaction of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// The persistent filters of the profile.
    Filters,
    /// The dynamic filters of a pause.
    Permit,
}

impl Part {
    pub fn name(self) -> &'static str {
        match self {
            Part::Filters => "filters",
            Part::Permit => "permit",
        }
    }
}

/// Faults for one change, set by the test.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Drill {
    /// Step at which the process waits to be killed, such as `intent` or `filters-half`.
    pub hold: Option<String>,
    /// File in which the waiting process notes the time, to show until when it was there.
    pub trace: Option<PathBuf>,
    /// Part whose transaction gets a filter that Windows refuses.
    pub fail: Option<String>,
    /// Replaces every filter instead of only those that differ.
    pub wipe: bool,
    /// Makes every call on its own.
    pub no_transaction: bool,
    /// Changes the two parts in the order that leaves a gap.
    pub wrong_order: bool,
}

impl Drill {
    /// `hold:STEP`, `trace:FILE`, `fail:filters`, `fail:permit`, `wipe`, `no-transaction`, or
    /// `wrong-order`.
    pub fn arm(&mut self, word: &str) -> Result<(), String> {
        match word.split_once(':') {
            Some(("hold", step)) => self.hold = Some(step.to_owned()),
            Some(("trace", path)) => self.trace = Some(PathBuf::from(path)),
            Some(("fail", part)) => self.fail = Some(part.to_owned()),
            None if word == "wipe" => self.wipe = true,
            None if word == "no-transaction" => self.no_transaction = true,
            None if word == "wrong-order" => self.wrong_order = true,
            _ => return Err(format!("unknown drill {word}")),
        }
        Ok(())
    }

    /// Stops here for ever when the test asked for this step.
    pub fn reach(&self, step: &str) {
        if self.hold.as_deref() == Some(step) {
            println!("{}", json!({ "event": "held", "step": step }));
            loop {
                if let Some(path) = &self.trace {
                    // A missing note is seen by the test, so an error needs no handling here.
                    let _ = std::fs::write(path, poc_log::utc_timestamp());
                }
                std::thread::sleep(TRACE_INTERVAL);
            }
        }
    }

    fn reach_in(&self, part: Part, stage: &str) {
        if self.hold.is_some() {
            self.reach(&format!("{}-{stage}", part.name()));
        }
    }
}

/// A filter of this provider as Windows reports it.
#[derive(Clone, Copy)]
pub struct Installed {
    pub key: GUID,
    pub tag: Option<u64>,
    pub action: FWP_ACTION_TYPE,
}

/// The calls that turn the installed filters into the wanted ones.
pub struct Plan<'a> {
    pub delete: Vec<GUID>,
    pub add: Vec<&'a FilterSpec>,
    pub kept: usize,
}

impl<'a> Plan<'a> {
    pub fn new(installed: &[Installed], wanted: &'a [FilterSpec], wipe: bool) -> Plan<'a> {
        let mut missing: HashMap<String, &FilterSpec> = wanted
            .iter()
            .map(|spec| (guid_string(&filter_key(&spec.name)), spec))
            .collect();
        let mut delete = Vec::new();
        let mut kept = 0;
        for filter in installed {
            let key = guid_string(&filter.key);
            let same = !wipe
                && missing
                    .get(&key)
                    .is_some_and(|spec| filter.tag == spec.tag && filter.action == spec.action);
            if same {
                missing.remove(&key);
                kept += 1;
            } else {
                delete.push(filter.key);
            }
        }
        // In the order of the policy, so that two runs make the same calls.
        let add = wanted
            .iter()
            .filter(|spec| missing.contains_key(&guid_string(&filter_key(&spec.name))))
            .collect();
        Plan { delete, add, kept }
    }

    fn len(&self) -> usize {
        self.delete.len() + self.add.len()
    }

    /// Makes the calls; `half` runs after half of them.
    fn run(&self, session: &Engine, half: impl Fn()) -> Result<(), Failure> {
        let middle = self.len() / 2;
        for (index, key) in self.delete.iter().enumerate() {
            if index == middle {
                half();
            }
            session.delete_key(key)?;
        }
        for (index, spec) in (self.delete.len()..).zip(&self.add) {
            if index == middle {
                half();
            }
            session.add_spec(spec)?;
        }
        Ok(())
    }
}

/// What one transaction did, and how long it took.
pub struct Tally {
    part: Part,
    deleted: usize,
    added: usize,
    kept: usize,
    change_us: u64,
    commit_us: u64,
}

impl Tally {
    pub fn changes(&self) -> usize {
        self.deleted + self.added
    }

    pub fn to_json(&self) -> Value {
        json!({
            "part": self.part.name(),
            "deleted": self.deleted,
            "added": self.added,
            "kept": self.kept,
            "change_us": self.change_us,
            "commit_us": self.commit_us,
        })
    }
}

fn micros(since: Instant) -> u64 {
    u64::try_from(since.elapsed().as_micros()).unwrap_or(u64::MAX)
}

/// Provider and sublayer have to exist before the first permit of a pause.
fn ensure_objects() -> Result<(), Failure> {
    let session = Engine::open(false)?;
    session.begin()?;
    let result = session
        .setup(true, DEFAULT_SUBLAYER_WEIGHT)
        .and_then(|_| session.commit());
    if result.is_err() {
        session.abort();
    }
    result
}

/// The filters of this provider that belong to `part`; unknown ones count as persistent.
fn installed(session: &Engine, part: Part) -> Result<Vec<Installed>, Failure> {
    let permits: Vec<String> = pause_filters()
        .iter()
        .map(|spec| guid_string(&filter_key(&spec.name)))
        .collect();
    let mut filters = session.own_filters()?;
    filters.retain(|filter| permits.contains(&guid_string(&filter.key)) == (part == Part::Permit));
    Ok(filters)
}

fn rewrite(
    session: &Engine,
    (part, wanted): (Part, &[FilterSpec]),
    drill: &Drill,
) -> Result<Tally, Failure> {
    let started = Instant::now();
    let installed = installed(session, part)?;
    let plan = Plan::new(&installed, wanted, drill.wipe);
    if plan.len() > 0 && !session.dynamic {
        // Provider and sublayer, which the filters of both parts refer to.
        session.setup(true, DEFAULT_SUBLAYER_WEIGHT)?;
    }
    plan.run(session, || drill.reach_in(part, "half"))?;
    if drill.fail.as_deref() == Some(part.name()) {
        // No layer has this key, so Windows refuses the filter.
        let refused = FilterSpec::base(
            String::from("refused"),
            GUID::from_u128(1),
            FWP_ACTION_BLOCK,
        );
        session.add_spec(&refused)?;
    }
    if plan.len() > 0 {
        drill.reach_in(part, "ready");
    }
    Ok(Tally {
        part,
        deleted: plan.delete.len(),
        added: plan.add.len(),
        kept: plan.kept,
        change_us: micros(started),
        commit_us: 0,
    })
}

/// Brings one part to its wanted filters. On failure nothing of it has changed.
fn exchange(
    session: &Engine,
    wanted: (Part, &[FilterSpec]),
    drill: &Drill,
) -> Result<Tally, Failure> {
    if drill.no_transaction {
        return rewrite(session, wanted, drill);
    }
    session.begin()?;
    let committed = rewrite(session, wanted, drill).and_then(|mut tally| {
        if tally.changes() == 0 {
            session.abort();
            return Ok(tally);
        }
        let started = Instant::now();
        session.commit()?;
        tally.commit_us = micros(started);
        drill.reach_in(wanted.0, "committed");
        Ok(tally)
    });
    if committed.is_err() {
        session.abort();
    }
    committed
}

/// The persistent filters, in a session that ends with the change.
fn exchange_filters(wanted: &[FilterSpec], drill: &Drill) -> Result<Tally, Failure> {
    let session = Engine::open(false)?;
    exchange(&session, (Part::Filters, wanted), drill)
}

/// The sessions of the engine.
///
/// Windows cleans up after a killed process session by session, the one opened last first, and
/// cleaning a session that has filters or subscriptions waits for the transaction lock. If an earlier
/// session holds that lock, the cleanup never comes to it: a pause goes on, and no program can change
/// filters any more (measured with `crash` and `lock`). So a transaction always belongs to the session
/// that was opened last:
/// 1. `listener` stays open and makes no changes.
/// 2. `pause` exists while a pause does; its filters end with it.
/// 3. Persistent filters are changed in a session of their own that is closed right after.
pub struct Sessions {
    pub listener: Engine,
    pause: RefCell<Option<Engine>>,
    permits: Vec<FilterSpec>,
}

impl Sessions {
    pub fn open() -> Result<Sessions, Failure> {
        Ok(Sessions {
            listener: Engine::open(false)?,
            pause: RefCell::new(None),
            permits: pause_filters(),
        })
    }

    /// The permits of a pause, in the session that lasts as long as the pause.
    fn exchange_permits(&self, pausing: bool, drill: &Drill) -> Result<Tally, Failure> {
        let mut pause = self.pause.borrow_mut();
        let known = pause.take();
        let lasted = known.is_some();
        let session = match known {
            Some(session) => session,
            // Without a pause there is normally nothing to do, unless another program added a filter
            // under the key of a permit.
            None => Engine::open(pausing)?,
        };
        let wanted = if pausing { &self.permits[..] } else { &[] };
        let tally = exchange(&session, (Part::Permit, wanted), drill);
        // A failed exchange has changed nothing, so a pause that lasted goes on.
        let goes_on = if tally.is_ok() { pausing } else { lasted };
        if goes_on {
            *pause = Some(session);
        }
        tally
    }

    /// Brings both parts to what is wanted. When the second part fails, the first one has already
    /// changed, and the caller has to go back.
    pub fn converge(&self, wanted: &Wanted, drill: &Drill) -> Result<Vec<Tally>, Failure> {
        if wanted.pausing {
            ensure_objects()?;
        }
        if wanted.pausing == drill.wrong_order {
            let first = exchange_filters(wanted.filters, drill)?;
            Ok(vec![first, self.exchange_permits(wanted.pausing, drill)?])
        } else {
            let first = self.exchange_permits(wanted.pausing, drill)?;
            Ok(vec![first, exchange_filters(wanted.filters, drill)?])
        }
    }

    /// The number of installed filters, and of the calls that would bring them to what is wanted.
    pub fn differences(&self, wanted: &Wanted) -> Result<(usize, usize), Failure> {
        let permits = if wanted.pausing {
            &self.permits[..]
        } else {
            &[]
        };
        let mut differences = 0;
        let mut total = 0;
        for (part, wanted) in [(Part::Filters, wanted.filters), (Part::Permit, permits)] {
            let installed = installed(&self.listener, part)?;
            differences += Plan::new(&installed, wanted, false).len();
            total += installed.len();
        }
        Ok((total, differences))
    }
}
