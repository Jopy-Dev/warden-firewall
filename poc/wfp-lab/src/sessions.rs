// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Measures what one session may do with the objects of another, because the lifetime of a pause and
//! the recovery command depend on it. Every filter here blocks an address that nobody contacts.
//!
//! `crash` leaves a transaction and a dynamic filter open until it is killed, and `lock` measures how
//! long Windows then needs to clean up.

use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};
use windows_sys::core::GUID;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_BLOCK,
};

use crate::address::parse_subnet;
use crate::engine::{Engine, Failure, DEFAULT_SUBLAYER_WEIGHT};
use crate::filter::FilterSpec;

/// An address of the range that is reserved for benchmarks (RFC 2544).
const UNUSED_ADDRESS: &str = "198.18.255.254";

fn harmless(name: &str, persistent: bool) -> FilterSpec {
    FilterSpec {
        persistent,
        remote: parse_subnet(UNUSED_ADDRESS).into_iter().collect(),
        ..FilterSpec::base(
            name.to_owned(),
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWP_ACTION_BLOCK,
        )
    }
}

fn outcome<T>(result: Result<T, Failure>) -> Value {
    match result {
        Ok(_) => Value::from("ok"),
        Err(failure) => failure.to_json(),
    }
}

/// Deletes and adds a filter with the same key inside one transaction.
fn replace(session: &Engine, spec: &FilterSpec) -> Result<(), Failure> {
    session.begin()?;
    let result = session
        .delete_filter(&spec.name)
        .and_then(|_| session.add_spec(spec))
        .and_then(|()| session.commit());
    if result.is_err() {
        session.abort();
    }
    result
}

/// Runs `list` and reports how many filters it found, and how long it took.
fn timed(list: impl Fn() -> Result<usize, Failure>) -> Value {
    let started = Instant::now();
    match list() {
        Ok(count) => json!({ "filters": count, "us": started.elapsed().as_micros() }),
        Err(failure) => failure.to_json(),
    }
}

/// Compares ways to find the filters of one provider.
fn compare_lists(session: &Engine) -> Value {
    let any_layer = || {
        let mut count = 0;
        session.for_each_own_filter(GUID::from_u128(0), |_| count += 1)?;
        Ok(count)
    };
    json!({
        "every filter of Windows": timed(|| session.other_filters().map(|filters| filters.len())),
        "own filters, one request per layer": timed(|| session.own_filters().map(|filters| filters.len())),
        "own filters, one request without a layer": timed(any_layer),
    })
}

/// Tries each action once and reports what Windows answers; removes its filters again.
pub fn run() -> Result<Value, Failure> {
    let (fixed, dynamic) = (Engine::open(false)?, Engine::open(true)?);
    let other = Engine::open(true)?;
    fixed.setup(true, DEFAULT_SUBLAYER_WEIGHT)?;
    let persistent = harmless("sessions-persistent", true);
    let temporary = harmless("sessions-dynamic", false);
    fixed.add_spec(&persistent)?;
    dynamic.add_spec(&temporary)?;
    let mut results = Map::new();
    let mut note = |action: &str, value: Value| results.insert(action.to_owned(), value);
    note(
        "dynamic session adds a persistent filter",
        outcome(dynamic.add_spec(&harmless("sessions-mixed", true))),
    );
    note(
        "dynamic session deletes a persistent filter",
        outcome(dynamic.delete_filter(&persistent.name)),
    );
    // Windows may have allowed it; the actions below need the filter.
    note(
        "the persistent filter is still there and cannot be added twice",
        outcome(fixed.add_spec(&persistent)),
    );
    note(
        "normal session deletes a dynamic filter",
        outcome(fixed.delete_filter(&temporary.name)),
    );
    note(
        "other dynamic session deletes a dynamic filter",
        outcome(other.delete_filter(&temporary.name)),
    );
    note(
        "one transaction replaces a filter under the same key",
        outcome(replace(&fixed, &persistent)),
    );
    note("ways to list", compare_lists(&fixed));
    let visible = fixed.own_filters()?.len();
    note("own filters that a normal session lists", json!(visible));
    drop(dynamic);
    let names: Vec<Value> = fixed
        .list_filters(false)?
        .into_iter()
        .map(|filter| filter["name"].clone())
        .collect();
    note(
        "own filters left after the dynamic session ended",
        Value::from(names),
    );
    note("clean up", outcome(fixed.delete_filter(&persistent.name)));
    Ok(Value::Object(results))
}

/// Which sessions a process has when it is killed in the middle of a change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// One session for persistent and one for dynamic filters, opened in this order.
    FixedFirst,
    /// The same two sessions, opened the other way round.
    DynamicFirst,
    /// One dynamic session for both.
    Single,
}

impl Layout {
    pub fn parse(text: &str) -> Option<Layout> {
        match text {
            "fixed-first" => Some(Layout::FixedFirst),
            "dynamic-first" => Some(Layout::DynamicFirst),
            "single" => Some(Layout::Single),
            _ => None,
        }
    }
}

const CRASH_PERMIT: &str = "crash-dynamic";

/// Adds a dynamic filter, begins a transaction for a persistent one, and waits to be killed.
pub fn crash(layout: Layout, wait_ms: u32) -> Result<Value, Failure> {
    let open_dynamic = || Engine::open_with_wait(true, wait_ms);
    let (fixed, dynamic) = match layout {
        Layout::FixedFirst => {
            let fixed = Engine::open(false)?;
            (Some(fixed), open_dynamic()?)
        }
        Layout::DynamicFirst => {
            let dynamic = open_dynamic()?;
            (Some(Engine::open(false)?), dynamic)
        }
        Layout::Single => (None, open_dynamic()?),
    };
    dynamic.add_spec(&harmless(CRASH_PERMIT, false))?;
    let changing = fixed.as_ref().unwrap_or(&dynamic);
    changing.begin()?;
    changing.add_spec(&harmless("crash-persistent", true))?;
    println!("{}", json!({ "event": "ready" }));
    loop {
        std::thread::park();
    }
}

/// Tries to get the transaction lock until it does and the filter of [`crash`] is gone.
pub fn lock(wait_ms: u32, seconds: u64) -> Result<Value, Failure> {
    let started = Instant::now();
    let session = Engine::open_with_wait(false, wait_ms)?;
    let opened_ms = started.elapsed().as_millis();
    let mut refusals = Vec::new();
    let mut clean_after_ms = None;
    while clean_after_ms.is_none() && started.elapsed() < Duration::from_secs(seconds) {
        if let Err(failure) = session.begin() {
            refusals.push(failure.to_json());
            continue;
        }
        let filters = session.list_filters(false)?;
        session.abort();
        if !filters.iter().any(|filter| filter["name"] == CRASH_PERMIT) {
            clean_after_ms = Some(started.elapsed().as_millis());
        }
    }
    Ok(json!({
        "clean_after_ms": clean_after_ms,
        "opened_ms": opened_ms,
        "refusals": refusals.len(),
        "refusal": refusals.first(),
    }))
}
