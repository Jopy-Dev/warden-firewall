// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! WFP net events and filter change notifications: what they contain, how late they arrive, and
//! what receiving them costs.
//!
//! The callback copies the fields a monitor needs into a bounded queue; the main thread counts them
//! by filter and looks each filter up once. When the queue is full, events are dropped and counted.
//! Samples hold application paths and addresses, so run this only in a disposable environment.

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::mem::zeroed;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use poc_log::Logger;
use serde_json::{json, Value};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineGetOption0, FwpmEngineSetOption0, FwpmFilterGetById0, FwpmFilterSubscribeChanges0,
    FwpmFilterUnsubscribeChanges0, FwpmNetEventSubscribe4, FwpmNetEventUnsubscribe0,
    FWPM_CHANGE_ADD, FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS, FWPM_FILTER0, FWPM_FILTER_CHANGE0,
    FWPM_FILTER_SUBSCRIPTION0, FWPM_NET_EVENT5, FWPM_NET_EVENT_SUBSCRIPTION0,
    FWPM_SUBSCRIPTION_FLAG_NOTIFY_ON_ADD, FWPM_SUBSCRIPTION_FLAG_NOTIFY_ON_DELETE, FWP_UINT32,
    FWP_VALUE0,
};

use crate::engine::{check, free_entries, Engine, Failure};
use crate::keys::{guid_string, layer_name};
use crate::net_event::{copy_event, describe_event, identity, kind_name, NetEvent, Source};
use crate::stats::{Histogram, Usage};

/// Filter change notifications kept for the report.
const MAX_CHANGES: usize = 64;

pub struct EventOptions {
    pub seconds: u64,
    /// Value for `FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS` during the run; restored afterwards.
    pub keywords: Option<u32>,
    pub queue: usize,
    /// Extra time per callback, to see what a slow subscriber does to BFE.
    pub callback_delay: Duration,
}

struct Shared {
    sender: SyncSender<NetEvent>,
    received: AtomicU64,
    dropped: AtomicU64,
    callback_delay: Duration,
    changes: Mutex<Vec<Value>>,
}

unsafe extern "system" fn on_net_event(context: *mut c_void, event: *const FWPM_NET_EVENT5) {
    // SAFETY: `context` is the leaked Arc<Shared> from `subscribe`; BFE passes a valid event.
    let (shared, event) = unsafe { (&*context.cast::<Shared>(), &*event) };
    shared.received.fetch_add(1, Ordering::Relaxed);
    if shared.sender.try_send(copy_event(event)).is_err() {
        shared.dropped.fetch_add(1, Ordering::Relaxed);
    }
    if !shared.callback_delay.is_zero() {
        std::thread::sleep(shared.callback_delay);
    }
}

unsafe extern "system" fn on_filter_change(
    context: *mut c_void,
    change: *const FWPM_FILTER_CHANGE0,
) {
    // SAFETY: as in `on_net_event`.
    let (shared, change) = unsafe { (&*context.cast::<Shared>(), &*change) };
    let mut changes = shared
        .changes
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if changes.len() < MAX_CHANGES {
        let kind = if change.changeType == FWPM_CHANGE_ADD {
            "add"
        } else {
            "delete"
        };
        changes.push(json!({
            "ts": poc_log::utc_timestamp(),
            "change": kind,
            "filter_id": change.filterId,
            "filter_key": guid_string(&change.filterKey),
        }));
    }
}

struct Subscriptions {
    events: HANDLE,
    changes: HANDLE,
}

fn subscribe(engine: &Engine, shared: &Arc<Shared>) -> Result<Subscriptions, Failure> {
    // Leaked on purpose: the documentation does not say whether a callback can still run after the
    // unsubscribe call returns.
    let context = Arc::into_raw(Arc::clone(shared)).cast::<c_void>();
    let mut handles = Subscriptions {
        events: null_mut(),
        changes: null_mut(),
    };
    // SAFETY: zeroed subscriptions mean "all events" and "all filters"; the context outlives them.
    unsafe {
        let events: FWPM_NET_EVENT_SUBSCRIPTION0 = zeroed();
        check(
            "FwpmNetEventSubscribe4",
            FwpmNetEventSubscribe4(
                engine.handle,
                &raw const events,
                Some(on_net_event),
                context,
                &raw mut handles.events,
            ),
        )?;
        let mut changes: FWPM_FILTER_SUBSCRIPTION0 = zeroed();
        changes.flags =
            FWPM_SUBSCRIPTION_FLAG_NOTIFY_ON_ADD | FWPM_SUBSCRIPTION_FLAG_NOTIFY_ON_DELETE;
        check(
            "FwpmFilterSubscribeChanges0",
            FwpmFilterSubscribeChanges0(
                engine.handle,
                &raw const changes,
                Some(on_filter_change),
                context,
                &raw mut handles.changes,
            ),
        )?;
    }
    Ok(handles)
}

fn unsubscribe(engine: &Engine, handles: &Subscriptions) {
    // SAFETY: both handles came from `subscribe` with this engine session.
    unsafe {
        FwpmNetEventUnsubscribe0(engine.handle, handles.events);
        FwpmFilterUnsubscribeChanges0(engine.handle, handles.changes);
    }
}

fn keywords(engine: &Engine) -> Result<u32, Failure> {
    let mut value: *mut FWP_VALUE0 = null_mut();
    // SAFETY: valid engine handle and out-pointer; BFE allocates the value.
    check("FwpmEngineGetOption0", unsafe {
        FwpmEngineGetOption0(
            engine.handle,
            FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS,
            &raw mut value,
        )
    })?;
    // SAFETY: the option is documented as FWP_UINT32.
    let keywords = unsafe { (*value).Anonymous.uint32 };
    free_entries(value.cast());
    Ok(keywords)
}

/// Sets a system-wide option that Windows keeps across restarts, so callers must restore it.
fn set_keywords(engine: &Engine, keywords: u32) -> Result<(), Failure> {
    // SAFETY: a zeroed value is valid; the type tag matches the member that is set.
    let mut value: FWP_VALUE0 = unsafe { zeroed() };
    value.r#type = FWP_UINT32;
    value.Anonymous.uint32 = keywords;
    // SAFETY: valid engine handle and value.
    check("FwpmEngineSetOption0", unsafe {
        FwpmEngineSetOption0(
            engine.handle,
            FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS,
            &raw const value,
        )
    })
}

fn optional_guid(guid: *const GUID) -> Option<String> {
    // SAFETY: BFE key pointers are null or point into the filter that is being read.
    unsafe { guid.as_ref() }.map(guid_string)
}

/// Name and owner of the filter an event refers to.
fn filter_by_id(engine: &Engine, id: u64) -> Value {
    let mut filter: *mut FWPM_FILTER0 = null_mut();
    // SAFETY: valid engine handle and out-pointer; BFE allocates the filter.
    let code = unsafe { FwpmFilterGetById0(engine.handle, id, &raw mut filter) };
    if code != 0 {
        return json!({ "error": poc_log::error_value(code) });
    }
    // SAFETY: the call succeeded, so `filter` is valid until it is freed below.
    let description = unsafe {
        json!({
            "name": poc_win::from_wide((*filter).displayData.name),
            "filter_key": guid_string(&(*filter).filterKey),
            "layer": layer_name(&(*filter).layerKey),
            "sublayer_key": guid_string(&(*filter).subLayerKey),
            "provider_key": optional_guid((*filter).providerKey),
        })
    };
    free_entries(filter.cast());
    description
}

/// Most programs and users listed per filter; events of further ones are only counted.
const MAX_IDENTITIES: usize = 16;

struct SourceTally {
    count: u64,
    /// Events by program and user.
    identities: BTreeMap<(String, Option<String>), u64>,
    filter: Value,
    first: Value,
    age: Histogram,
}

type Tally = BTreeMap<Source, SourceTally>;

fn count_event(sources: &mut Tally, engine: &Engine, event: &NetEvent) {
    let entry = sources.entry(event.source).or_insert_with(|| SourceTally {
        count: 0,
        identities: BTreeMap::new(),
        filter: filter_by_id(engine, event.source.filter_id),
        first: describe_event(event),
        age: Histogram::new(),
    });
    entry.count += 1;
    let identity = identity(event);
    if entry.identities.len() < MAX_IDENTITIES || entry.identities.contains_key(&identity) {
        *entry.identities.entry(identity).or_default() += 1;
    }
    entry.age.record(event.age_us);
}

/// Counts events by source until `deadline`.
fn tally(receiver: &Receiver<NetEvent>, engine: &Engine, deadline: Instant) -> Tally {
    let mut sources = Tally::new();
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        // The sender lives as long as the leaked context, so an error can only mean "timed out".
        let Ok(event) = receiver.recv_timeout(left) else {
            break;
        };
        count_event(&mut sources, engine, &event);
    }
    sources
}

fn describe_identities(tally: &SourceTally) -> Vec<Value> {
    tally
        .identities
        .iter()
        .map(|((app, user), count)| json!({ "app": app, "user": user, "count": count }))
        .collect()
}

fn describe_sources(sources: &Tally) -> Vec<Value> {
    sources
        .iter()
        .map(|(source, tally)| {
            json!({
                "type": kind_name(source.kind),
                "filter_id": source.filter_id,
                "layer_id": source.layer_id,
                "protocol": source.protocol,
                "loopback": source.loopback,
                "count": tally.count,
                "identities": describe_identities(tally),
                "filter": tally.filter,
                "first": tally.first,
                "age_us": tally.age.to_json(),
            })
        })
        .collect()
}

/// Receives events for `options.seconds` and reports their content, delay, and cost.
pub fn run(options: &EventOptions, log: &Logger) -> Result<Value, Failure> {
    // Engine options cannot be set in a dynamic session, and this command adds no objects.
    let engine = Engine::open(false)?;
    let original = keywords(&engine)?;
    if let Some(wanted) = options.keywords {
        set_keywords(&engine, wanted)?;
    }
    let (sender, receiver) = sync_channel(options.queue);
    let shared = Arc::new(Shared {
        sender,
        received: AtomicU64::new(0),
        dropped: AtomicU64::new(0),
        callback_delay: options.callback_delay,
        changes: Mutex::new(Vec::new()),
    });
    let handles = subscribe(&engine, &shared)?;
    let start = Usage::now()?;
    log.event(
        "events.ready",
        "ok",
        json!({ "keywords_at_start": original }),
    );

    let deadline = Instant::now() + Duration::from_secs(options.seconds);
    let mut sources = tally(&receiver, &engine, deadline);
    let usage = Usage::now()?.since(start);
    unsubscribe(&engine, &handles);
    for event in receiver.try_iter() {
        count_event(&mut sources, &engine, &event);
    }
    if options.keywords.is_some() {
        set_keywords(&engine, original)?;
    }
    let changes = shared
        .changes
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    Ok(json!({
        "seconds": options.seconds,
        "queue": options.queue,
        "keywords_at_start": original,
        "keywords_at_end": keywords(&engine)?,
        "received": shared.received.load(Ordering::Relaxed),
        "dropped_by_queue": shared.dropped.load(Ordering::Relaxed),
        "usage": usage,
        "sources": describe_sources(&sources),
        "filter_changes": changes,
    }))
}
