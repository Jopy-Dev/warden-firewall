// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! The engine part: receives WFP net events and keeps the newest ones, next to the service list.
//!
//! The callback copies an event into a bounded queue; one thread moves it into the history. Nothing
//! runs while no event arrives. The engine only reads: it adds no filter and changes no option.

use std::ffi::c_void;
use std::mem::zeroed;
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::time::Duration;

use poc_win::filetime_ticks;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmNetEventSubscribe4, FwpmNetEventUnsubscribe0,
    FWPM_NET_EVENT5, FWPM_NET_EVENT_HEADER3, FWPM_NET_EVENT_SUBSCRIPTION0,
    FWPM_NET_EVENT_TYPE_CLASSIFY_DROP, FWPM_SESSION0, FWP_IP_VERSION_V4,
};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_DEFAULT;

use crate::history::{History, Record};
use crate::queue::BoundedQueue;
use crate::report::Report;
use crate::services;

/// Events waiting between the callback and the history thread.
const QUEUE_LIMIT: usize = 4096;

struct Event {
    record: Record,
    app_id: Vec<u8>,
}

type Queue = BoundedQueue<Event>;

/// Local and remote address; IPv4 in network byte order in the first four bytes.
fn addresses(header: &FWPM_NET_EVENT_HEADER3) -> ([u8; 16], [u8; 16]) {
    // SAFETY: the IP version selects the union member; both members are plain data.
    unsafe {
        if header.ipVersion == FWP_IP_VERSION_V4 {
            let mut pair = ([0u8; 16], [0u8; 16]);
            pair.0[..4].copy_from_slice(&header.Anonymous1.localAddrV4.to_be_bytes());
            pair.1[..4].copy_from_slice(&header.Anonymous2.remoteAddrV4.to_be_bytes());
            pair
        } else {
            (
                header.Anonymous1.localAddrV6.byteArray16,
                header.Anonymous2.remoteAddrV6.byteArray16,
            )
        }
    }
}

fn copy_event(event: &FWPM_NET_EVENT5) -> Event {
    let header = &event.header;
    let (local, remote) = addresses(header);
    let mut record = Record {
        time: filetime_ticks(header.timeStamp),
        local,
        remote,
        local_port: header.localPort,
        remote_port: header.remotePort,
        protocol: header.ipProtocol,
        kind: u8::try_from(event.r#type).unwrap_or(u8::MAX),
        ..Record::default()
    };
    if event.r#type == FWPM_NET_EVENT_TYPE_CLASSIFY_DROP {
        // SAFETY: the type tag selects this union member, and BFE passes a valid pointer for it.
        let drop = unsafe { &*event.Anonymous.classifyDrop };
        record.filter_id = drop.filterId;
        record.layer = drop.layerId;
    }
    let app_id = if header.appId.data.is_null() {
        Vec::new()
    } else {
        // SAFETY: BFE passes `size` readable bytes at `data` for the duration of the callback.
        unsafe { std::slice::from_raw_parts(header.appId.data, header.appId.size as usize) }
            .to_vec()
    };
    Event { record, app_id }
}

unsafe extern "system" fn on_net_event(context: *mut c_void, event: *const FWPM_NET_EVENT5) {
    // SAFETY: `context` is the leaked Arc<Queue> from `Subscription::open`; BFE passes a valid event.
    let (queue, event) = unsafe { (&*context.cast::<Queue>(), &*event) };
    queue.push(copy_event(event));
}

fn check(code: u32) -> Result<(), u32> {
    if code == 0 {
        Ok(())
    } else {
        Err(code)
    }
}

/// An open filtering engine session that receives net events.
struct Subscription {
    engine: HANDLE,
    events: HANDLE,
}

impl Subscription {
    fn open(queue: &Arc<Queue>) -> Result<Subscription, u32> {
        let mut subscription = Subscription {
            engine: null_mut(),
            events: null_mut(),
        };
        // Leaked on purpose: a callback may still run while the subscription is being closed.
        let context = Arc::into_raw(Arc::clone(queue)).cast::<c_void>();
        // SAFETY: a zeroed session and a zeroed subscription mean "default" and "all events"; the
        // out-pointers are valid, and the context outlives the process.
        unsafe {
            let session: FWPM_SESSION0 = zeroed();
            check(FwpmEngineOpen0(
                null(),
                RPC_C_AUTHN_DEFAULT.cast_unsigned(),
                null(),
                &raw const session,
                &raw mut subscription.engine,
            ))?;
            let events: FWPM_NET_EVENT_SUBSCRIPTION0 = zeroed();
            check(FwpmNetEventSubscribe4(
                subscription.engine,
                &raw const events,
                Some(on_net_event),
                context,
                &raw mut subscription.events,
            ))?;
        }
        Ok(subscription)
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        // SAFETY: both handles belong to this session and are closed once; null ones are skipped.
        unsafe {
            if !self.events.is_null() {
                FwpmNetEventUnsubscribe0(self.engine, self.events);
            }
            if !self.engine.is_null() {
                FwpmEngineClose0(self.engine);
            }
        }
    }
}

fn store_events(queue: &Queue) -> History {
    let mut history = History::default();
    while let Some(event) = queue.pop() {
        history.add(event.record, event.app_id);
    }
    history
}

fn count(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

/// Receives events for `seconds`, then writes the counters.
pub fn run(seconds: u64, report: &mut Report) -> Result<(), u32> {
    let services = services::list()?;
    let queue = Arc::new(Queue::new(QUEUE_LIMIT));
    let writer_queue = Arc::clone(&queue);
    let writer = std::thread::spawn(move || store_events(&writer_queue));
    let subscription = Subscription::open(&queue)?;
    report.ready();
    std::thread::sleep(Duration::from_secs(seconds));
    drop(subscription);
    queue.close();
    let history = writer.join().unwrap_or_default();
    let running = services
        .iter()
        .filter(|service| service.process_id != 0 && service.state != 0)
        .count();
    let service_text: usize = services
        .iter()
        .map(|service| service.name.len() + service.display_name.len())
        .sum();
    report.line(
        "end",
        &[
            ("received", history.total()),
            ("kept", count(history.kept())),
            ("dropped", queue.dropped()),
            ("apps", count(history.apps().len())),
            ("services", count(services.len())),
            ("services_running", count(running)),
            ("service_text", count(service_text)),
            ("digest", history.digest()),
        ],
    );
    Ok(())
}
