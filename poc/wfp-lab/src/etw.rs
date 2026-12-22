// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! TCP/IP events from the system trace provider: the alternative to WFP net events for showing
//! connections. Counts events by type, keeps the first of each, and measures delay and cost.
//!
//! The session uses the System IO Provider with the network keyword (Microsoft Learn, "System
//! Providers", read 2026-12-23). That keyword also turns on an event for every send and receive.

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::mem::zeroed;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use poc_log::Logger;
use poc_win::{last_error, wide};
use serde_json::{json, Value};
use windows_sys::core::GUID;
use windows_sys::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    SystemIoProviderGuid, TcpIpGuid, UdpIpGuid, CONTROLTRACE_HANDLE,
    EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD, EVENT_TRACE_CONTROL,
    EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW,
    EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, EVENT_TRACE_SYSTEM_LOGGER_MODE,
    PROCESSTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
    SYSTEM_IO_KW_NETWORK, WNODE_FLAG_TRACED_GUID,
};

use crate::engine::{check, Failure};
use crate::keys::{guid_eq, guid_string};
use crate::stats::{age_us, Histogram, Usage};

const SESSION_NAME: &str = "warden-poc-tcpip";
const SESSION_GUID: GUID = GUID::from_u128(0x8f3c_1a52_6b7e_4d21_9a4f_3e5d_2c1b_0a03);
/// Room for the session name behind the properties structure, in UTF-16 units.
const NAME_CAPACITY: usize = 64;
const BUFFER_KB: u32 = 64;
const MAX_BUFFERS: u32 = 64;
/// Longest time an event waits in a buffer, in seconds; 1 is the smallest value.
const FLUSH_SECONDS: u32 = 1;
const CLOCK_QPC: u32 = 1;
const LEVEL_INFORMATION: u8 = 4;
const INVALID_TRACE: u64 = u64::MAX;

/// Session properties followed by space for the session name, as ETW requires.
#[repr(C)]
struct Properties {
    base: EVENT_TRACE_PROPERTIES,
    name: [u16; NAME_CAPACITY],
}

impl Properties {
    fn new() -> Properties {
        // SAFETY: a zeroed properties structure is the documented starting point.
        let mut base: EVENT_TRACE_PROPERTIES = unsafe { zeroed() };
        base.Wnode.BufferSize = u32::try_from(size_of::<Properties>()).unwrap_or(0);
        base.Wnode.Guid = SESSION_GUID;
        base.Wnode.ClientContext = CLOCK_QPC;
        base.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        base.BufferSize = BUFFER_KB;
        base.MaximumBuffers = MAX_BUFFERS;
        base.FlushTimer = FLUSH_SECONDS;
        base.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE;
        base.LoggerNameOffset = u32::try_from(std::mem::offset_of!(Properties, name)).unwrap_or(0);
        Properties {
            base,
            name: [0; NAME_CAPACITY],
        }
    }
}

/// Runs a control command on the session by name; returns the status and the filled properties.
fn control(command: EVENT_TRACE_CONTROL) -> (u32, Properties) {
    let name = wide(SESSION_NAME);
    let mut properties = Properties::new();
    let no_handle = CONTROLTRACE_HANDLE { Value: 0 };
    // SAFETY: NUL-terminated name; the properties buffer states its own size.
    let code = unsafe {
        ControlTraceW(
            no_handle,
            name.as_ptr(),
            (&raw mut properties).cast(),
            command,
        )
    };
    (code, properties)
}

fn start_session() -> Result<(), Failure> {
    // A session left by a killed run would make StartTraceW fail.
    control(EVENT_TRACE_CONTROL_STOP);
    let name = wide(SESSION_NAME);
    let mut properties = Properties::new();
    let mut session = CONTROLTRACE_HANDLE { Value: 0 };
    // SAFETY: valid out-pointer, NUL-terminated name, and a properties buffer of the stated size.
    check("StartTraceW", unsafe {
        StartTraceW(
            &raw mut session,
            name.as_ptr(),
            (&raw mut properties).cast(),
        )
    })?;
    let provider = SystemIoProviderGuid;
    // SAFETY: valid session handle and provider GUID; no extra parameters.
    let code = unsafe {
        EnableTraceEx2(
            session,
            &raw const provider,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            LEVEL_INFORMATION,
            SYSTEM_IO_KW_NETWORK,
            0,
            0,
            null(),
        )
    };
    check("EnableTraceEx2", code).inspect_err(|_| {
        control(EVENT_TRACE_CONTROL_STOP);
    })
}

struct KindTally {
    count: u64,
    first: Value,
    age: Histogram,
}

/// Events by provider name and event type.
type Tally = BTreeMap<(String, u8), KindTally>;

fn provider_name(provider: &GUID) -> String {
    if guid_eq(provider, &TcpIpGuid) {
        String::from("tcp")
    } else if guid_eq(provider, &UdpIpGuid) {
        String::from("udp")
    } else {
        guid_string(provider)
    }
}

/// Reads the common start of the IPv4 TCP and UDP events: process ID, size, addresses, and ports.
/// Addresses and ports are in network byte order.
fn parse_payload(data: &[u8]) -> Option<Value> {
    let (pid, rest) = data.split_first_chunk()?;
    let (size, rest) = rest.split_first_chunk()?;
    let (remote, rest) = rest.split_first_chunk()?;
    let (local, rest) = rest.split_first_chunk()?;
    let (remote_port, rest) = rest.split_first_chunk()?;
    let (local_port, _) = rest.split_first_chunk()?;
    let endpoint = |address: &[u8; 4], port: &[u8; 2]| {
        SocketAddrV4::new(Ipv4Addr::from(*address), u16::from_be_bytes(*port)).to_string()
    };
    Some(json!({
        "pid": u32::from_le_bytes(*pid),
        "size": u32::from_le_bytes(*size),
        "remote": endpoint(remote, remote_port),
        "local": endpoint(local, local_port),
    }))
}

/// The parsed payload, or null when it is too short.
pub fn describe_payload(data: &[u8]) -> Value {
    parse_payload(data).unwrap_or(Value::Null)
}

unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    // SAFETY: ETW passes a valid record; the context is the leaked Arc<Mutex<Tally>> from `consume`.
    let (record, tally) = unsafe {
        let record = &*record;
        (record, &*record.UserContext.cast::<Mutex<Tally>>())
    };
    let header = &record.EventHeader;
    let key = (
        provider_name(&header.ProviderId),
        header.EventDescriptor.Opcode,
    );
    let mut tally = tally.lock().unwrap_or_else(PoisonError::into_inner);
    let entry = tally.entry(key).or_insert_with(|| {
        let data = if record.UserData.is_null() {
            &[][..]
        } else {
            // SAFETY: ETW passes `UserDataLength` readable bytes for the duration of the callback.
            unsafe {
                std::slice::from_raw_parts(
                    record.UserData.cast::<u8>(),
                    usize::from(record.UserDataLength),
                )
            }
        };
        KindTally {
            count: 0,
            first: json!({ "header_pid": header.ProcessId, "payload": describe_payload(data) }),
            age: Histogram::new(),
        }
    });
    entry.count += 1;
    entry.age.record(age_us(header.TimeStamp.cast_unsigned()));
}

/// Opens the session for reading and processes its events on a background thread.
fn consume(tally: &Arc<Mutex<Tally>>) -> Result<std::thread::JoinHandle<u32>, Failure> {
    let mut name = wide(SESSION_NAME);
    // SAFETY: a zeroed log file structure is the documented starting point.
    let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { zeroed() };
    logfile.LoggerName = name.as_mut_ptr();
    logfile.Anonymous1.ProcessTraceMode =
        PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.Anonymous2.EventRecordCallback = Some(on_event);
    // Leaked on purpose: the callback may run until the process exits.
    logfile.Context = Arc::into_raw(Arc::clone(tally)).cast_mut().cast::<c_void>();
    // SAFETY: the structure and the name outlive the call.
    let trace: PROCESSTRACE_HANDLE = unsafe { OpenTraceW(&raw mut logfile) };
    if trace.Value == INVALID_TRACE {
        return Err(Failure {
            api: "OpenTraceW",
            code: last_error(),
        });
    }
    Ok(std::thread::spawn(move || {
        // SAFETY: a valid trace handle, closed after ProcessTrace returns, which it does when the
        // session stops.
        unsafe {
            let code = ProcessTrace(&raw const trace, 1, null_mut(), null_mut());
            CloseTrace(trace);
            code
        }
    }))
}

fn describe_tally(tally: &Tally) -> Vec<Value> {
    tally
        .iter()
        .map(|((provider, opcode), kind)| {
            json!({
                "provider": provider,
                "event_type": opcode,
                "count": kind.count,
                "first": kind.first,
                "age_us": kind.age.to_json(),
            })
        })
        .collect()
}

/// Traces TCP/IP events for `seconds` and reports their content, delay, and cost.
pub fn run(seconds: u64, log: &Logger) -> Result<Value, Failure> {
    let start = Usage::now()?;
    start_session()?;
    let tally = Arc::new(Mutex::new(Tally::new()));
    let consumer = consume(&tally).inspect_err(|_| {
        control(EVENT_TRACE_CONTROL_STOP);
    })?;
    log.event("etw.ready", "ok", json!({ "session": SESSION_NAME }));
    std::thread::sleep(Duration::from_secs(seconds));
    let (query_code, state) = control(EVENT_TRACE_CONTROL_QUERY);
    let usage = Usage::now()?.since(start);
    let (stop_code, _) = control(EVENT_TRACE_CONTROL_STOP);
    let process_code = consumer.join().ok();
    let tally = tally.lock().unwrap_or_else(PoisonError::into_inner);
    Ok(json!({
        "seconds": seconds,
        "query": poc_log::error_value(query_code),
        "stop": poc_log::error_value(stop_code),
        "process_trace": process_code.map(poc_log::error_value),
        "events_lost": state.base.EventsLost,
        "buffers_lost": state.base.RealTimeBuffersLost,
        "buffers": state.base.NumberOfBuffers,
        "usage": usage,
        "events": describe_tally(&tally),
    }))
}
