// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! TCP and UDP endpoints from the IP Helper tables, with the service each one is attributed to.
//!
//! Reports local ports only, never addresses, so the output does not show which hosts were contacted.

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::ptr::null_mut;
use std::time::Instant;

use poc_win::{filetime_ticks, from_wide, last_error};
use serde::Serialize;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, FILETIME, STILL_ACTIVE,
    WIN32_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, GetOwnerModuleFromTcp6Entry,
    GetOwnerModuleFromTcpEntry, GetOwnerModuleFromUdp6Entry, GetOwnerModuleFromUdpEntry,
    MIB_TCP6ROW_OWNER_MODULE, MIB_TCPROW_OWNER_MODULE, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_LISTEN,
    MIB_UDP6ROW_OWNER_MODULE, MIB_UDPROW_OWNER_MODULE, TCPIP_OWNER_MODULE_BASIC_INFO,
    TCPIP_OWNER_MODULE_INFO_BASIC, TCP_TABLE_OWNER_MODULE_ALL, UDP_TABLE_OWNER_MODULE,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::groups::ProcessMap;
use crate::scm::aligned_buffer;

/// Rows start at the first 8-byte boundary after the 32-bit entry count.
const ROWS_OFFSET: usize = 8;

/// A row of one of the four owner-module tables.
trait Row: Sized {
    const PROTOCOL: &'static str;
    /// Fills `table`; the usual size protocol of the IP Helper API.
    unsafe fn table(table: *mut c_void, size: *mut u32) -> u32;
    /// Fills `buffer` with a `TCPIP_OWNER_MODULE_BASIC_INFO` and its strings.
    unsafe fn module(&self, buffer: *mut c_void, size: *mut u32) -> u32;
    fn key(&self) -> RowKey;
}

/// The fields all four row types have in common.
struct RowKey {
    state: &'static str,
    /// In network byte order, in the low 16 bits.
    local_port: u32,
    process_id: u32,
    /// `FILETIME` of the socket's bind.
    created: u64,
}

fn tcp_state(state: u32) -> &'static str {
    match state.cast_signed() {
        MIB_TCP_STATE_LISTEN => "listen",
        MIB_TCP_STATE_ESTAB => "established",
        _ => "other",
    }
}

macro_rules! owner_row {
    ($row:ty, $protocol:literal, $table:ident, $family:ident, $class:ident, $module:ident, $state:expr) => {
        impl Row for $row {
            const PROTOCOL: &'static str = $protocol;
            unsafe fn table(table: *mut c_void, size: *mut u32) -> u32 {
                // SAFETY: the caller passes a buffer of `size` bytes, or null with size 0.
                unsafe { $table(table, size, 0, u32::from($family), $class, 0) }
            }
            unsafe fn module(&self, buffer: *mut c_void, size: *mut u32) -> u32 {
                // SAFETY: as above; the row comes from the matching table.
                unsafe { $module(self, TCPIP_OWNER_MODULE_INFO_BASIC, buffer, size) }
            }
            fn key(&self) -> RowKey {
                RowKey {
                    state: $state(self),
                    local_port: self.dwLocalPort,
                    process_id: self.dwOwningPid,
                    created: self.liCreateTimestamp.cast_unsigned(),
                }
            }
        }
    };
}

owner_row!(
    MIB_TCPROW_OWNER_MODULE,
    "tcp4",
    GetExtendedTcpTable,
    AF_INET,
    TCP_TABLE_OWNER_MODULE_ALL,
    GetOwnerModuleFromTcpEntry,
    |row: &Self| tcp_state(row.dwState)
);
owner_row!(
    MIB_TCP6ROW_OWNER_MODULE,
    "tcp6",
    GetExtendedTcpTable,
    AF_INET6,
    TCP_TABLE_OWNER_MODULE_ALL,
    GetOwnerModuleFromTcp6Entry,
    |row: &Self| tcp_state(row.dwState)
);
owner_row!(
    MIB_UDPROW_OWNER_MODULE,
    "udp4",
    GetExtendedUdpTable,
    AF_INET,
    UDP_TABLE_OWNER_MODULE,
    GetOwnerModuleFromUdpEntry,
    |_: &Self| "bound"
);
owner_row!(
    MIB_UDP6ROW_OWNER_MODULE,
    "udp6",
    GetExtendedUdpTable,
    AF_INET6,
    UDP_TABLE_OWNER_MODULE,
    GetOwnerModuleFromUdp6Entry,
    |_: &Self| "bound"
);

/// Calls `fill` with a growing buffer until the data fits.
fn sized_call(fill: impl Fn(*mut c_void, *mut u32) -> u32) -> Result<Vec<u64>, WIN32_ERROR> {
    let mut size = 0;
    let mut code = fill(null_mut(), &raw mut size);
    let mut buffer = Vec::new();
    // The tables can grow between two calls.
    while code == ERROR_INSUFFICIENT_BUFFER {
        buffer = aligned_buffer(size);
        code = fill(buffer.as_mut_ptr().cast(), &raw mut size);
    }
    if code == 0 {
        Ok(buffer)
    } else {
        Err(code)
    }
}

/// The name Windows gives for the owner of an endpoint: a service, an executable, or a component.
fn module_name(row: &impl Row) -> Result<String, WIN32_ERROR> {
    // SAFETY: `sized_call` passes null with size 0, or a buffer of the stated size.
    let buffer = sized_call(|buffer, size| unsafe { row.module(buffer, size) })?;
    if buffer.is_empty() {
        return Ok(String::new());
    }
    // SAFETY: the call succeeded, so the buffer starts with the structure, and its name is a
    // NUL-terminated string inside the same buffer.
    Ok(
        unsafe {
            from_wide((*buffer.as_ptr().cast::<TCPIP_OWNER_MODULE_BASIC_INFO>()).pModuleName)
        },
    )
}

/// How sure an attribution is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// The process hosts exactly one service.
    Confirmed,
    /// The process hosts several services and Windows names one of them.
    Inferred,
    /// The process hosts services, but Windows names none of them.
    Unattributed,
    /// The process hosts no service.
    NotAService,
    /// The process has ended, or it or its services changed while the endpoint was read. Windows
    /// still lists connections of an ended process until they are closed on both sides.
    OwnerGone,
}

/// The service an endpoint is attributed to.
pub fn attribute(hosted: &[String], module: &str) -> (Confidence, Option<String>) {
    match hosted {
        [] => (Confidence::NotAService, None),
        [only] => (Confidence::Confirmed, Some(only.clone())),
        several => several
            .iter()
            .find(|service| service.eq_ignore_ascii_case(module))
            .map_or((Confidence::Unattributed, None), |service| {
                (Confidence::Inferred, Some(service.clone()))
            }),
    }
}

#[derive(Serialize)]
pub struct Endpoint {
    protocol: &'static str,
    state: &'static str,
    local_port: u16,
    process_id: u32,
    module: String,
    module_error: Option<u32>,
    hosted: Vec<String>,
    confidence: Confidence,
    service: Option<String>,
    /// True when the endpoint is older than the process that now has its process ID.
    older_than_process: Option<bool>,
}

/// What is known about the process that has an endpoint's process ID now.
enum Process {
    /// Running since this `FILETIME`.
    Running(u64),
    /// No process has this ID, or the process has exited and only its object remains.
    Ended,
    /// Windows refused the query.
    Unknown,
}

fn process(process_id: u32) -> Process {
    let mut times = [FILETIME::default(); 4];
    let [created, exited, kernel, user] = &mut times;
    let mut exit_code = 0;
    // SAFETY: a plain handle-returning call; the handle is closed below. The out-pointers are locals.
    let complete = unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process_id);
        if process.is_null() {
            // Also the answer for process ID 0, which Windows reports when it knows no owner.
            return if last_error() == ERROR_INVALID_PARAMETER {
                Process::Ended
            } else {
                Process::Unknown
            };
        }
        let complete = GetExitCodeProcess(process, &raw mut exit_code) != 0
            && GetProcessTimes(process, created, exited, kernel, user) != 0;
        CloseHandle(process);
        complete
    };
    if !complete {
        Process::Unknown
    } else if exit_code.cast_signed() == STILL_ACTIVE {
        Process::Running(filetime_ticks(times[0]))
    } else {
        Process::Ended
    }
}

fn describe<R: Row>(row: &R, hosted_by: &ProcessMap) -> Endpoint {
    let key = row.key();
    let hosted = hosted_by.get(&key.process_id).cloned().unwrap_or_default();
    let (module, module_error) = match module_name(row) {
        Ok(name) => (name, None),
        Err(code) => (String::new(), Some(code)),
    };
    let process = process(key.process_id);
    let (confidence, service) = match process {
        Process::Ended => (Confidence::OwnerGone, None),
        Process::Running(_) | Process::Unknown => attribute(&hosted, &module),
    };
    let [high, low, ..] = key.local_port.to_ne_bytes();
    Endpoint {
        protocol: R::PROTOCOL,
        state: key.state,
        local_port: u16::from_be_bytes([high, low]),
        process_id: key.process_id,
        module,
        module_error,
        hosted,
        confidence,
        service,
        older_than_process: match process {
            Process::Running(started) => Some(key.created != 0 && key.created < started),
            Process::Ended | Process::Unknown => None,
        },
    }
}

impl Endpoint {
    /// Withdraws the attribution when the process ID or its services changed since the first read.
    fn recheck(&mut self, hosted_by: &ProcessMap) {
        let hosted = hosted_by
            .get(&self.process_id)
            .map_or(&[][..], Vec::as_slice);
        if hosted != self.hosted || self.older_than_process == Some(true) {
            self.confidence = Confidence::OwnerGone;
            self.service = None;
        }
    }
}

/// Reads one table and appends its endpoints.
fn read_table<R: Row>(hosted_by: &ProcessMap, into: &mut Vec<Endpoint>) -> Result<(), WIN32_ERROR> {
    // SAFETY: `sized_call` passes null with size 0, or a buffer of the stated size.
    let buffer = sized_call(|buffer, size| unsafe { R::table(buffer, size) })?;
    if buffer.is_empty() {
        return Ok(());
    }
    // SAFETY: the call succeeded: the buffer holds the entry count, then that many rows.
    let rows = unsafe {
        let start = buffer.as_ptr();
        let count = *start.cast::<u32>();
        std::slice::from_raw_parts(start.byte_add(ROWS_OFFSET).cast::<R>(), count as usize)
    };
    into.extend(rows.iter().map(|row| describe(row, hosted_by)));
    Ok(())
}

#[derive(Serialize)]
pub struct EndpointReport {
    elapsed_us: u64,
    /// Endpoints by confidence.
    confidence: BTreeMap<Confidence, usize>,
    /// Endpoints of processes with several services, by what Windows returned as the owner.
    shared_process_modules: BTreeMap<&'static str, usize>,
    older_than_process: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<Endpoint>,
}

fn module_kind(endpoint: &Endpoint) -> &'static str {
    if endpoint.module_error.is_some() {
        "error"
    } else if endpoint.module.is_empty() {
        "empty name"
    } else if endpoint.confidence == Confidence::Inferred {
        "hosted service"
    } else {
        "other name"
    }
}

/// All TCP and UDP endpoints with their services. `hosted_by` lists the running services per process
/// and is called before and after the tables are read, so that changes in between are noticed.
pub fn collect(
    hosted_by: impl Fn() -> Result<ProcessMap, WIN32_ERROR>,
) -> Result<EndpointReport, WIN32_ERROR> {
    let started = Instant::now();
    let before = hosted_by()?;
    let mut endpoints = Vec::new();
    read_table::<MIB_TCPROW_OWNER_MODULE>(&before, &mut endpoints)?;
    read_table::<MIB_TCP6ROW_OWNER_MODULE>(&before, &mut endpoints)?;
    read_table::<MIB_UDPROW_OWNER_MODULE>(&before, &mut endpoints)?;
    read_table::<MIB_UDP6ROW_OWNER_MODULE>(&before, &mut endpoints)?;
    let after = hosted_by()?;
    for endpoint in &mut endpoints {
        endpoint.recheck(&after);
    }
    let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    let mut report = EndpointReport {
        elapsed_us,
        confidence: BTreeMap::new(),
        shared_process_modules: BTreeMap::new(),
        older_than_process: 0,
        endpoints: Vec::new(),
    };
    for endpoint in &endpoints {
        *report.confidence.entry(endpoint.confidence).or_default() += 1;
        report.older_than_process += usize::from(endpoint.older_than_process == Some(true));
        if endpoint.hosted.len() > 1 {
            *report
                .shared_process_modules
                .entry(module_kind(endpoint))
                .or_default() += 1;
        }
    }
    report.endpoints = endpoints;
    Ok(report)
}
