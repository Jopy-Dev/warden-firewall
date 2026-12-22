// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! The service list an engine keeps: names, state, and process ID of every Win32 service.

use std::ptr::null;

use poc_win::{byte_len, from_wide, last_error};
use windows_sys::Win32::Foundation::ERROR_MORE_DATA;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW,
    SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE,
    SERVICE_STATE_ALL, SERVICE_WIN32,
};

/// Enumeration buffer in 8-byte units (64 KB); a second call continues where the first stopped.
const BUFFER_UNITS: usize = 8 * 1024;

pub struct Service {
    pub name: String,
    pub display_name: String,
    pub state: u32,
    pub process_id: u32,
}

fn to_service(entry: &ENUM_SERVICE_STATUS_PROCESSW) -> Service {
    // SAFETY: the Service Control Manager wrote NUL-terminated names into the buffer.
    let (name, display_name) = unsafe {
        (
            from_wide(entry.lpServiceName),
            from_wide(entry.lpDisplayName),
        )
    };
    Service {
        name,
        display_name,
        state: entry.ServiceStatusProcess.dwCurrentState,
        process_id: entry.ServiceStatusProcess.dwProcessId,
    }
}

fn enumerate(manager: SC_HANDLE) -> Result<Vec<Service>, u32> {
    let mut services = Vec::new();
    let mut buffer = vec![0u64; BUFFER_UNITS];
    let mut resume = 0u32;
    loop {
        let (mut needed, mut returned) = (0u32, 0u32);
        // SAFETY: the buffer is writable for its full byte length; out-pointers are valid locals.
        let ok = unsafe {
            EnumServicesStatusExW(
                manager,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                buffer.as_mut_ptr().cast(),
                byte_len(&buffer),
                &raw mut needed,
                &raw mut returned,
                &raw mut resume,
                null(),
            )
        };
        let error = if ok == 0 { last_error() } else { 0 };
        if ok == 0 && error != ERROR_MORE_DATA {
            return Err(error);
        }
        // SAFETY: the buffer starts with `returned` entries whose strings point into it.
        let entries =
            unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast(), returned as usize) };
        services.extend(entries.iter().map(to_service));
        if ok != 0 {
            return Ok(services);
        }
    }
}

pub fn list() -> Result<Vec<Service>, u32> {
    let access = SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE;
    // SAFETY: local machine, default database, read-only access.
    let manager = unsafe { OpenSCManagerW(null(), null(), access) };
    if manager.is_null() {
        return Err(last_error());
    }
    let services = enumerate(manager);
    // SAFETY: the handle came from OpenSCManagerW and is closed once.
    unsafe { CloseServiceHandle(manager) };
    services
}
