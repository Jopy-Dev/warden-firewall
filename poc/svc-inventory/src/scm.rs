// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Read-only Service Control Manager queries.

use std::ptr::{null, null_mut};

use poc_win::{byte_len, from_wide, last_error, wide};
use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, WIN32_ERROR};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW, QueryServiceConfig2W,
    QueryServiceConfigW, ENUM_SERVICE_STATUS_PROCESSW, QUERY_SERVICE_CONFIGW, SC_ENUM_PROCESS_INFO,
    SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_CONFIG_DESCRIPTION,
    SERVICE_CONFIG_SERVICE_SID_INFO, SERVICE_DESCRIPTIONW, SERVICE_QUERY_CONFIG, SERVICE_SID_INFO,
    SERVICE_STATE_ALL, SERVICE_WIN32,
};

/// Per-user service template bit. Not in windows-sys 0.101.0; value from the Windows SDK
/// 10.0.22621.0 header `winnt.h`.
pub const SERVICE_USER_SERVICE: u32 = 0x40;
/// Per-user service instance bit (same source as [`SERVICE_USER_SERVICE`]).
pub const SERVICE_USERSERVICE_INSTANCE: u32 = 0x80;
/// Documented in `SERVICE_SID_INFO` (Microsoft Learn, verified 2026-12); missing from windows-sys.
pub const SERVICE_SID_TYPE_RESTRICTED: u32 = 0x3;
/// Win32 services plus per-user templates and instances; `SERVICE_WIN32` alone omits the templates.
pub const ALL_SERVICE_TYPES: u32 =
    SERVICE_WIN32 | SERVICE_USER_SERVICE | SERVICE_USERSERVICE_INSTANCE;

/// Initial enumeration buffer; the call reports the size it needs when this is too small.
const ENUM_BUFFER_BYTES: u32 = 64 * 1024;

/// Owns a Service Control Manager or service handle.
pub struct ScHandle(SC_HANDLE);

impl ScHandle {
    /// Opens the local Service Control Manager with read-only rights.
    pub fn open_manager() -> Result<ScHandle, WIN32_ERROR> {
        // SAFETY: local machine, default database, read-only access rights.
        let handle = unsafe {
            OpenSCManagerW(
                null(),
                null(),
                SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
            )
        };
        if handle.is_null() {
            Err(last_error())
        } else {
            Ok(ScHandle(handle))
        }
    }

    fn open_service(&self, name: &str) -> Result<ScHandle, WIN32_ERROR> {
        let name = wide(name);
        // SAFETY: valid manager handle and NUL-terminated service name.
        let handle = unsafe { OpenServiceW(self.0, name.as_ptr(), SERVICE_QUERY_CONFIG) };
        if handle.is_null() {
            Err(last_error())
        } else {
            Ok(ScHandle(handle))
        }
    }
}

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: the handle came from OpenSCManagerW or OpenServiceW and is closed exactly once.
        unsafe { CloseServiceHandle(self.0) };
    }
}

/// An 8-byte aligned buffer of at least `bytes` bytes, as the SCM structures require.
pub fn aligned_buffer(bytes: u32) -> Vec<u64> {
    vec![0u64; (bytes as usize).div_ceil(8).max(1)]
}

/// One entry of the SCM service list.
pub struct EnumeratedService {
    pub name: String,
    pub display_name: String,
    pub service_type: u32,
    pub state: u32,
    pub process_id: u32,
}

/// Every service whose type matches `type_mask`, with its state and process ID.
pub fn enumerate_services(
    scm: &ScHandle,
    type_mask: u32,
) -> Result<Vec<EnumeratedService>, WIN32_ERROR> {
    let mut services = Vec::new();
    let mut resume: u32 = 0;
    let mut buffer = aligned_buffer(ENUM_BUFFER_BYTES);
    loop {
        let mut needed: u32 = 0;
        let mut returned: u32 = 0;
        // SAFETY: the buffer is writable for its full byte length; out-pointers are valid locals.
        let ok = unsafe {
            EnumServicesStatusExW(
                scm.0,
                SC_ENUM_PROCESS_INFO,
                type_mask,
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
        // SAFETY: on success or ERROR_MORE_DATA the buffer starts with `returned` entries whose
        // strings point into the same buffer.
        let entries = unsafe {
            std::slice::from_raw_parts(
                buffer.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(),
                returned as usize,
            )
        };
        services.extend(entries.iter().map(to_enumerated));
        if ok != 0 {
            return Ok(services);
        }
        if needed > byte_len(&buffer) {
            buffer = aligned_buffer(needed);
        }
    }
}

fn to_enumerated(entry: &ENUM_SERVICE_STATUS_PROCESSW) -> EnumeratedService {
    // SAFETY: the SCM wrote NUL-terminated names into the enumeration buffer.
    let (name, display_name) = unsafe {
        (
            from_wide(entry.lpServiceName),
            from_wide(entry.lpDisplayName),
        )
    };
    EnumeratedService {
        name,
        display_name,
        service_type: entry.ServiceStatusProcess.dwServiceType,
        state: entry.ServiceStatusProcess.dwCurrentState,
        process_id: entry.ServiceStatusProcess.dwProcessId,
    }
}

/// Fields of `QUERY_SERVICE_CONFIGW` the inventory uses.
pub struct ServiceConfig {
    pub start_type: u32,
    pub binary_path: String,
    pub account: String,
}

/// Everything the inventory reads per service; `query_error` is set when the service could not be
/// opened or its configuration could not be read.
pub struct ServiceDetails {
    pub config: Option<ServiceConfig>,
    pub description: Option<String>,
    pub sid_type: Option<u32>,
    pub query_error: Option<u32>,
}

/// Reads configuration, description, and service SID type of one service.
pub fn query_details(scm: &ScHandle, name: &str) -> ServiceDetails {
    let service = match scm.open_service(name) {
        Ok(handle) => handle,
        Err(error) => {
            return ServiceDetails {
                config: None,
                description: None,
                sid_type: None,
                query_error: Some(error),
            }
        }
    };
    let config = query_config(&service);
    ServiceDetails {
        query_error: config.as_ref().err().copied(),
        config: config.ok(),
        description: query_description(&service),
        sid_type: query_sid_type(&service).ok(),
    }
}

fn query_config(service: &ScHandle) -> Result<ServiceConfig, WIN32_ERROR> {
    let mut needed: u32 = 0;
    // SAFETY: a size query with a null buffer of length 0.
    unsafe { QueryServiceConfigW(service.0, null_mut(), 0, &raw mut needed) };
    if needed == 0 {
        return Err(last_error());
    }
    let mut buffer = aligned_buffer(needed);
    // SAFETY: the buffer is large enough and aligned for QUERY_SERVICE_CONFIGW.
    let ok = unsafe {
        QueryServiceConfigW(
            service.0,
            buffer.as_mut_ptr().cast(),
            byte_len(&buffer),
            &raw mut needed,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    // SAFETY: the call succeeded, so the buffer holds a QUERY_SERVICE_CONFIGW and its strings.
    let config = unsafe { &*buffer.as_ptr().cast::<QUERY_SERVICE_CONFIGW>() };
    // SAFETY: the configuration strings are NUL-terminated and live in `buffer`.
    let (binary_path, account) = unsafe {
        (
            from_wide(config.lpBinaryPathName),
            from_wide(config.lpServiceStartName),
        )
    };
    Ok(ServiceConfig {
        start_type: config.dwStartType,
        binary_path,
        account,
    })
}

/// The raw `QueryServiceConfig2W` buffer for `level`.
fn query_config2(service: &ScHandle, level: u32) -> Result<Vec<u64>, WIN32_ERROR> {
    let mut needed: u32 = 0;
    // SAFETY: a size query with a null buffer of length 0.
    unsafe { QueryServiceConfig2W(service.0, level, null_mut(), 0, &raw mut needed) };
    if needed == 0 {
        return Err(last_error());
    }
    let mut buffer = aligned_buffer(needed);
    // SAFETY: the buffer is writable for its full byte length.
    let ok = unsafe {
        QueryServiceConfig2W(
            service.0,
            level,
            buffer.as_mut_ptr().cast(),
            byte_len(&buffer),
            &raw mut needed,
        )
    };
    if ok == 0 {
        Err(last_error())
    } else {
        Ok(buffer)
    }
}

fn query_description(service: &ScHandle) -> Option<String> {
    let buffer = query_config2(service, SERVICE_CONFIG_DESCRIPTION).ok()?;
    // SAFETY: SERVICE_CONFIG_DESCRIPTION fills a SERVICE_DESCRIPTIONW at the buffer start, and its
    // string is NUL-terminated inside the buffer.
    let text =
        unsafe { from_wide((*buffer.as_ptr().cast::<SERVICE_DESCRIPTIONW>()).lpDescription) };
    (!text.is_empty()).then_some(text)
}

fn query_sid_type(service: &ScHandle) -> Result<u32, WIN32_ERROR> {
    let buffer = query_config2(service, SERVICE_CONFIG_SERVICE_SID_INFO)?;
    // SAFETY: SERVICE_CONFIG_SERVICE_SID_INFO fills a SERVICE_SID_INFO at the buffer start.
    Ok(unsafe { (*buffer.as_ptr().cast::<SERVICE_SID_INFO>()).dwServiceSidType })
}
