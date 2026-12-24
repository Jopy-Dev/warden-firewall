// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Safe wrappers over the Win32 calls that several proof-of-concept tools share: UTF-16 strings,
//! the last-error code, registry reads, SID conversions, and the current UTC time.

use std::ptr::{null, null_mut};

use windows_sys::core::PWSTR;
use windows_sys::Win32::Foundation::{
    GetLastError, LocalFree, ERROR_SUCCESS, FILETIME, HLOCAL, SYSTEMTIME,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{LookupAccountNameW, LookupAccountSidW, PSID, SID_NAME_USE};
use windows_sys::Win32::System::Registry::{
    RegGetValueW, HKEY_LOCAL_MACHINE, RRF_NOEXPAND, RRF_RT_REG_DWORD, RRF_RT_REG_EXPAND_SZ,
    RRF_RT_REG_SZ,
};
use windows_sys::Win32::System::SystemInformation::GetSystemTime;

/// NUL-terminated UTF-16 copy of `text`, as Win32 `PCWSTR` parameters expect.
#[must_use]
pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Copies a NUL-terminated UTF-16 string. A null pointer yields an empty string.
///
/// # Safety
/// `ptr` must be null or point to a NUL-terminated UTF-16 string that stays valid during the call.
#[must_use]
pub unsafe fn from_wide(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    // SAFETY: the caller guarantees a NUL-terminated string, so every element up to and including
    // the terminator is readable.
    unsafe {
        let mut len = 0;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

/// Text of NUL-terminated UTF-16 bytes, such as the application IDs of WFP. Reading stops at the
/// terminator or at the end of `bytes`.
#[must_use]
pub fn decode_wide(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

/// The calling thread's last Win32 error code.
#[must_use]
pub fn last_error() -> u32 {
    // SAFETY: GetLastError has no preconditions.
    unsafe { GetLastError() }
}

/// Size of a buffer in bytes as the `u32` the Win32 API expects, saturating at `u32::MAX`.
#[must_use]
pub fn byte_len<T>(buffer: &[T]) -> u32 {
    u32::try_from(std::mem::size_of_val(buffer)).unwrap_or(u32::MAX)
}

/// A `FILETIME` as one number: 100 ns ticks since 1601-01-01 UTC.
#[must_use]
pub fn filetime_ticks(time: FILETIME) -> u64 {
    (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
}

/// Current UTC time as `YYYY-MM-DDTHH:MM:SS.mmmZ`, from the Windows system clock.
#[must_use]
pub fn utc_timestamp() -> String {
    let mut now = SYSTEMTIME::default();
    // SAFETY: `now` is a valid, writable SYSTEMTIME.
    unsafe { GetSystemTime(&raw mut now) };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond, now.wMilliseconds
    )
}

/// A string value (`REG_SZ`, or `REG_EXPAND_SZ` unexpanded) under `HKEY_LOCAL_MACHINE\<subkey>`.
#[must_use]
pub fn registry_string(subkey: &str, value: &str) -> Option<String> {
    let subkey = wide(subkey);
    let value = wide(value);
    let flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND;
    let mut size: u32 = 0;
    // SAFETY: size query with a null data pointer; both names are NUL-terminated.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            value.as_ptr(),
            flags,
            null_mut(),
            null_mut(),
            &raw mut size,
        )
    };
    if rc != ERROR_SUCCESS || size == 0 {
        return None;
    }
    let mut data = vec![0u16; (size as usize).div_ceil(2) + 1];
    let mut data_size = byte_len(&data);
    // SAFETY: `data` is writable for `data_size` bytes; both names are NUL-terminated.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            value.as_ptr(),
            flags,
            null_mut(),
            data.as_mut_ptr().cast(),
            &raw mut data_size,
        )
    };
    if rc != ERROR_SUCCESS {
        return None;
    }
    let len = data.iter().position(|&c| c == 0).unwrap_or(data.len());
    Some(String::from_utf16_lossy(&data[..len]))
}

/// A `REG_DWORD` value under `HKEY_LOCAL_MACHINE\<subkey>`.
#[must_use]
pub fn registry_dword(subkey: &str, value: &str) -> Option<u32> {
    let subkey = wide(subkey);
    let value = wide(value);
    let mut data: u32 = 0;
    let mut size = byte_len(std::slice::from_ref(&data));
    // SAFETY: `data` is a writable u32 and `size` is its size; both names are NUL-terminated.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&raw mut data).cast(),
            &raw mut size,
        )
    };
    (rc == ERROR_SUCCESS).then_some(data)
}

/// String form (`S-1-...`) of a SID.
///
/// # Safety
/// `sid` must point to a valid SID.
#[must_use]
pub unsafe fn sid_to_string(sid: PSID) -> Option<String> {
    let mut text: PWSTR = null_mut();
    // SAFETY: the caller guarantees a valid SID; the returned string is freed with LocalFree below.
    unsafe {
        if ConvertSidToStringSidW(sid, &raw mut text) == 0 {
            return None;
        }
        let result = from_wide(text);
        LocalFree(text as HLOCAL);
        Some(result)
    }
}

/// Whether a SID names an account or group of this computer or its organization, which says who the
/// user is. SIDs of Windows itself, of services, and of sign-in sessions do not.
#[must_use]
pub fn is_personal_sid(sid: &str) -> bool {
    const LOCAL_OR_DOMAIN: &str = "S-1-5-21-";
    const CLOUD: &str = "S-1-12-1-";
    sid.starts_with(LOCAL_OR_DOMAIN) || sid.starts_with(CLOUD)
}

/// A SID for a log: the text itself, or a placeholder when it would name a person.
#[must_use]
pub fn public_sid(sid: &str) -> String {
    String::from(if is_personal_sid(sid) {
        "account of this computer"
    } else {
        sid
    })
}

/// `DOMAIN\name` of a SID, when the account database knows it.
///
/// # Safety
/// `sid` must point to a valid SID.
#[must_use]
pub unsafe fn sid_account(sid: PSID) -> Option<String> {
    let mut name_len = 0u32;
    let mut domain_len = 0u32;
    let mut sid_use: SID_NAME_USE = 0;
    // SAFETY: size query with null output buffers; the caller guarantees a valid SID.
    unsafe {
        LookupAccountSidW(
            null(),
            sid,
            null_mut(),
            &raw mut name_len,
            null_mut(),
            &raw mut domain_len,
            &raw mut sid_use,
        );
    }
    if name_len == 0 {
        return None;
    }
    let mut name = vec![0u16; name_len as usize];
    let mut domain = vec![0u16; domain_len.max(1) as usize];
    // SAFETY: both buffers were sized by the previous call.
    let ok = unsafe {
        LookupAccountSidW(
            null(),
            sid,
            name.as_mut_ptr(),
            &raw mut name_len,
            domain.as_mut_ptr(),
            &raw mut domain_len,
            &raw mut sid_use,
        )
    };
    if ok == 0 {
        return None;
    }
    // SAFETY: LookupAccountSidW wrote NUL-terminated strings into both buffers.
    let (name, domain) = unsafe { (from_wide(name.as_ptr()), from_wide(domain.as_ptr())) };
    Some(if domain.is_empty() {
        name
    } else {
        format!("{domain}\\{name}")
    })
}

/// SID string of `NT SERVICE\<name>`, the identity the Service Control Manager adds to a service
/// process token when the service has a service SID.
#[must_use]
pub fn service_sid(name: &str) -> Option<String> {
    let account = wide(&format!("NT SERVICE\\{name}"));
    let mut sid_len = 0u32;
    let mut domain_len = 0u32;
    let mut sid_use: SID_NAME_USE = 0;
    // SAFETY: size query with null output buffers; the account name is NUL-terminated.
    unsafe {
        LookupAccountNameW(
            null(),
            account.as_ptr(),
            null_mut(),
            &raw mut sid_len,
            null_mut(),
            &raw mut domain_len,
            &raw mut sid_use,
        );
    }
    if sid_len == 0 {
        return None;
    }
    // u32 elements keep the SID aligned for its 32-bit sub-authorities.
    let mut sid = vec![0u32; (sid_len as usize).div_ceil(4)];
    let mut domain = vec![0u16; domain_len.max(1) as usize];
    // SAFETY: both buffers were sized by the previous call.
    let ok = unsafe {
        LookupAccountNameW(
            null(),
            account.as_ptr(),
            sid.as_mut_ptr().cast(),
            &raw mut sid_len,
            domain.as_mut_ptr(),
            &raw mut domain_len,
            &raw mut sid_use,
        )
    };
    if ok == 0 {
        return None;
    }
    // SAFETY: LookupAccountNameW filled `sid` with a valid SID.
    unsafe { sid_to_string(sid.as_mut_ptr().cast()) }
}

#[cfg(test)]
mod tests;
