// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Who this process is for Windows: inside an `AppContainer` or not, and of which package.

use std::ptr::null_mut;

use poc_win::byte_len;
use serde_json::{json, Value};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenAppContainerSid, TokenIsAppContainer, TOKEN_APPCONTAINER_INFORMATION,
    TOKEN_QUERY,
};
use windows_sys::Win32::Storage::Packaging::Appx::GetCurrentPackageFamilyName;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::Failure;

/// Room for a SID with its structure; a SID has at most 68 bytes.
const SID_ROOM: usize = 16;

fn container_sid(token: HANDLE) -> Result<Option<String>, Failure> {
    let mut inside = 0u32;
    let mut length = 0u32;
    // SAFETY: an open token, and an out-pointer of exactly the given size.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenIsAppContainer,
            (&raw mut inside).cast(),
            byte_len(std::slice::from_ref(&inside)),
            &raw mut length,
        )
    };
    if ok == 0 {
        return Err(Failure::last("GetTokenInformation(TokenIsAppContainer)"));
    }
    if inside == 0 {
        return Ok(None);
    }
    let mut buffer = [0u64; SID_ROOM];
    // SAFETY: as above; the buffer is aligned for the structure and has room for the SID behind it.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenAppContainerSid,
            buffer.as_mut_ptr().cast(),
            byte_len(&buffer),
            &raw mut length,
        )
    };
    if ok == 0 {
        return Err(Failure::last("GetTokenInformation(TokenAppContainerSid)"));
    }
    // SAFETY: the call filled the structure, whose pointer leads to a valid SID in the same buffer.
    Ok(unsafe {
        let information = &*buffer.as_ptr().cast::<TOKEN_APPCONTAINER_INFORMATION>();
        poc_win::sid_to_string(information.TokenAppContainer)
    })
}

/// Family name of the package that this process belongs to.
fn package_family() -> Option<String> {
    let mut length = 0u32;
    // SAFETY: a size query without a buffer.
    unsafe { GetCurrentPackageFamilyName(&raw mut length, null_mut()) };
    if length == 0 {
        return None;
    }
    let mut name = vec![0u16; length as usize];
    // SAFETY: the buffer has the length that the call asked for.
    let code = unsafe { GetCurrentPackageFamilyName(&raw mut length, name.as_mut_ptr()) };
    // SAFETY: on success the name is NUL-terminated.
    (code == 0).then(|| unsafe { poc_win::from_wide(name.as_ptr()) })
}

pub fn describe() -> Result<Value, Failure> {
    let mut token: HANDLE = null_mut();
    // SAFETY: the handle of the current process needs no closing; the out-pointer is a local.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
        return Err(Failure::last("OpenProcessToken"));
    }
    let container = container_sid(token);
    // SAFETY: the token was opened above and is closed once.
    unsafe { CloseHandle(token) };
    let container = container?;
    Ok(json!({
        "event": "identity",
        "pid": std::process::id(),
        "app_container": container.is_some(),
        "container_sid": container,
        "package": package_family(),
    }))
}
