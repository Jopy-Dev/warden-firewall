// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Process token inspection: which user and group SIDs, including service SIDs, a process carries.

use std::ptr::null_mut;

use poc_win::{byte_len, last_error};
use serde_json::{json, Value};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenGroups, TokenUser, SID_AND_ATTRIBUTES, TOKEN_GROUPS,
    TOKEN_INFORMATION_CLASS, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::engine::Failure;

/// Prefix of every service SID (`NT SERVICE\<name>`).
const SERVICE_SID_PREFIX: &str = "S-1-5-80-";

struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the handle came from OpenProcess or OpenProcessToken and is closed once.
            unsafe { CloseHandle(self.0) };
        }
    }
}

fn describe(entry: &SID_AND_ATTRIBUTES) -> Value {
    // SAFETY: token entries carry valid SIDs for the lifetime of the token buffer.
    let (sid, account) = unsafe {
        (
            poc_win::sid_to_string(entry.Sid),
            poc_win::sid_account(entry.Sid),
        )
    };
    let personal = sid.as_deref().is_some_and(poc_win::is_personal_sid);
    json!({
        "sid": sid.as_deref().map(poc_win::public_sid),
        "account": account.filter(|_| !personal),
        "attributes": format!("{:#010x}", entry.Attributes),
    })
}

/// SID of the account that runs this program.
pub fn own_user() -> Result<String, Failure> {
    let token = open_token(std::process::id())?;
    let buffer = token_info(&token, TokenUser, "GetTokenInformation(TokenUser)")?;
    // SAFETY: TokenUser fills a TOKEN_USER with a valid SID at the start of the buffer.
    unsafe { poc_win::sid_to_string((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid) }.ok_or(
        Failure {
            api: "ConvertSidToStringSidW",
            code: last_error(),
        },
    )
}

fn token_info(
    token: &Handle,
    class: TOKEN_INFORMATION_CLASS,
    api: &'static str,
) -> Result<Vec<u64>, Failure> {
    let mut needed = 0u32;
    // SAFETY: a size query with a null buffer of length 0.
    unsafe { GetTokenInformation(token.0, class, null_mut(), 0, &raw mut needed) };
    if needed == 0 {
        return Err(Failure {
            api,
            code: last_error(),
        });
    }
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: the buffer is 8-byte aligned and at least `needed` bytes long.
    let ok = unsafe {
        GetTokenInformation(
            token.0,
            class,
            buffer.as_mut_ptr().cast(),
            byte_len(&buffer),
            &raw mut needed,
        )
    };
    if ok == 0 {
        return Err(Failure {
            api,
            code: last_error(),
        });
    }
    Ok(buffer)
}

fn open_token(pid: u32) -> Result<Handle, Failure> {
    // SAFETY: plain handle-returning call; the handle is closed by `Handle`.
    let process = Handle(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) });
    if process.0.is_null() {
        return Err(Failure {
            api: "OpenProcess",
            code: last_error(),
        });
    }
    let mut token: HANDLE = null_mut();
    // SAFETY: valid process handle and out-pointer.
    if unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &raw mut token) } == 0 {
        return Err(Failure {
            api: "OpenProcessToken",
            code: last_error(),
        });
    }
    Ok(Handle(token))
}

/// User and group SIDs of a process token, with the service SIDs listed separately.
pub fn process_token(pid: u32) -> Result<Value, Failure> {
    let token = open_token(pid)?;
    let user_buffer = token_info(&token, TokenUser, "GetTokenInformation(TokenUser)")?;
    // SAFETY: TokenUser fills a TOKEN_USER at the start of the buffer.
    let user = describe(unsafe { &(*user_buffer.as_ptr().cast::<TOKEN_USER>()).User });

    let groups_buffer = token_info(&token, TokenGroups, "GetTokenInformation(TokenGroups)")?;
    // SAFETY: TokenGroups fills a TOKEN_GROUPS followed by GroupCount entries in the same buffer.
    let groups = unsafe {
        let header = &*groups_buffer.as_ptr().cast::<TOKEN_GROUPS>();
        std::slice::from_raw_parts(header.Groups.as_ptr(), header.GroupCount as usize)
    };
    let all: Vec<Value> = groups.iter().map(describe).collect();
    let service_sids: Vec<Value> = all
        .iter()
        .filter(|group| {
            group["sid"]
                .as_str()
                .is_some_and(|s| s.starts_with(SERVICE_SID_PREFIX))
        })
        .cloned()
        .collect();
    Ok(json!({
        "pid": pid,
        "user": user,
        "group_count": groups.len(),
        "service_sids": service_sids,
        "groups": all,
    }))
}
