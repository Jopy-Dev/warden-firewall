// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Who is calling: facts from the token of a pipe client, and the rule who may change the policy.

use std::ptr::null_mut;

use poc_win::last_error;
use serde::Serialize;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, DuplicateTokenEx, GetSidSubAuthority,
    GetSidSubAuthorityCount, GetTokenInformation, RevertToSelf, SecurityIdentification,
    TokenElevation, TokenElevationType, TokenImpersonation, TokenIntegrityLevel,
    TokenIsAppContainer, TokenUser, WinBuiltinAdministratorsSid, WinNetworkSid, TOKEN_DUPLICATE,
    TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER, WELL_KNOWN_SID_TYPE,
};
use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
};

use crate::handle::Handle;
use crate::protocol::Refusal;

/// Integrity level of elevated programs (`SECURITY_MANDATORY_HIGH_RID` in `winnt.h`).
pub const HIGH_INTEGRITY: u32 = 0x3000;
/// 32-bit units of the longest SID (`SECURITY_MAX_SID_SIZE`, 68 bytes).
const MAX_SID_UNITS: usize = 17;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[allow(clippy::struct_excessive_bools)] // Independent facts about a token, not states.
pub struct Caller {
    pub user: String,
    /// The group Administrators is in the token and enabled. In the token of an administrator who
    /// is not elevated it can only deny access.
    pub administrator: bool,
    pub elevated: bool,
    /// 1: no split token, 2: the elevated half, 3: the limited half.
    pub elevation_type: u32,
    pub integrity: u32,
    pub network: bool,
    pub app_container: bool,
}

fn token_buffer(token: &Handle, class: TOKEN_INFORMATION_CLASS) -> Result<Vec<u64>, u32> {
    let mut needed = 0u32;
    // SAFETY: a size query with a null buffer of length 0.
    unsafe { GetTokenInformation(token.raw(), class, null_mut(), 0, &raw mut needed) };
    if needed == 0 {
        return Err(last_error());
    }
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: the buffer is 8-byte aligned and at least `needed` bytes long.
    let ok = unsafe {
        GetTokenInformation(
            token.raw(),
            class,
            buffer.as_mut_ptr().cast(),
            needed,
            &raw mut needed,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    Ok(buffer)
}

/// A fact that Windows returns as one 32-bit number.
fn token_number(token: &Handle, class: TOKEN_INFORMATION_CLASS) -> Result<u32, u32> {
    let mut value = 0u32;
    let mut length = 0u32;
    // SAFETY: the out-pointer is a local of exactly the given length.
    let ok = unsafe {
        GetTokenInformation(
            token.raw(),
            class,
            (&raw mut value).cast(),
            u32::BITS / 8,
            &raw mut length,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    Ok(value)
}

fn token_user(token: &Handle) -> Result<String, u32> {
    let buffer = token_buffer(token, TokenUser)?;
    // SAFETY: TokenUser fills a TOKEN_USER whose SID lies in the same buffer.
    let text = unsafe { poc_win::sid_to_string((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid) };
    text.ok_or_else(last_error)
}

fn token_integrity(token: &Handle) -> Result<u32, u32> {
    let buffer = token_buffer(token, TokenIntegrityLevel)?;
    // SAFETY: the class fills a TOKEN_MANDATORY_LABEL whose SID lies in the same buffer; the level is
    // the last sub-authority of that SID.
    unsafe {
        let sid = (*buffer.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid;
        let count = *GetSidSubAuthorityCount(sid);
        Ok(*GetSidSubAuthority(sid, u32::from(count).saturating_sub(1)))
    }
}

/// True when the group is in the token and enabled.
fn has_group(token: &Handle, group: WELL_KNOWN_SID_TYPE) -> Result<bool, u32> {
    let mut sid = [0u32; MAX_SID_UNITS];
    let mut length = poc_win::byte_len(&sid);
    let mut member = 0;
    // SAFETY: the buffer has room for the longest SID and is aligned for one; the token is an
    // impersonation token opened for queries.
    let ok = unsafe {
        CreateWellKnownSid(group, null_mut(), sid.as_mut_ptr().cast(), &raw mut length) != 0
            && CheckTokenMembership(token.raw(), sid.as_mut_ptr().cast(), &raw mut member) != 0
    };
    if ok {
        Ok(member != 0)
    } else {
        Err(last_error())
    }
}

impl Caller {
    fn from_token(token: &Handle) -> Result<Caller, u32> {
        Ok(Caller {
            user: token_user(token)?,
            administrator: has_group(token, WinBuiltinAdministratorsSid)?,
            elevated: token_number(token, TokenElevation)? != 0,
            elevation_type: token_number(token, TokenElevationType)?,
            integrity: token_integrity(token)?,
            network: has_group(token, WinNetworkSid)?,
            app_container: token_number(token, TokenIsAppContainer)? != 0,
        })
    }

    /// The program at the other end of a pipe, from the token that Windows recorded for it. The
    /// engine acts as this caller only for the time it takes to open that token.
    pub fn of_client(pipe: HANDLE) -> Result<Caller, u32> {
        // SAFETY: `pipe` is the server end of a pipe that is open for the whole call.
        if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
            return Err(last_error());
        }
        let mut token: HANDLE = null_mut();
        // SAFETY: a pseudo handle and a local out-pointer; the token is opened as the engine itself.
        let opened =
            unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &raw mut token) } != 0;
        let code = last_error();
        // SAFETY: a plain call on the calling thread.
        if unsafe { RevertToSelf() } == 0 {
            // Going on under the account of the caller would falsify everything that follows.
            std::process::abort();
        }
        if !opened {
            return Err(code);
        }
        Caller::from_token(&Handle::new(token)?)
    }

    /// This process.
    pub fn of_self() -> Result<Caller, u32> {
        let mut primary: HANDLE = null_mut();
        // SAFETY: a pseudo handle and a local out-pointer.
        let opened = unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY | TOKEN_DUPLICATE,
                &raw mut primary,
            )
        };
        if opened == 0 {
            return Err(last_error());
        }
        let primary = Handle::new(primary)?;
        let mut token: HANDLE = null_mut();
        // SAFETY: an open token and a local out-pointer; the group check needs an impersonation token.
        let copied = unsafe {
            DuplicateTokenEx(
                primary.raw(),
                TOKEN_QUERY,
                std::ptr::null(),
                SecurityIdentification,
                TokenImpersonation,
                &raw mut token,
            )
        };
        if copied == 0 {
            return Err(last_error());
        }
        Caller::from_token(&Handle::new(token)?)
    }

    /// Only an elevated administrator of this computer may change the policy. The elevation flag
    /// alone is not enough: Windows also sets it for `LocalService` and `NetworkService`.
    pub fn may_change(&self) -> Result<(), Refusal> {
        if self.network {
            Err(Refusal::Remote)
        } else if self.app_container {
            Err(Refusal::AppContainer)
        } else if !self.administrator {
            Err(Refusal::NotAdministrator)
        } else if !self.elevated {
            Err(Refusal::NotElevated)
        } else if self.integrity < HIGH_INTEGRITY {
            Err(Refusal::LowIntegrity)
        } else {
            Ok(())
        }
    }
}
