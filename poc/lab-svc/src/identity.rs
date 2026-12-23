// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Impersonation of the built-in account `NetworkService` by a single thread.

use std::io::{Error, Result as IoResult};
use std::ptr::{null, null_mut};

use poc_win::wide;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{
    ImpersonateLoggedOnUser, LogonUserW, RevertToSelf, LOGON32_LOGON_SERVICE,
    LOGON32_PROVIDER_DEFAULT,
};

/// A token of `NetworkService`. It holds no service SID.
pub struct Account(HANDLE);

impl Account {
    /// Built-in service accounts have no password. The caller must run as `LocalSystem`.
    pub fn network_service() -> IoResult<Account> {
        let user = wide("NetworkService");
        let domain = wide("NT AUTHORITY");
        let mut token: HANDLE = null_mut();
        // SAFETY: both names are NUL-terminated, and the out-pointer is a local.
        let ok = unsafe {
            LogonUserW(
                user.as_ptr(),
                domain.as_ptr(),
                null(),
                LOGON32_LOGON_SERVICE,
                LOGON32_PROVIDER_DEFAULT,
                &raw mut token,
            )
        };
        if ok == 0 {
            return Err(Error::last_os_error());
        }
        Ok(Account(token))
    }

    /// The calling thread acts as this account until the result is dropped.
    pub fn enter(&self) -> IoResult<Impersonation> {
        // SAFETY: the token is open for as long as `self` lives.
        if unsafe { ImpersonateLoggedOnUser(self.0) } == 0 {
            return Err(Error::last_os_error());
        }
        Ok(Impersonation(()))
    }
}

impl Drop for Account {
    fn drop(&mut self) {
        // SAFETY: the handle came from LogonUserW and is closed once.
        unsafe { CloseHandle(self.0) };
    }
}

pub struct Impersonation(());

impl Drop for Impersonation {
    fn drop(&mut self) {
        // SAFETY: a plain call on the calling thread.
        if unsafe { RevertToSelf() } == 0 {
            // Going on under the wrong account would falsify every later probe of this thread.
            std::process::abort();
        }
    }
}
