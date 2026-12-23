// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! A kernel handle that is closed once.

use poc_win::last_error;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};

pub struct Handle(HANDLE);

// SAFETY: a kernel handle is a number that every thread of the process may use.
unsafe impl Send for Handle {}
// SAFETY: as above; the calls made through a shared handle are synchronized by the kernel.
unsafe impl Sync for Handle {}

impl Handle {
    /// Takes over the handle that a Windows call has just returned, or reads why it failed.
    pub fn new(raw: HANDLE) -> Result<Handle, u32> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            return Err(last_error());
        }
        Ok(Handle(raw))
    }

    pub fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: this value owns the handle, so it is closed exactly once.
        unsafe { CloseHandle(self.0) };
    }
}
