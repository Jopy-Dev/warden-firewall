// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Named pipes in message mode with a time limit on every operation, for both ends.

use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use poc_win::{last_error, wide};
use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{
    LocalFree, ERROR_IO_PENDING, ERROR_MORE_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, HANDLE,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    IsWellKnownSid, WinLocalSystemSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    SetNamedPipeHandleState, WaitNamedPipeW, PIPE_READMODE_MESSAGE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_MESSAGE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE};
use windows_sys::Win32::System::IO::{
    CancelIoEx, GetOverlappedResult, GetOverlappedResultEx, OVERLAPPED,
};

use crate::handle::Handle;

/// What a client needs: read and write data and attributes, read the owner, wait. It leaves out the
/// right to create a further instance of the pipe, which `GENERIC_WRITE` contains.
pub const CLIENT_RIGHTS: u32 = 0x0012_0183;
/// Size of the buffers that Windows keeps per connection. A longer write waits for the reader.
const BUFFER_SIZE: u32 = 4096;
const DEFAULT_WAIT_MS: u32 = 50;

pub enum Received {
    /// Number of bytes of a complete message.
    Message(usize),
    /// The buffer is full, and the message goes on.
    TooLarge,
}

/// One end of a connection.
pub struct Endpoint {
    pipe: Handle,
    /// Signaled when an operation ends. One thread uses an endpoint, one operation at a time.
    done: Handle,
}

fn milliseconds(limit: Option<Duration>) -> u32 {
    limit.map_or(INFINITE, |limit| {
        u32::try_from(limit.as_millis()).unwrap_or(INFINITE - 1)
    })
}

impl Endpoint {
    pub fn new(pipe: Handle) -> Result<Endpoint, u32> {
        // SAFETY: an unnamed manual-reset event without a security descriptor.
        let done = Handle::new(unsafe { CreateEventW(null(), 1, 0, null()) })?;
        Ok(Endpoint { pipe, done })
    }

    pub fn raw(&self) -> HANDLE {
        self.pipe.raw()
    }

    /// Starts an operation and waits until it ends. After the time limit it is canceled, and Windows
    /// has let go of the buffer before this returns.
    fn finish(
        &self,
        limit: Option<Duration>,
        start: impl FnOnce(*mut OVERLAPPED) -> BOOL,
    ) -> Result<usize, u32> {
        let mut operation = OVERLAPPED {
            hEvent: self.done.raw(),
            ..OVERLAPPED::default()
        };
        if start(&raw mut operation) == 0 {
            let code = last_error();
            if code != ERROR_IO_PENDING {
                return Err(code);
            }
        }
        let mut bytes = 0u32;
        // SAFETY: `operation` stays in place until it has ended, here or after the cancellation.
        let ended = unsafe {
            GetOverlappedResultEx(
                self.raw(),
                &raw const operation,
                &raw mut bytes,
                milliseconds(limit),
                0,
            )
        };
        if ended != 0 {
            return Ok(bytes as usize);
        }
        let code = last_error();
        if code != WAIT_TIMEOUT {
            return Err(code);
        }
        // SAFETY: as above; the second call waits for the end of the canceled operation, which may
        // still have succeeded.
        let ended = unsafe {
            CancelIoEx(self.raw(), &raw const operation);
            GetOverlappedResult(self.raw(), &raw const operation, &raw mut bytes, 1)
        };
        if ended != 0 {
            return Ok(bytes as usize);
        }
        Err(WAIT_TIMEOUT)
    }

    pub fn read(&self, buffer: &mut [u8], limit: Duration) -> Result<Received, u32> {
        let length = poc_win::byte_len(buffer);
        let target = buffer.as_mut_ptr();
        let result = self.finish(Some(limit), |operation| {
            // SAFETY: the buffer outlives the operation, because `finish` waits for its end.
            unsafe { ReadFile(self.raw(), target, length, null_mut(), operation) }
        });
        match result {
            Ok(bytes) => Ok(Received::Message(bytes)),
            Err(ERROR_MORE_DATA) => Ok(Received::TooLarge),
            Err(code) => Err(code),
        }
    }

    pub fn write(&self, message: &[u8], limit: Duration) -> Result<(), u32> {
        let length = poc_win::byte_len(message);
        self.finish(Some(limit), |operation| {
            // SAFETY: the message outlives the operation, because `finish` waits for its end.
            unsafe { WriteFile(self.raw(), message.as_ptr(), length, null_mut(), operation) }
        })
        .map(drop)
    }

    /// Server end: waits for the next client.
    pub fn accept(&self, limit: Option<Duration>) -> Result<(), u32> {
        let result = self.finish(limit, |operation| {
            // SAFETY: the server end of a pipe, and an operation that `finish` waits for.
            unsafe { ConnectNamedPipe(self.raw(), operation) }
        });
        match result {
            Ok(_) | Err(ERROR_PIPE_CONNECTED) => Ok(()),
            Err(code) => Err(code),
        }
    }

    /// Server end: ends the connection. What the client has not read yet is lost.
    pub fn disconnect(&self) {
        // SAFETY: the server end of a pipe.
        unsafe { DisconnectNamedPipe(self.raw()) };
    }

    /// Server end: the process that opened the connection. It may no longer be the one that writes,
    /// so this number is for the log only.
    pub fn client_process(&self) -> u32 {
        let mut pid = 0u32;
        // SAFETY: the server end of a pipe and a local out-pointer.
        unsafe { GetNamedPipeClientProcessId(self.raw(), &raw mut pid) };
        pid
    }

    /// Client end: true when the pipe belongs to `LocalSystem`. A program without administrator
    /// rights can create a pipe of the same name, but it cannot give it this owner.
    pub fn belongs_to_system(&self) -> Result<bool, u32> {
        let mut owner: PSID = null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: an open handle and local out-pointers; `owner` points into the descriptor, which is
        // freed after its last use.
        unsafe {
            let code = GetSecurityInfo(
                self.raw(),
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &raw mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &raw mut descriptor,
            );
            if code != 0 {
                return Err(code);
            }
            let result = IsWellKnownSid(owner, WinLocalSystemSid) != 0;
            LocalFree(descriptor);
            Ok(result)
        }
    }
}

/// How a pipe is created.
pub struct Listener<'a> {
    pub name: &'a str,
    /// Owner, access list, and integrity label in SDDL; `None` for the default of Windows.
    pub sddl: Option<&'a str>,
    pub reject_remote: bool,
    pub max_instances: u32,
}

/// A security descriptor that Windows built from its text form.
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    fn new(sddl: Option<&str>) -> Result<Descriptor, u32> {
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        let Some(sddl) = sddl else {
            return Ok(Descriptor(descriptor));
        };
        let text = wide(sddl);
        // SAFETY: a NUL-terminated string and a local out-pointer.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &raw mut descriptor,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(last_error());
        }
        Ok(Descriptor(descriptor))
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: null, or memory that the conversion allocated with LocalAlloc.
        unsafe { LocalFree(self.0) };
    }
}

impl Listener<'_> {
    /// Creates one instance. With `first`, the call fails when a pipe of this name exists already.
    pub fn create(&self, first: bool) -> Result<Endpoint, u32> {
        let name = wide(&format!(r"\\.\pipe\{}", self.name));
        let descriptor = Descriptor::new(self.sddl)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or_default(),
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
        if first {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        let mut pipe_mode = PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT;
        if self.reject_remote {
            pipe_mode |= PIPE_REJECT_REMOTE_CLIENTS;
        }
        // SAFETY: a NUL-terminated name and a descriptor that lives until after the call.
        let pipe = Handle::new(unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                open_mode,
                pipe_mode,
                self.max_instances,
                BUFFER_SIZE,
                BUFFER_SIZE,
                DEFAULT_WAIT_MS,
                &raw const attributes,
            )
        })?;
        Endpoint::new(pipe)
    }
}

/// Opens the client end and waits up to `limit` for a free instance. `quality` says what the engine
/// may do with the identity of the caller (`SECURITY_IDENTIFICATION` and others).
pub fn connect(host: &str, name: &str, quality: u32, limit: Duration) -> Result<Endpoint, u32> {
    let path = wide(&format!(r"\\{host}\pipe\{name}"));
    let deadline = Instant::now() + limit;
    let pipe = loop {
        // SAFETY: a NUL-terminated name, no security attributes, and no template file.
        let opened = Handle::new(unsafe {
            CreateFileW(
                path.as_ptr(),
                CLIENT_RIGHTS,
                0,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | quality,
                null_mut(),
            )
        });
        let left = deadline.saturating_duration_since(Instant::now());
        match opened {
            Err(ERROR_PIPE_BUSY) if !left.is_zero() => {
                // SAFETY: a NUL-terminated name. The result does not matter: the next attempt tells.
                unsafe { WaitNamedPipeW(path.as_ptr(), milliseconds(Some(left)).max(1)) };
            }
            result => break result?,
        }
    };
    let mode = PIPE_READMODE_MESSAGE;
    // SAFETY: an open pipe handle and a local value.
    if unsafe { SetNamedPipeHandleState(pipe.raw(), &raw const mode, null(), null()) } == 0 {
        return Err(last_error());
    }
    Endpoint::new(pipe)
}
