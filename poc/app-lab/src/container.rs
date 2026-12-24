// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! An `AppContainer` of its own for one test: created for the current user, used once, and deleted.

use std::mem::zeroed;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use poc_win::{from_wide, wide};
use windows_sys::core::PWSTR;
use windows_sys::Win32::Foundation::{
    CloseHandle, SetHandleInformation, ERROR_ALREADY_EXISTS, HANDLE_FLAG_INHERIT,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile,
    DeriveAppContainerSidFromAppContainerName, GetAppContainerFolderPath,
};
use windows_sys::Win32::Security::{
    CreateWellKnownSid, FreeSid, WinCapabilityInternetClientSid, PSID, SECURITY_CAPABILITIES,
    SID_AND_ATTRIBUTES,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
    InitializeProcThreadAttributeList, UpdateProcThreadAttribute, WaitForSingleObject,
    EXTENDED_STARTUPINFO_PRESENT, INFINITE, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

use crate::{Failure, Plan};

/// `SE_GROUP_ENABLED` in `winnt.h`.
const SE_GROUP_ENABLED: u32 = 4;
/// Room for a SID of the largest size, 68 bytes, aligned for its 32-bit parts.
const SID_WORDS: usize = 17;
/// `HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)`.
const ALREADY_EXISTS: u32 = 0x8007_0000 | ERROR_ALREADY_EXISTS;

fn succeeded(api: &'static str, result: i32) -> Result<(), Failure> {
    if result >= 0 {
        Ok(())
    } else {
        Err(Failure {
            api,
            code: result.cast_unsigned(),
        })
    }
}

/// SID of a container; it belongs to the caller and is freed once.
struct ContainerSid(PSID);

impl Drop for ContainerSid {
    fn drop(&mut self) {
        // SAFETY: allocated by the calls in `create`, which ask for FreeSid.
        unsafe { FreeSid(self.0) };
    }
}

/// The right to open connections to the internet, as Store apps ask for it.
fn internet_client() -> Result<[u32; SID_WORDS], Failure> {
    let mut sid = [0u32; SID_WORDS];
    let mut size = poc_win::byte_len(&sid);
    // SAFETY: the buffer is large enough for every SID, and `size` says how large it is.
    let ok = unsafe {
        CreateWellKnownSid(
            WinCapabilityInternetClientSid,
            null_mut(),
            sid.as_mut_ptr().cast(),
            &raw mut size,
        )
    };
    if ok == 0 {
        return Err(Failure::last("CreateWellKnownSid"));
    }
    Ok(sid)
}

/// Creates the container, or takes over one that an interrupted test left behind.
fn create(name: &str, capability: &SID_AND_ATTRIBUTES) -> Result<ContainerSid, Failure> {
    let name = wide(name);
    let text = wide("warden PoC: container of a test, deleted when it ends");
    let mut sid: PSID = null_mut();
    // SAFETY: NUL-terminated strings, one valid capability, and a local out-pointer.
    let result = unsafe {
        CreateAppContainerProfile(
            name.as_ptr(),
            name.as_ptr(),
            text.as_ptr(),
            capability,
            1,
            &raw mut sid,
        )
    };
    if result.cast_unsigned() == ALREADY_EXISTS {
        // SAFETY: as above.
        succeeded("DeriveAppContainerSidFromAppContainerName", unsafe {
            DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &raw mut sid)
        })?;
    } else {
        succeeded("CreateAppContainerProfile", result)?;
    }
    Ok(ContainerSid(sid))
}

pub fn delete(name: &str) -> Result<(), Failure> {
    let name = wide(name);
    // SAFETY: a NUL-terminated string.
    succeeded("DeleteAppContainerProfile", unsafe {
        DeleteAppContainerProfile(name.as_ptr())
    })
}

/// The folder that programs in the container may read. Windows deletes it with the container.
fn folder(sid: &ContainerSid) -> Result<PathBuf, Failure> {
    // SAFETY: the SID is valid until it is dropped.
    let text = unsafe { poc_win::sid_to_string(sid.0) }.unwrap_or_default();
    let text = wide(&text);
    let mut path: PWSTR = null_mut();
    // SAFETY: a NUL-terminated string and a local out-pointer.
    succeeded("GetAppContainerFolderPath", unsafe {
        GetAppContainerFolderPath(text.as_ptr(), &raw mut path)
    })?;
    // SAFETY: the call returned a NUL-terminated string that is freed with CoTaskMemFree.
    unsafe {
        let folder = PathBuf::from(from_wide(path));
        CoTaskMemFree(path.cast());
        Ok(folder)
    }
}

/// Copies this program to where the container may read it.
fn copy_program(folder: &Path) -> Result<PathBuf, Failure> {
    let failed = |error: std::io::Error| Failure {
        api: "copy the program into the container",
        code: error.raw_os_error().map_or(u32::MAX, i32::cast_unsigned),
    };
    let own = std::env::current_exe().map_err(failed)?;
    let copy = folder.join("app-lab.exe");
    std::fs::copy(own, &copy).map_err(failed)?;
    Ok(copy)
}

/// The list of attributes for the start of a process, with exactly one entry.
struct Attributes(Vec<u64>);

impl Attributes {
    fn new(capabilities: &SECURITY_CAPABILITIES) -> Result<Attributes, Failure> {
        let mut size = 0usize;
        // SAFETY: a size query without a buffer.
        unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &raw mut size) };
        let mut list = Attributes(vec![0u64; size.div_ceil(8)]);
        // SAFETY: the buffer has the size that the call asked for.
        if unsafe { InitializeProcThreadAttributeList(list.pointer(), 1, 0, &raw mut size) } == 0 {
            return Err(Failure::last("InitializeProcThreadAttributeList"));
        }
        // SAFETY: an initialized list; the capabilities outlive it, because the caller holds both.
        let ok = unsafe {
            UpdateProcThreadAttribute(
                list.pointer(),
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                std::ptr::from_ref(capabilities).cast(),
                size_of::<SECURITY_CAPABILITIES>(),
                null_mut(),
                null(),
            )
        };
        if ok == 0 {
            return Err(Failure::last("UpdateProcThreadAttribute"));
        }
        Ok(list)
    }

    fn pointer(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_mut_ptr().cast()
    }
}

pub fn command_line(program: &Path, plan: &Plan) -> String {
    format!(
        "\"{}\" probe --target {} --seconds {} --interval-ms {}",
        program.display(),
        plan.target,
        plan.time.as_secs(),
        plan.interval.as_millis()
    )
}

/// Runs the program in the container until it ends. It writes to the output of this process.
fn start_and_wait(
    program: &Path,
    plan: &Plan,
    capabilities: &SECURITY_CAPABILITIES,
) -> Result<u32, Failure> {
    let mut attributes = Attributes::new(capabilities)?;
    let path = wide(&program.display().to_string());
    let mut line = wide(&command_line(program, plan));
    // SAFETY: zeroed structures are valid defaults; every pointer in them outlives the call. The
    // standard handles belong to this process, and the new one only inherits them.
    unsafe {
        let mut startup: STARTUPINFOEXW = zeroed();
        startup.StartupInfo.cb = u32::try_from(size_of::<STARTUPINFOEXW>()).unwrap_or_default();
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
        startup.StartupInfo.hStdError = GetStdHandle(STD_ERROR_HANDLE);
        for handle in [
            startup.StartupInfo.hStdOutput,
            startup.StartupInfo.hStdError,
        ] {
            SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
        }
        startup.lpAttributeList = attributes.pointer();
        let mut process: PROCESS_INFORMATION = zeroed();
        let ok = CreateProcessW(
            path.as_ptr(),
            line.as_mut_ptr(),
            null(),
            null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT,
            null(),
            null(),
            (&raw const startup).cast(),
            &raw mut process,
        );
        let failure = Failure::last("CreateProcessW");
        DeleteProcThreadAttributeList(attributes.pointer());
        if ok == 0 {
            return Err(failure);
        }
        let mut code = 0u32;
        WaitForSingleObject(process.hProcess, INFINITE);
        GetExitCodeProcess(process.hProcess, &raw mut code);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        Ok(code)
    }
}

fn use_container(name: &str, plan: &Plan) -> Result<u32, Failure> {
    let mut internet = internet_client()?;
    let mut capability = SID_AND_ATTRIBUTES {
        Sid: internet.as_mut_ptr().cast(),
        Attributes: SE_GROUP_ENABLED,
    };
    let sid = create(name, &capability)?;
    let program = copy_program(&folder(&sid)?)?;
    let capabilities = SECURITY_CAPABILITIES {
        AppContainerSid: sid.0,
        Capabilities: &raw mut capability,
        CapabilityCount: 1,
        Reserved: 0,
    };
    start_and_wait(&program, plan, &capabilities)
}

/// Whatever happens in between, the container is deleted at the end.
pub fn run(name: &str, plan: &Plan) -> Result<(), Failure> {
    let result = use_container(name, plan);
    let deleted = delete(name);
    match result? {
        0 => deleted,
        code => Err(Failure {
            api: "the program in the container",
            code,
        }),
    }
}
