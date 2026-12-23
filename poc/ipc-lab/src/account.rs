// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Starts a program under another account, so that one test script can act as many callers. Needs
//! `LocalSystem`. The local accounts are created by the script in the sandbox, with one random
//! password that reaches this program in an environment variable and goes no further.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::windows::io::FromRawHandle;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::str::FromStr;

use poc_win::{last_error, wide};
use windows_sys::Win32::Foundation::{
    LocalFree, SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::{
    DuplicateTokenEx, GetTokenInformation, LogonUserW, SecurityImpersonation, SetTokenInformation,
    TokenIntegrityLevel, TokenLinkedToken, TokenPrimary, LOGON32_LOGON_INTERACTIVE,
    LOGON32_LOGON_NETWORK, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, PSID,
    SECURITY_ATTRIBUTES, SID_AND_ATTRIBUTES, TOKEN_ALL_ACCESS, TOKEN_LINKED_TOKEN,
    TOKEN_MANDATORY_LABEL,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, GetExitCodeProcess, WaitForSingleObject, CREATE_UNICODE_ENVIRONMENT,
    DETACHED_PROCESS, INFINITE, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW,
};

use crate::handle::Handle;

const PASSWORD_VARIABLE: &str = "WARDEN_LAB_PASSWORD";
const LOW_INTEGRITY: &str = "S-1-16-4096";
/// `SE_GROUP_INTEGRITY` in `winnt.h`.
const SE_GROUP_INTEGRITY: u32 = 0x20;

/// The callers of the test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Account {
    /// A signed-in administrator whose program is elevated.
    Admin,
    /// The same person's programs without elevation: what most programs on a PC are.
    AdminUnelevated,
    /// The same person after signing in over the network, as a client on another computer does.
    AdminNetwork,
    /// A signed-in user without administrator rights.
    User,
    UserNetwork,
    /// A program of that user with low integrity, like a part of a web browser.
    LowIntegrity,
    /// A member of the group Network Configuration Operators, elevated and not.
    Operator,
    OperatorUnelevated,
    LocalService,
    NetworkService,
}

/// The names on the command line.
const ACCOUNTS: [(&str, Account); 10] = [
    ("admin", Account::Admin),
    ("admin-unelevated", Account::AdminUnelevated),
    ("admin-network", Account::AdminNetwork),
    ("user", Account::User),
    ("user-network", Account::UserNetwork),
    ("low-integrity", Account::LowIntegrity),
    ("operator", Account::Operator),
    ("operator-unelevated", Account::OperatorUnelevated),
    ("local-service", Account::LocalService),
    ("network-service", Account::NetworkService),
];

impl FromStr for Account {
    type Err = String;

    fn from_str(text: &str) -> Result<Account, String> {
        ACCOUNTS
            .iter()
            .find(|(name, _)| *name == text)
            .map(|(_, account)| *account)
            .ok_or_else(|| format!("unknown account {text}"))
    }
}

impl Account {
    fn name(self) -> &'static str {
        match self {
            Account::Admin | Account::AdminUnelevated | Account::AdminNetwork => "LabAdmin",
            Account::User | Account::UserNetwork | Account::LowIntegrity => "LabUser",
            Account::Operator | Account::OperatorUnelevated => "LabOperator",
            Account::LocalService => "LocalService",
            Account::NetworkService => "NetworkService",
        }
    }

    fn log_on(self) -> Result<Handle, u32> {
        let user = wide(self.name());
        let password = wide(&std::env::var(PASSWORD_VARIABLE).unwrap_or_default());
        let secret = password.as_ptr();
        let (domain, secret, kind) = match self {
            Account::LocalService | Account::NetworkService => {
                (wide("NT AUTHORITY"), null(), LOGON32_LOGON_SERVICE)
            }
            Account::AdminNetwork | Account::UserNetwork => {
                (wide("."), secret, LOGON32_LOGON_NETWORK)
            }
            _ => (wide("."), secret, LOGON32_LOGON_INTERACTIVE),
        };
        let mut token: HANDLE = null_mut();
        // SAFETY: NUL-terminated strings that outlive the call, and a local out-pointer.
        let ok = unsafe {
            LogonUserW(
                user.as_ptr(),
                domain.as_ptr(),
                secret,
                kind,
                LOGON32_PROVIDER_DEFAULT,
                &raw mut token,
            )
        };
        if ok == 0 {
            return Err(last_error());
        }
        Handle::new(token)
    }

    /// The token for this caller. An administrator gets two when they sign in: the limited one,
    /// which their programs use, and the full one that is linked to it.
    fn token(self) -> Result<Handle, u32> {
        let token = self.log_on()?;
        match self {
            Account::Admin | Account::Operator => primary(&linked(&token)?),
            Account::LowIntegrity => {
                let token = primary(&token)?;
                lower_integrity(&token)?;
                Ok(token)
            }
            _ => primary(&token),
        }
    }
}

fn linked(token: &Handle) -> Result<Handle, u32> {
    let mut value = TOKEN_LINKED_TOKEN::default();
    let mut length = 0u32;
    // SAFETY: the out-pointer is a local of exactly the given length.
    let ok = unsafe {
        GetTokenInformation(
            token.raw(),
            TokenLinkedToken,
            (&raw mut value).cast(),
            u32::try_from(size_of::<TOKEN_LINKED_TOKEN>()).unwrap_or_default(),
            &raw mut length,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    Handle::new(value.LinkedToken)
}

fn primary(token: &Handle) -> Result<Handle, u32> {
    let mut copy: HANDLE = null_mut();
    // SAFETY: an open token and a local out-pointer.
    let ok = unsafe {
        DuplicateTokenEx(
            token.raw(),
            TOKEN_ALL_ACCESS,
            null(),
            SecurityImpersonation,
            TokenPrimary,
            &raw mut copy,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    Handle::new(copy)
}

fn lower_integrity(token: &Handle) -> Result<(), u32> {
    let text = wide(LOW_INTEGRITY);
    let mut sid: PSID = null_mut();
    // SAFETY: a NUL-terminated string and a local out-pointer; the SID is freed after its last use.
    unsafe {
        if ConvertStringSidToSidW(text.as_ptr(), &raw mut sid) == 0 {
            return Err(last_error());
        }
        let label = TOKEN_MANDATORY_LABEL {
            Label: SID_AND_ATTRIBUTES {
                Sid: sid,
                Attributes: SE_GROUP_INTEGRITY,
            },
        };
        let ok = SetTokenInformation(
            token.raw(),
            TokenIntegrityLevel,
            (&raw const label).cast(),
            u32::try_from(size_of::<TOKEN_MANDATORY_LABEL>()).unwrap_or_default(),
        );
        let code = last_error();
        LocalFree(sid);
        if ok == 0 {
            return Err(code);
        }
    }
    Ok(())
}

/// A pipe between this process and a child: the end that the child inherits, and our own.
fn channel(child_writes: bool) -> Result<(Handle, File), u32> {
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or_default(),
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    };
    let (mut reader, mut writer): (HANDLE, HANDLE) = (INVALID_HANDLE_VALUE, INVALID_HANDLE_VALUE);
    // SAFETY: local out-pointers and attributes that live until after the call.
    if unsafe { CreatePipe(&raw mut reader, &raw mut writer, &raw const attributes, 0) } == 0 {
        return Err(last_error());
    }
    let (child, own) = if child_writes {
        (writer, reader)
    } else {
        (reader, writer)
    };
    // SAFETY: both handles were just created; each gets exactly one owner.
    unsafe {
        SetHandleInformation(own, HANDLE_FLAG_INHERIT, 0);
        Ok((Handle::new(child)?, File::from_raw_handle(own)))
    }
}

/// The environment of a child: what a Windows program needs, and the ID of the test run. The
/// password is not in it.
fn environment() -> Vec<u16> {
    ["SystemRoot", "WARDEN_POC_RUN_ID"]
        .iter()
        .filter_map(|name| {
            let value = std::env::var(name).ok()?;
            Some(format!("{name}={value}"))
        })
        .flat_map(|entry| wide(&entry))
        .chain([0])
        .collect()
}

pub fn command_line(program: &Path, arguments: &[String]) -> String {
    let mut line = format!("\"{}\"", program.display());
    for argument in arguments {
        if argument.contains(' ') || argument.is_empty() {
            let _ = write!(line, " \"{argument}\"");
        } else {
            line.push(' ');
            line.push_str(argument);
        }
    }
    line
}

/// A running program of another account.
pub struct Child {
    process: Handle,
    pub pid: u32,
    input: Option<File>,
    output: BufReader<File>,
}

impl Child {
    pub fn start(account: Account, program: &Path, arguments: &[String]) -> Result<Child, u32> {
        let token = account.token()?;
        let (child_input, input) = channel(false)?;
        let (child_output, output) = channel(true)?;
        let startup = STARTUPINFOW {
            cb: u32::try_from(size_of::<STARTUPINFOW>()).unwrap_or_default(),
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: child_input.raw(),
            hStdOutput: child_output.raw(),
            hStdError: child_output.raw(),
            ..STARTUPINFOW::default()
        };
        let mut line = wide(&command_line(program, arguments));
        let environment = environment();
        let folder = program.parent().map(|path| wide(&path.to_string_lossy()));
        let mut information = PROCESS_INFORMATION::default();
        // SAFETY: every pointer refers to a local that outlives the call; the command line is
        // writable, as the function asks, and the environment ends with two NUL characters.
        let ok = unsafe {
            CreateProcessAsUserW(
                token.raw(),
                null(),
                line.as_mut_ptr(),
                null(),
                null(),
                1,
                CREATE_UNICODE_ENVIRONMENT | DETACHED_PROCESS,
                environment.as_ptr().cast(),
                folder.as_ref().map_or(null(), Vec::as_ptr),
                &raw const startup,
                &raw mut information,
            )
        };
        if ok == 0 {
            return Err(last_error());
        }
        drop(Handle::new(information.hThread));
        Ok(Child {
            process: Handle::new(information.hProcess)?,
            pid: information.dwProcessId,
            input: Some(input),
            output: BufReader::new(output),
        })
    }

    pub fn say(&mut self, line: &str) -> std::io::Result<()> {
        match &mut self.input {
            Some(input) => writeln!(input, "{line}"),
            None => Ok(()),
        }
    }

    pub fn hear(&mut self) -> String {
        let mut line = String::new();
        // A program that ended without a line leaves the text empty.
        let _ = self.output.read_line(&mut line);
        line.trim().to_owned()
    }

    /// Closes the input, reads the rest of the output, and waits for the end.
    pub fn finish(mut self) -> (String, u32) {
        self.input = None;
        let mut rest = Vec::new();
        let _ = self.output.read_to_end(&mut rest);
        let mut code = 0u32;
        // SAFETY: an open process handle and a local out-pointer.
        unsafe {
            WaitForSingleObject(self.process.raw(), INFINITE);
            GetExitCodeProcess(self.process.raw(), &raw mut code);
        }
        (String::from_utf8_lossy(&rest).into_owned(), code)
    }
}
