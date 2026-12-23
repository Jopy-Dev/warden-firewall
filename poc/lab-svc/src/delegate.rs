// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Probes whose network work is done by someone else for the service.

use std::ffi::OsString;
use std::io::{Error, ErrorKind, Result as IoResult};
use std::net::ToSocketAddrs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

use crate::exchange::{at, Failure};
use crate::target::{Agent, Delegated};

const CHILD_TIMEOUT: Duration = Duration::from_secs(2);
/// Windows itself gives up a lookup without an answer only after 12 s (measured).
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);
/// A transfer that BITS cannot connect is retried by BITS itself much later; the probe ends here.
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(3);
const POLL: Duration = Duration::from_millis(20);

fn system_program(name: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| OsString::from(r"C:\Windows"));
    PathBuf::from(root).join("System32").join(name)
}

/// Runs a Windows program without a window or output; an exit code other than 0 is an error.
fn run(name: &str, arguments: &[&str], timeout: Duration) -> IoResult<()> {
    let mut child = Command::new(system_program(name))
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match child.try_wait()? {
            Some(status) if status.success() => return Ok(()),
            Some(status) => return Err(Error::other(format!("{name}: {status}"))),
            None => std::thread::sleep(POLL),
        }
    }
    child.kill()?;
    child.wait()?;
    Err(ErrorKind::TimedOut.into())
}

/// Lets BITS download `url` into a temporary file of the service account.
fn transfer(url: &str, job: &str) -> IoResult<()> {
    let file = std::env::temp_dir().join(format!("{job}.bin"));
    let path = file.to_string_lossy();
    let priority = ["/transfer", job, "/download", "/priority", "FOREGROUND"];
    let result = run(
        "bitsadmin.exe",
        &[&priority[..], &[url, &path]].concat(),
        TRANSFER_TIMEOUT,
    );
    if result.is_err() {
        // The job outlives the program that made it. Without it there is nothing to cancel.
        let _ = run("bitsadmin.exe", &["/cancel", job], CHILD_TIMEOUT);
    }
    // Only a finished transfer leaves a file.
    let _ = std::fs::remove_file(&file);
    result
}

/// Looks a name up on a thread of its own, which goes on alone after the timeout.
fn lookup(name: String) -> IoResult<()> {
    let (sender, result) = channel();
    std::thread::spawn(move || {
        // After the timeout nobody waits for the result.
        let _ = sender.send((name, 0).to_socket_addrs().map(drop));
    });
    result
        .recv_timeout(LOOKUP_TIMEOUT)
        .map_err(|_| Error::from(ErrorKind::TimedOut))?
}

/// One delegated probe. The name or path it asks for tells the server who asked.
pub fn probe(delegated: &Delegated, service: &str, attempt: u64) -> Result<(), Failure> {
    let object = &delegated.object;
    match delegated.agent {
        Agent::DnsClient => lookup(format!("{service}-{attempt}.{object}")).map_err(at("lookup")),
        Agent::ChildProgram => {
            let url = format!("{object}/{service}/child/{attempt}");
            run("curl.exe", &["--silent", "--fail", &url], CHILD_TIMEOUT).map_err(at("child"))
        }
        Agent::Bits => {
            let url = format!("{object}/{service}/bits/{attempt}");
            transfer(&url, &format!("{service}-{attempt}")).map_err(at("transfer"))
        }
    }
}
