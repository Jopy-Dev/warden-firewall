// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Opens connections on different kinds of threads. Windows records which thread bound a socket, so
//! the kind of thread may decide which service a connection in a shared process is attributed to.

use std::ffi::c_void;
use std::io;
use std::net::{SocketAddr, TcpStream};
use std::ptr::null;
use std::sync::mpsc::{channel, sync_channel, Sender, SyncSender};
use std::sync::OnceLock;
use std::time::Duration;

use windows_sys::Win32::System::Threading::{TrySubmitThreadpoolCallback, PTP_CALLBACK_INSTANCE};

/// The thread that opens a connection for a service.
#[derive(Clone, Copy, Debug)]
pub enum Opener {
    /// The service's own worker thread, created from its `ServiceMain`.
    Worker,
    /// A thread of the process's default thread pool, on request of the worker thread.
    Pool,
    /// One helper thread that all services of the process share, created by the first that needs it.
    Helper,
}

impl Opener {
    pub const ALL: [Opener; 3] = [Opener::Worker, Opener::Pool, Opener::Helper];

    pub fn name(self) -> &'static str {
        match self {
            Opener::Worker => "worker",
            Opener::Pool => "pool",
            Opener::Helper => "helper",
        }
    }

    pub fn connect(self, target: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
        let (reply, answer) = sync_channel(1);
        let job = Job {
            target,
            timeout,
            reply,
        };
        match self {
            Opener::Worker => job.run(),
            Opener::Pool => submit_to_pool(job)?,
            Opener::Helper => helper().send(job).map_err(io::Error::other)?,
        }
        answer.recv().map_err(io::Error::other)?
    }
}

struct Job {
    target: SocketAddr,
    timeout: Duration,
    reply: SyncSender<io::Result<TcpStream>>,
}

impl Job {
    fn run(self) {
        // The receiver waits for exactly one answer, so sending cannot fail in a way that matters.
        let _ = self
            .reply
            .send(TcpStream::connect_timeout(&self.target, self.timeout));
    }
}

unsafe extern "system" fn pool_callback(_instance: PTP_CALLBACK_INSTANCE, context: *mut c_void) {
    // SAFETY: `context` is the Box<Job> from `submit_to_pool`; the pool runs each callback once.
    unsafe { Box::from_raw(context.cast::<Job>()) }.run();
}

fn submit_to_pool(job: Job) -> io::Result<()> {
    let context = Box::into_raw(Box::new(job));
    // SAFETY: a valid callback and a context that the callback takes over; default environment.
    if unsafe { TrySubmitThreadpoolCallback(Some(pool_callback), context.cast(), null()) } == 0 {
        let error = io::Error::last_os_error();
        // SAFETY: the pool did not take the context, so it is still owned here.
        drop(unsafe { Box::from_raw(context) });
        return Err(error);
    }
    Ok(())
}

fn helper() -> &'static Sender<Job> {
    static HELPER: OnceLock<Sender<Job>> = OnceLock::new();
    HELPER.get_or_init(|| {
        let (sender, jobs) = channel::<Job>();
        std::thread::spawn(move || jobs.into_iter().for_each(Job::run));
        sender
    })
}
