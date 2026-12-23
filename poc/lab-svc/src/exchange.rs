// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Probes over TCP and UDP, IPv4 and IPv6, with new flows and with flows that stay open; the thread
//! can act as another account while it opens or uses a flow.
//!
//! A new TCP flow only connects. Every other probe sends a request and waits for its reply. The
//! request is a DNS query, so that a public DNS server answers it as well as the echo server of
//! this program does; both replies start with the ID of the request.

use std::io::{Error, ErrorKind, Read, Result as IoResult, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use poc_log::Logger;
use serde_json::{json, Value};

use crate::identity::Account;
use crate::target::{Probe, Target, Transport};
use crate::{delegate, socket, ServiceState};

/// Longest wait for a connection and for a reply.
const REPLY_TIMEOUT: Duration = Duration::from_millis(800);
/// Header flags and counts, the name `example.com`, type A, class IN (RFC 1035); the ID precedes it.
const QUERY_AFTER_ID: &[u8] =
    b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
const MAX_REPLY: usize = 1500;

pub enum Flow {
    Tcp(TcpStream),
    Udp(UdpSocket),
}

impl Flow {
    fn open(target: &Target) -> IoResult<Flow> {
        let flow = match target.transport {
            Transport::Tcp => {
                Flow::Tcp(TcpStream::connect_timeout(&target.address, REPLY_TIMEOUT)?)
            }
            Transport::Udp => {
                let flow = Flow::create(target)?;
                flow.connect(target.address)?;
                flow
            }
        };
        flow.limit_waiting()?;
        Ok(flow)
    }

    /// A socket without a connection.
    fn create(target: &Target) -> IoResult<Flow> {
        match target.transport {
            Transport::Tcp => socket::create().map(Flow::Tcp),
            Transport::Udp => {
                let any_port: SocketAddr = if target.address.is_ipv4() {
                    (Ipv4Addr::UNSPECIFIED, 0).into()
                } else {
                    (Ipv6Addr::UNSPECIFIED, 0).into()
                };
                UdpSocket::bind(any_port).map(Flow::Udp)
            }
        }
    }

    fn connect(&self, address: SocketAddr) -> IoResult<()> {
        match (self, address) {
            (Flow::Udp(socket), _) => socket.connect(address),
            (Flow::Tcp(stream), SocketAddr::V4(address)) => socket::connect(stream, address),
            (Flow::Tcp(_), SocketAddr::V6(_)) => Err(ErrorKind::Unsupported.into()),
        }
    }

    fn limit_waiting(&self) -> IoResult<()> {
        match self {
            Flow::Tcp(stream) => stream.set_read_timeout(Some(REPLY_TIMEOUT)),
            Flow::Udp(socket) => socket.set_read_timeout(Some(REPLY_TIMEOUT)),
        }
    }

    fn local_port(&self) -> Option<u16> {
        let address = match self {
            Flow::Tcp(stream) => stream.local_addr(),
            Flow::Udp(socket) => socket.local_addr(),
        };
        address.ok().map(|address| address.port())
    }

    fn send(&mut self, data: &[u8]) -> IoResult<()> {
        match self {
            Flow::Tcp(stream) => stream.write_all(data),
            Flow::Udp(socket) => socket.send(data).map(drop),
        }
    }

    /// Waits for the reply to `id`; replies to earlier requests are skipped.
    fn receive(&mut self, id: [u8; 2]) -> IoResult<()> {
        let started = Instant::now();
        let mut buffer = [0; MAX_REPLY];
        while started.elapsed() < REPLY_TIMEOUT {
            let length = match self {
                Flow::Tcp(stream) => stream.read(&mut buffer)?,
                Flow::Udp(socket) => socket.recv(&mut buffer)?,
            };
            if length == 0 {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            if buffer[..length].starts_with(&id) {
                return Ok(());
            }
        }
        Err(ErrorKind::TimedOut.into())
    }
}

/// A failed probe and the step at which it failed.
pub struct Failure {
    pub step: &'static str,
    pub error: Error,
}

pub fn at(step: &'static str) -> impl FnOnce(Error) -> Failure {
    move |error| Failure { step, error }
}

pub struct Prober {
    target: Target,
    flow: Option<Flow>,
    /// Logged on with the first probe that impersonates.
    account: Option<Account>,
}

impl Prober {
    pub fn new(target: Target) -> Prober {
        Prober {
            target,
            flow: None,
            account: None,
        }
    }

    /// True when the next probe uses a flow that an earlier probe opened.
    pub fn has_open_flow(&self) -> bool {
        self.flow.is_some()
    }

    /// The local port of the flow that stays open.
    fn open_port(&self) -> Option<u16> {
        self.flow.as_ref().and_then(Flow::local_port)
    }

    /// Runs `work`, as the other account if `impersonate` says so.
    fn act<T>(&self, impersonate: bool, work: impl FnOnce() -> T) -> Result<T, Failure> {
        let account = self.account.as_ref().filter(|_| impersonate);
        let identity = account.map(Account::enter).transpose();
        let _identity = identity.map_err(at("impersonate"))?;
        Ok(work())
    }

    fn open(&self) -> Result<Flow, Failure> {
        let Some(stage) = self.target.impersonate else {
            return Flow::open(&self.target).map_err(at("connect"));
        };
        let flow = self.act(stage.socket, || Flow::create(&self.target))?;
        let flow = flow.map_err(at("socket"))?;
        flow.limit_waiting().map_err(at("socket"))?;
        self.act(stage.usage, || flow.connect(self.target.address))?
            .map_err(at("connect"))?;
        Ok(flow)
    }

    pub fn probe(&mut self, attempt: u64) -> Result<(), Failure> {
        if self.target.impersonate.is_some() && self.account.is_none() {
            self.account = Some(Account::network_service().map_err(at("impersonate"))?);
        }
        let mut flow = match self.flow.take() {
            Some(flow) => flow,
            None => self.open()?,
        };
        let udp = self.target.transport == Transport::Udp;
        let result = if udp || self.target.keep_open {
            let usage = self.target.impersonate.is_some_and(|stage| stage.usage);
            self.act(usage, || request(&mut flow, attempt))?
        } else {
            Ok(())
        };
        // Programs drop a broken TCP connection but go on using their UDP socket.
        if self.target.keep_open && (udp || result.is_ok()) {
            self.flow = Some(flow);
        }
        result
    }
}

fn request(flow: &mut Flow, attempt: u64) -> Result<(), Failure> {
    let [.., high, low] = attempt.to_be_bytes();
    let id = [high, low];
    let query = [&id, QUERY_AFTER_ID].concat();
    flow.send(&query).map_err(at("send"))?;
    flow.receive(id).map_err(at("receive"))
}

/// Adds the reason of a failed probe to its log entry.
fn describe(failure: &Failure, details: &mut Value) {
    let Failure { step, error } = failure;
    let code = error.raw_os_error().and_then(|c| u32::try_from(c).ok());
    details["step"] = json!(step);
    details["error"] = json!(code.map(poc_log::error_value));
    details["kind"] = json!(format!("{:?}", error.kind()));
    if code.is_none() {
        details["message"] = json!(error.to_string());
    }
}

/// Repeats one probe until the service stops. `attempt` gets the number of the attempt and may add
/// details to its log entry.
fn repeat(
    state: &ServiceState,
    log: &Logger,
    (target, interval): (&str, Duration),
    mut attempt: impl FnMut(u64, &mut Value) -> Result<(), Failure>,
) {
    for number in 1.. {
        let started = Instant::now();
        let mut details = json!({ "service": state.name, "attempt": number, "target": target });
        let result = attempt(number, &mut details);
        details["elapsed_ms"] =
            json!(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
        let outcome = match result {
            Ok(()) => "connected",
            Err(failure) => {
                describe(&failure, &mut details);
                "failed"
            }
        };
        log.event("probe", outcome, details);
        if state.wait_stop(interval) {
            return;
        }
    }
}

fn probe_until_stopped(state: &ServiceState, log: &Logger, probe: &Probe, interval: Duration) {
    let schedule = (probe.text(), interval);
    match probe {
        Probe::Exchange(target) => {
            let mut prober = Prober::new(target.clone());
            repeat(state, log, schedule, |attempt, details| {
                details["open_flow"] = json!(prober.has_open_flow());
                let result = prober.probe(attempt);
                details["local_port"] = json!(prober.open_port());
                result
            });
        }
        Probe::Delegated(delegated) => repeat(state, log, schedule, |attempt, _| {
            delegate::probe(delegated, &state.name, attempt)
        }),
    }
}

/// Probes every target on its own thread until the service stops.
pub fn probe_all(state: &ServiceState, log: &Logger, probes: &[Probe], interval: Duration) {
    std::thread::scope(|scope| {
        for probe in probes {
            scope.spawn(move || probe_until_stopped(state, log, probe, interval));
        }
    });
}
