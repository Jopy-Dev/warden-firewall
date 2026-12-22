// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Probes over TCP and UDP, IPv4 and IPv6, with new flows and with flows that stay open.
//!
//! A new TCP flow only connects. Every other probe sends a request and waits for its reply. The
//! request is a DNS query, so that a public DNS server answers it as well as the echo server of
//! this program does; both replies start with the ID of the request.

use std::io::{Error, ErrorKind, Read, Result as IoResult, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use poc_log::Logger;
use serde_json::json;

use crate::target::{Target, Transport};
use crate::ServiceState;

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
        match target.transport {
            Transport::Tcp => {
                let stream = TcpStream::connect_timeout(&target.address, REPLY_TIMEOUT)?;
                stream.set_read_timeout(Some(REPLY_TIMEOUT))?;
                Ok(Flow::Tcp(stream))
            }
            Transport::Udp => {
                let any_port: SocketAddr = if target.address.is_ipv4() {
                    (Ipv4Addr::UNSPECIFIED, 0).into()
                } else {
                    (Ipv6Addr::UNSPECIFIED, 0).into()
                };
                let socket = UdpSocket::bind(any_port)?;
                socket.connect(target.address)?;
                socket.set_read_timeout(Some(REPLY_TIMEOUT))?;
                Ok(Flow::Udp(socket))
            }
        }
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

fn at(step: &'static str) -> impl FnOnce(Error) -> Failure {
    move |error| Failure { step, error }
}

/// Probes one target; keeps the flow between probes when the target asks for it.
pub struct Prober {
    target: Target,
    flow: Option<Flow>,
}

impl Prober {
    pub fn new(target: Target) -> Prober {
        Prober { target, flow: None }
    }

    /// True when the next probe uses a flow that an earlier probe opened.
    pub fn has_open_flow(&self) -> bool {
        self.flow.is_some()
    }

    pub fn probe(&mut self, attempt: u64) -> Result<(), Failure> {
        let mut flow = match self.flow.take() {
            Some(flow) => flow,
            None => Flow::open(&self.target).map_err(at("connect"))?,
        };
        let udp = self.target.transport == Transport::Udp;
        let result = if udp || self.target.keep_open {
            request(&mut flow, attempt)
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

fn probe_until_stopped(state: &ServiceState, log: &Logger, target: &Target, interval: Duration) {
    let mut prober = Prober::new(target.clone());
    for attempt in 1.. {
        let open_flow = prober.has_open_flow();
        let started = Instant::now();
        let result = prober.probe(attempt);
        let mut details = json!({
            "service": state.name,
            "attempt": attempt,
            "target": target.text,
            "elapsed_ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "open_flow": open_flow,
        });
        let outcome = match result {
            Ok(()) => "connected",
            Err(Failure { step, error }) => {
                let code = error.raw_os_error().and_then(|c| u32::try_from(c).ok());
                details["step"] = json!(step);
                details["error"] = json!(code.map(poc_log::error_value));
                details["kind"] = json!(format!("{:?}", error.kind()));
                "failed"
            }
        };
        log.event("probe", outcome, details);
        if state.wait_stop(interval) {
            return;
        }
    }
}

/// Probes every target on a thread of its own until the service stops, so that a target that times
/// out does not delay the others.
pub fn probe_all(state: &ServiceState, log: &Logger, targets: &[Target], interval: Duration) {
    std::thread::scope(|scope| {
        for target in targets {
            scope.spawn(move || probe_until_stopped(state, log, target, interval));
        }
    });
}
