// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! What a service probes, as text.
//!
//! `tcp:ADDRESS:PORT` and `udp:ADDRESS:PORT` exchange data with a server; `tcp-open` and `udp-open`
//! keep the flow open between probes. IPv6 addresses stand in brackets. With `@socket`, `@use`, or
//! `@both` after the transport, the thread impersonates another account in that part of the probe.
//!
//! `dns:SUFFIX`, `child:URL`, and `bits:URL` let someone else do the network work: the DNS Client, a
//! program that the service starts, and the Background Intelligent Transfer Service.

use std::net::SocketAddr;
use std::str::FromStr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Udp,
}

/// The parts of a probe in which its thread impersonates another account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stage {
    /// While the socket is created.
    pub socket: bool,
    /// While it connects, sends, and receives.
    pub usage: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// The target as given; names the probe in the log.
    pub text: String,
    pub transport: Transport,
    pub keep_open: bool,
    pub impersonate: Option<Stage>,
    pub address: SocketAddr,
}

/// Who does the network work of a delegated probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Agent {
    DnsClient,
    ChildProgram,
    Bits,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delegated {
    /// The target as given; names the probe in the log.
    pub text: String,
    pub agent: Agent,
    /// The domain suffix or the URL.
    pub object: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Probe {
    Exchange(Target),
    Delegated(Delegated),
}

impl Probe {
    pub fn text(&self) -> &str {
        match self {
            Probe::Exchange(target) => &target.text,
            Probe::Delegated(delegated) => &delegated.text,
        }
    }
}

fn invalid(text: &str) -> String {
    format!("invalid probe target {text}")
}

fn parse_stage(text: &str) -> Option<Stage> {
    let (socket, usage) = match text {
        "socket" => (true, false),
        "use" => (false, true),
        "both" => (true, true),
        _ => return None,
    };
    Some(Stage { socket, usage })
}

impl FromStr for Target {
    type Err = String;

    fn from_str(text: &str) -> Result<Target, String> {
        let error = || invalid(text);
        let (scheme, address) = text.split_once(':').ok_or_else(error)?;
        let (flow, impersonate) = match scheme.split_once('@') {
            Some((flow, stage)) => (flow, Some(parse_stage(stage).ok_or_else(error)?)),
            None => (scheme, None),
        };
        let (transport, keep_open) = match flow {
            "tcp" => (Transport::Tcp, false),
            "tcp-open" => (Transport::Tcp, true),
            "udp" => (Transport::Udp, false),
            "udp-open" => (Transport::Udp, true),
            _ => return Err(error()),
        };
        let address: SocketAddr = address.parse().map_err(|_| error())?;
        // Only the IPv4 sockets are opened in steps.
        if impersonate.is_some() && address.is_ipv6() {
            return Err(error());
        }
        Ok(Target {
            text: text.to_owned(),
            transport,
            keep_open,
            impersonate,
            address,
        })
    }
}

impl FromStr for Probe {
    type Err = String;

    fn from_str(text: &str) -> Result<Probe, String> {
        let agent = match text.split_once(':') {
            Some(("dns", _)) => Agent::DnsClient,
            Some(("child", _)) => Agent::ChildProgram,
            Some(("bits", _)) => Agent::Bits,
            _ => return text.parse().map(Probe::Exchange),
        };
        let object = text.split_once(':').map_or("", |(_, object)| object);
        if object.is_empty() {
            return Err(invalid(text));
        }
        Ok(Probe::Delegated(Delegated {
            text: text.to_owned(),
            agent,
            object: object.to_owned(),
        }))
    }
}

/// Probes or responders separated by spaces; an empty text means none.
pub fn parse_list<T: FromStr<Err = String>>(text: &str) -> Result<Vec<T>, String> {
    text.split_whitespace().map(str::parse).collect()
}
