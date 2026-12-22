// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Probe targets as text: `tcp:ADDRESS:PORT`, `udp:ADDRESS:PORT`, and the same with `tcp-open` or
//! `udp-open` for a flow that stays open between probes. IPv6 addresses stand in brackets.

use std::net::SocketAddr;
use std::str::FromStr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Udp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// The target as given; names the probe in the log.
    pub text: String,
    pub transport: Transport,
    pub keep_open: bool,
    pub address: SocketAddr,
}

impl FromStr for Target {
    type Err = String;

    fn from_str(text: &str) -> Result<Target, String> {
        let invalid = || format!("invalid probe target {text}");
        let (scheme, address) = text.split_once(':').ok_or_else(invalid)?;
        let (transport, keep_open) = match scheme {
            "tcp" => (Transport::Tcp, false),
            "tcp-open" => (Transport::Tcp, true),
            "udp" => (Transport::Udp, false),
            "udp-open" => (Transport::Udp, true),
            _ => return Err(invalid()),
        };
        Ok(Target {
            text: text.to_owned(),
            transport,
            keep_open,
            address: address.parse().map_err(|_| invalid())?,
        })
    }
}

/// Targets separated by spaces; one invalid target makes the whole list invalid.
pub fn parse_targets(text: &str) -> Result<Vec<Target>, String> {
    text.split_whitespace().map(str::parse).collect()
}
