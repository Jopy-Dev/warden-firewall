// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! The two pipes of the engine, and the layers that keep other programs from the policy. Each layer
//! can be turned off, so that a test can show what the others do alone.

use std::str::FromStr;

use crate::pipe::{Endpoint, Listener};

pub const STATUS_PIPE: &str = "warden-lab-status";
pub const CONTROL_PIPE: &str = "warden-lab-control";
const STATUS_INSTANCES: u32 = 8;
const CONTROL_INSTANCES: u32 = 4;
/// Instances that nobody creates, so that a test can see whether another program may.
const SPARE_INSTANCES: u32 = 4;

// Owner and group LocalSystem. D: deny the network, full access for LocalSystem, and the rights of a
// client for administrators (BA) and, on the status pipe, for signed-in users (IU). S: the lowest
// integrity level that may write (ME medium) or also read (HI high).
const STATUS_ACCESS: &str = concat!(
    "O:SYG:SYD:P(D;;GA;;;NU)(A;;FA;;;SY)(A;;0x120183;;;BA)(A;;0x120183;;;IU)",
    "S:(ML;;NW;;;ME)"
);
const CONTROL_ACCESS: &str =
    "O:SYG:SYD:P(D;;GA;;;NU)(A;;FA;;;SY)(A;;0x120183;;;BA)S:(ML;;NWNR;;;HI)";
/// For comparison: read and write for everyone, as programs often do it.
const OPEN_ACCESS: &str = "O:SYG:SYD:P(A;;FA;;;SY)(A;;GRGW;;;WD)(A;;GRGW;;;AN)S:(ML;;NW;;;LW)";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layers {
    /// Windows refuses clients on other computers.
    pub reject_remote: bool,
    /// The pipe can be opened only by those who need it.
    pub access_list: bool,
    /// The engine checks the token of the caller for every message.
    pub caller_check: bool,
}

impl FromStr for Layers {
    type Err = String;

    fn from_str(text: &str) -> Result<Layers, String> {
        let is_known = [
            "all",
            "reject-remote",
            "access-list",
            "caller-check",
            "none",
        ]
        .contains(&text);
        if !is_known {
            return Err(format!("unknown layers {text}"));
        }
        let has = |layer: &str| text == "all" || text == layer;
        Ok(Layers {
            reject_remote: has("reject-remote"),
            access_list: has("access-list"),
            caller_check: has("caller-check"),
        })
    }
}

impl Layers {
    fn is_complete(self) -> bool {
        self.reject_remote && self.access_list && self.caller_check
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    /// Only answers questions.
    Status,
    /// Also takes changes.
    Control,
}

impl Channel {
    pub const ALL: [Channel; 2] = [Channel::Status, Channel::Control];

    pub fn pipe(self) -> &'static str {
        match self {
            Channel::Status => STATUS_PIPE,
            Channel::Control => CONTROL_PIPE,
        }
    }

    /// Creates every instance before the first client is served. The first call fails when another
    /// program already has a pipe of this name.
    pub fn open(self, layers: Layers) -> Result<Vec<Endpoint>, u32> {
        let (instances, access) = match self {
            Channel::Status => (STATUS_INSTANCES, STATUS_ACCESS),
            Channel::Control => (CONTROL_INSTANCES, CONTROL_ACCESS),
        };
        let spare = if layers.is_complete() {
            0
        } else {
            SPARE_INSTANCES
        };
        let listener = Listener {
            name: self.pipe(),
            sddl: Some(if layers.access_list {
                access
            } else {
                OPEN_ACCESS
            }),
            reject_remote: layers.reject_remote,
            max_instances: instances + spare,
        };
        (0..instances)
            .map(|index| listener.create(index == 0))
            .collect()
    }
}
