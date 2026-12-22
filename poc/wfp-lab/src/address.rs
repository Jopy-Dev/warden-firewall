// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Remote addresses and subnets of a filter, IPv4 and IPv6.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A subnet in the form WFP expects: IPv4 in host byte order, IPv6 as bytes in network order.
/// Host bits are cleared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Subnet {
    V4 { address: u32, mask: u32 },
    V6 { address: [u8; 16], prefix: u8 },
}

/// The `length` highest bits of an address of `bits` bits, as a mask in the low bits of a `u128`.
fn high_bits(bits: u32, length: u32) -> u128 {
    let all = u128::MAX >> (u128::BITS - bits);
    all & !all.checked_shr(length).unwrap_or(0)
}

/// One `ADDRESS[/LENGTH]` item.
pub fn parse_subnet(item: &str) -> Result<Subnet, String> {
    let (text, length) = match item.split_once('/') {
        Some((text, length)) => (text, Some(length)),
        None => (item, None),
    };
    let address: IpAddr = text
        .parse()
        .map_err(|_| format!("invalid IP address {text}"))?;
    let bits = if address.is_ipv4() {
        Ipv4Addr::BITS
    } else {
        Ipv6Addr::BITS
    };
    let length = length
        .map_or(Ok(bits), str::parse)
        .ok()
        .filter(|length| *length <= bits)
        .ok_or(format!("invalid prefix in {item}"))?;
    let mask = high_bits(bits, length);
    Ok(match address {
        IpAddr::V4(address) => {
            let mask = u32::try_from(mask).unwrap_or(u32::MAX);
            Subnet::V4 {
                address: u32::from(address) & mask,
                mask,
            }
        }
        IpAddr::V6(address) => Subnet::V6 {
            address: (u128::from(address) & mask).to_be_bytes(),
            prefix: u8::try_from(length).unwrap_or(u8::MAX),
        },
    })
}

impl fmt::Display for Subnet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Subnet::V4 { address, mask } => {
                write!(
                    formatter,
                    "{}/{}",
                    Ipv4Addr::from(*address),
                    mask.count_ones()
                )
            }
            Subnet::V6 { address, prefix } => {
                write!(formatter, "{}/{prefix}", Ipv6Addr::from(*address))
            }
        }
    }
}
