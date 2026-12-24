// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! How long it takes to exchange many filters for as many others in one transaction, like a switch
//! between two profiles that share nothing.
//!
//! Every filter blocks one port of an address that is reserved for documentation (RFC 5737), so no
//! real connection is affected. Without `--persistent` the filters live in a dynamic session and are
//! gone when the program ends, however it ends.

use std::time::Instant;

use serde_json::{json, Value};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_BLOCK,
};

use crate::address::Subnet;
use crate::engine::{Engine, Failure, DEFAULT_SUBLAYER_WEIGHT};
use crate::filter::FilterSpec;
use crate::keys::filter_key;

/// 192.0.2.0, 198.51.100.0, and 203.0.113.0, each with 256 addresses.
const DOCUMENTATION: [u32; 3] = [0xC000_0200, 0xC633_6400, 0xCB00_7100];
const HOSTS: u32 = 256;
const FIRST_PORT: u16 = 1024;

pub struct RenewOptions {
    pub filters: u16,
    pub rounds: u32,
    pub persistent: bool,
}

impl RenewOptions {
    /// More filters would need ports beyond 65535.
    pub const MOST: u16 = 10_000;
}

/// One of the two sets that take turns.
pub fn set(which: char, options: &RenewOptions) -> Vec<FilterSpec> {
    (0..options.filters)
        .map(|index| {
            let number = u32::from(index);
            let network = DOCUMENTATION[(number / HOSTS % 3) as usize];
            FilterSpec {
                persistent: options.persistent,
                remote: vec![Subnet::V4 {
                    address: network + number % HOSTS,
                    mask: u32::MAX,
                }],
                remote_port: Some(FIRST_PORT + index),
                ..FilterSpec::base(
                    format!("renew-{which}-{index}"),
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    FWP_ACTION_BLOCK,
                )
            }
        })
        .collect()
}

fn exchange(engine: &Engine, old: &[FilterSpec], new: &[FilterSpec]) -> Result<Value, Failure> {
    let started = Instant::now();
    engine.begin()?;
    let work = || -> Result<(), Failure> {
        for spec in old {
            engine.delete_key(&filter_key(&spec.name))?;
        }
        new.iter().try_for_each(|spec| engine.add_spec(spec))
    };
    if let Err(failure) = work() {
        engine.abort();
        return Err(failure);
    }
    let committing = Instant::now();
    engine.commit()?;
    Ok(json!({
        "total_ms": started.elapsed().as_millis(),
        "commit_ms": committing.elapsed().as_millis(),
    }))
}

pub fn run(options: &RenewOptions) -> Result<Value, Failure> {
    let engine = Engine::open(!options.persistent)?;
    engine.begin()?;
    if let Err(failure) = engine.setup(options.persistent, DEFAULT_SUBLAYER_WEIGHT) {
        engine.abort();
        return Err(failure);
    }
    engine.commit()?;
    let sets = [set('a', options), set('b', options)];
    let first = exchange(&engine, &[], &sets[0])?;
    let mut rounds = Vec::new();
    for round in 0..options.rounds as usize {
        rounds.push(exchange(&engine, &sets[round % 2], &sets[(round + 1) % 2])?);
    }
    let installed = engine.own_filters()?.len();
    exchange(&engine, &sets[options.rounds as usize % 2], &[])?;
    Ok(json!({
        "filters": options.filters,
        "persistent": options.persistent,
        "installed_at_end": installed,
        "first": first,
        "rounds": rounds,
    }))
}
