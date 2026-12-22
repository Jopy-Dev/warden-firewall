// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! The newest connection events in memory: fixed-size records in a ring, application paths once.

use std::collections::HashMap;

/// Events kept in memory; older ones are overwritten.
pub const HISTORY_LIMIT: usize = 10_000;

/// One connection event without its application path. IPv4 addresses use the first four bytes.
#[derive(Clone, Copy, Default)]
pub struct Record {
    pub time: u64,
    pub filter_id: u64,
    pub local: [u8; 16],
    pub remote: [u8; 16],
    pub local_port: u16,
    pub remote_port: u16,
    pub layer: u16,
    pub protocol: u8,
    pub kind: u8,
    pub app: u32,
}

#[derive(Default)]
pub struct History {
    records: Vec<Record>,
    next: usize,
    total: u64,
    app_index: HashMap<Vec<u8>, u32>,
    app_paths: Vec<String>,
}

impl History {
    fn app(&mut self, app_id: Vec<u8>) -> u32 {
        if let Some(index) = self.app_index.get(&app_id) {
            return *index;
        }
        let index = u32::try_from(self.app_paths.len()).unwrap_or(u32::MAX);
        self.app_paths.push(poc_win::decode_wide(&app_id));
        self.app_index.insert(app_id, index);
        index
    }

    pub fn add(&mut self, mut record: Record, app_id: Vec<u8>) {
        record.app = self.app(app_id);
        self.total += 1;
        if self.records.len() < HISTORY_LIMIT {
            self.records.push(record);
        } else {
            self.records[self.next] = record;
            self.next = (self.next + 1) % HISTORY_LIMIT;
        }
    }

    pub fn total(&self) -> u64 {
        self.total
    }

    pub fn kept(&self) -> usize {
        self.records.len()
    }

    /// A number computed from every stored field. It proves that the records are really kept.
    pub fn digest(&self) -> u64 {
        self.records.iter().fold(0, |digest, record| {
            let ports = u64::from(record.local_port) ^ u64::from(record.remote_port);
            let tags =
                u64::from(record.layer) ^ u64::from(record.protocol) ^ u64::from(record.kind);
            let bytes = record.local.iter().chain(&record.remote);
            let addresses = bytes.fold(0u64, |sum, byte| sum + u64::from(*byte));
            digest
                .wrapping_add(record.time ^ record.filter_id)
                .wrapping_add(ports ^ tags ^ addresses ^ u64::from(record.app))
        })
    }

    pub fn apps(&self) -> &[String] {
        &self.app_paths
    }
}
