// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! A small policy model and its translation into filters: profiles with rules in bands of
//! precedence. The same policy always gives the same filters with the same keys.

use std::collections::BTreeMap;

use serde_json::Value;
use windows_sys::core::GUID;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWP_ACTION_BLOCK,
    FWP_ACTION_PERMIT, FWP_ACTION_TYPE,
};

use crate::address::{parse_subnet, Subnet};
use crate::filter::FilterSpec;
use crate::keys::{action_name, fnv1a, layer_name, FNV_OFFSET_BASIS};

/// Name prefix of the filters that suspend program rules during a pause.
const PAUSE_ID: &str = "pause";
const PROTOCOL_TCP: u8 = 6;
/// First address of 198.18.0.0/15, which is reserved for benchmarks (RFC 2544).
const BENCHMARK_NETWORK: u32 = 0xc612_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Enable,
    Pause,
    Disable,
}

impl Mode {
    const ALL: [(Mode, &'static str); 3] = [
        (Mode::Enable, "enable"),
        (Mode::Pause, "pause"),
        (Mode::Disable, "disable"),
    ];

    pub fn name(self) -> &'static str {
        Mode::ALL
            .iter()
            .find(|(mode, _)| *mode == self)
            .map_or("", |(_, name)| name)
    }

    pub fn parse(text: &str) -> Option<Mode> {
        Mode::ALL
            .iter()
            .find_map(|(mode, name)| (*name == text).then_some(*mode))
    }
}

/// Groups of rules in their order of precedence: an earlier band decides before a later one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Band {
    Essential = 1,
    User,
    Privacy,
    Update,
    Pause,
    Program,
    Default,
}

const BANDS: [(&str, Band); 6] = [
    ("essential", Band::Essential),
    ("user", Band::User),
    ("privacy", Band::Privacy),
    ("update", Band::Update),
    ("program", Band::Program),
    ("default", Band::Default),
];

/// Weight inside the sublayer: the band decides first, then the position of the rule.
pub fn weight(band: Band, position: usize) -> u64 {
    let rank = Band::Default as u64 + 1 - band as u64;
    let position = u32::try_from(position).unwrap_or(u32::MAX);
    (rank << u32::BITS) | u64::from(u32::MAX - position)
}

/// One rule. Without addresses it covers every address of both IP versions.
struct Rule {
    id: String,
    band: Band,
    action: FWP_ACTION_TYPE,
    remote: Vec<Subnet>,
    port: Option<u16>,
}

impl Rule {
    fn parse(value: &Value) -> Result<Rule, String> {
        let text = |name: &str| {
            value[name]
                .as_str()
                .ok_or_else(|| format!("a rule has no {name}"))
        };
        let band = text("band")?;
        let action = match text("action")? {
            "block" => FWP_ACTION_BLOCK,
            "permit" => FWP_ACTION_PERMIT,
            other => return Err(format!("unknown action {other}")),
        };
        let addresses = value["remote"].as_array().map_or(&[][..], Vec::as_slice);
        Ok(Rule {
            id: text("id")?.to_owned(),
            band: BANDS
                .iter()
                .find_map(|(name, known)| (*name == band).then_some(*known))
                .ok_or_else(|| format!("unknown band {band}"))?,
            action,
            remote: addresses
                .iter()
                .map(|address| parse_subnet(address.as_str().unwrap_or_default()))
                .collect::<Result<_, _>>()?,
            port: value["port"]
                .as_u64()
                .and_then(|port| u16::try_from(port).ok()),
        })
    }

    /// One filter per IP version that the rule covers, for outbound connections.
    fn compile(&self, position: usize) -> Vec<FilterSpec> {
        let (v4, v6): (Vec<Subnet>, Vec<Subnet>) = self
            .remote
            .iter()
            .partition(|subnet| matches!(subnet, Subnet::V4 { .. }));
        [
            (FWPM_LAYER_ALE_AUTH_CONNECT_V4, v4),
            (FWPM_LAYER_ALE_AUTH_CONNECT_V6, v6),
        ]
        .into_iter()
        .filter(|(_, remote)| self.remote.is_empty() || !remote.is_empty())
        .map(|(layer, remote)| {
            tagged(FilterSpec {
                persistent: true,
                weight: Some(weight(self.band, position)),
                remote,
                remote_port: self.port,
                protocol: self.port.map(|_| PROTOCOL_TCP),
                ..FilterSpec::base(filter_name(&self.id, &layer), layer, self.action)
            })
        })
        .collect()
    }
}

fn filter_name(id: &str, layer: &GUID) -> String {
    format!("{id}#{}", layer_name(layer))
}

/// Stores a fingerprint of the content with the filter, so that a filter whose rule changed under
/// the same key is recognized.
fn tagged(mut spec: FilterSpec) -> FilterSpec {
    let remote: Vec<String> = spec.remote.iter().map(ToString::to_string).collect();
    let content = format!(
        "{}|{}|{}|{:?}|{}|{:?}|{:?}",
        layer_name(&spec.layer),
        action_name(spec.action),
        spec.flags(),
        spec.weight,
        remote.join(","),
        spec.remote_port,
        spec.protocol
    );
    spec.tag = Some(fnv1a(FNV_OFFSET_BASIS, content.as_bytes()));
    spec
}

/// The filters that permit everything the bands above the pause do not decide.
pub fn pause_filters() -> Vec<FilterSpec> {
    [
        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    ]
    .into_iter()
    .map(|layer| {
        tagged(FilterSpec {
            weight: Some(weight(Band::Pause, 0)),
            ..FilterSpec::base(filter_name(PAUSE_ID, &layer), layer, FWP_ACTION_PERMIT)
        })
    })
    .collect()
}

/// Block rules for addresses that nobody contacts, to give a profile a realistic size. The profile
/// name is part of the ID, so two profiles share none of them.
fn ballast(profile: &str, count: u32) -> impl Iterator<Item = Rule> + '_ {
    (0..count).map(move |index| Rule {
        id: format!("ballast-{profile}-{index}"),
        band: Band::Program,
        action: FWP_ACTION_BLOCK,
        remote: vec![Subnet::V4 {
            address: BENCHMARK_NETWORK + index,
            mask: u32::MAX,
        }],
        port: None,
    })
}

/// What has to be installed: the persistent filters, and whether the permits of a pause come on top.
pub struct Wanted<'a> {
    pub filters: &'a [FilterSpec],
    pub pausing: bool,
}

/// All profiles, already compiled.
pub struct Policy {
    profiles: BTreeMap<String, Vec<FilterSpec>>,
}

impl Policy {
    /// `{"profiles": {"A": {"rules": [{"id", "band", "action", "remote", "port"}], "ballast": 20}}}`
    pub fn parse(text: &str) -> Result<Policy, String> {
        let value: Value = serde_json::from_str(text).map_err(|error| error.to_string())?;
        let listed = value["profiles"].as_object().ok_or("no profiles")?;
        let mut profiles = BTreeMap::new();
        for (name, profile) in listed {
            let rules = profile["rules"]
                .as_array()
                .ok_or("a profile has no rules")?;
            let count = profile["ballast"].as_u64().unwrap_or_default();
            let count = u32::try_from(count).map_err(|error| error.to_string())?;
            let filters = rules
                .iter()
                .map(Rule::parse)
                .chain(ballast(name, count).map(Ok))
                .enumerate()
                .map(|(position, rule)| rule.map(|rule| rule.compile(position)))
                .collect::<Result<Vec<_>, String>>()?;
            profiles.insert(name.clone(), filters.into_iter().flatten().collect());
        }
        Ok(Policy { profiles })
    }

    pub fn has(&self, profile: &str) -> bool {
        self.profiles.contains_key(profile)
    }

    /// Pause has the same persistent filters as Enable, plus [`pause_filters`].
    pub fn wanted(&self, mode: Mode, profile: &str) -> Wanted<'_> {
        let filters = match mode {
            Mode::Disable => &[],
            Mode::Enable | Mode::Pause => self.profiles.get(profile).map_or(&[][..], Vec::as_slice),
        };
        Wanted {
            filters,
            pausing: mode == Mode::Pause,
        }
    }
}
