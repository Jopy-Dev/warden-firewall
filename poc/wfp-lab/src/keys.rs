// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Object keys and names: the PoC provider and sublayer, filter keys derived from filter names,
//! and the ALE layers the PoCs use.

use std::fmt::Write as _;

use windows_sys::core::GUID;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_ALE_PACKAGE_ID, FWPM_CONDITION_ALE_USER_ID,
    FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS,
    FWPM_CONDITION_IP_REMOTE_PORT, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_LISTEN_V4, FWPM_LAYER_ALE_AUTH_LISTEN_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWP_ACTION_BLOCK,
    FWP_ACTION_PERMIT, FWP_ACTION_TYPE,
};

/// PoC provider and sublayer. Fixed keys so separate invocations find the same objects.
pub const PROVIDER_KEY: GUID = GUID::from_u128(0x8f3c_1a52_6b7e_4d21_9a4f_3e5d_2c1b_0a01);
pub const SUBLAYER_KEY: GUID = GUID::from_u128(0x8f3c_1a52_6b7e_4d21_9a4f_3e5d_2c1b_0a02);

/// The ALE authorization layers the PoCs use, by command-line name.
pub const LAYERS: [(&str, GUID); 6] = [
    ("connect4", FWPM_LAYER_ALE_AUTH_CONNECT_V4),
    ("connect6", FWPM_LAYER_ALE_AUTH_CONNECT_V6),
    ("accept4", FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4),
    ("accept6", FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6),
    ("listen4", FWPM_LAYER_ALE_AUTH_LISTEN_V4),
    ("listen6", FWPM_LAYER_ALE_AUTH_LISTEN_V6),
];

/// The conditions that this tool can set.
const CONDITIONS: [(&str, GUID); 7] = [
    ("program", FWPM_CONDITION_ALE_APP_ID),
    ("user", FWPM_CONDITION_ALE_USER_ID),
    ("package", FWPM_CONDITION_ALE_PACKAGE_ID),
    ("remote address", FWPM_CONDITION_IP_REMOTE_ADDRESS),
    ("remote port", FWPM_CONDITION_IP_REMOTE_PORT),
    ("local port", FWPM_CONDITION_IP_LOCAL_PORT),
    ("protocol", FWPM_CONDITION_IP_PROTOCOL),
];

/// 64-bit FNV-1a parameters (Fowler, Noll, Vo).
pub const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
/// Seed for the second hash half; any value other than the offset basis works.
const FNV_SECOND_SEED: u64 = 0x6c62_272e_07bb_0142;
/// RFC 9562 UUID layout: version nibble at bit 76, variant bits at 62..64.
const UUID_VERSION_SHIFT: u32 = 76;
const UUID_VERSION_5: u128 = 0x5;
const UUID_VARIANT_SHIFT: u32 = 62;
const UUID_VARIANT_RFC: u128 = 0b10;

/// Lower-case hyphenated form of a GUID.
pub fn guid_string(guid: &GUID) -> String {
    let tail = guid.data4[2..]
        .iter()
        .fold(String::new(), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        });
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{tail}",
        guid.data1, guid.data2, guid.data3, guid.data4[0], guid.data4[1]
    )
}

pub fn guid_eq(left: &GUID, right: &GUID) -> bool {
    left.data1 == right.data1
        && left.data2 == right.data2
        && left.data3 == right.data3
        && left.data4 == right.data4
}

pub fn fnv1a(seed: u64, bytes: &[u8]) -> u64 {
    bytes.iter().fold(seed, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(FNV_PRIME)
    })
}

/// Stable filter key derived from the filter name, formatted as a version 5 UUID.
pub fn filter_key(name: &str) -> GUID {
    let bytes = format!("warden-poc-filter:{name}").into_bytes();
    let hash = (u128::from(fnv1a(FNV_OFFSET_BASIS, &bytes)) << 64)
        | u128::from(fnv1a(FNV_SECOND_SEED, &bytes));
    let versioned = (hash & !(0xf << UUID_VERSION_SHIFT)) | (UUID_VERSION_5 << UUID_VERSION_SHIFT);
    let value =
        (versioned & !(0b11 << UUID_VARIANT_SHIFT)) | (UUID_VARIANT_RFC << UUID_VARIANT_SHIFT);
    GUID::from_u128(value)
}

pub fn layer_from_name(name: &str) -> Option<GUID> {
    LAYERS
        .iter()
        .find_map(|(known, guid)| (*known == name).then_some(*guid))
}

pub fn layer_name(guid: &GUID) -> String {
    LAYERS
        .iter()
        .find(|(_, known)| guid_eq(known, guid))
        .map_or_else(|| guid_string(guid), |(name, _)| (*name).to_owned())
}

/// `None` for conditions that this tool does not use.
pub fn condition_name(guid: &GUID) -> Option<&'static str> {
    CONDITIONS
        .iter()
        .find_map(|(name, known)| guid_eq(known, guid).then_some(*name))
}

pub fn action_name(action: FWP_ACTION_TYPE) -> &'static str {
    match action {
        FWP_ACTION_BLOCK => "block",
        FWP_ACTION_PERMIT => "permit",
        _ => "other",
    }
}
