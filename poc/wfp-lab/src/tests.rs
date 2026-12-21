// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

use windows_sys::core::GUID;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, FWPM_FILTER_FLAG_NONE, FWPM_FILTER_FLAG_PERSISTENT,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT,
};

use super::{parse_address, parse_protocol};
use crate::filter::FilterSpec;
use crate::keys::{
    action_name, filter_key, guid_eq, guid_string, layer_from_name, layer_name, PROVIDER_KEY,
};

fn spec(persistent: bool, hard: bool) -> FilterSpec {
    FilterSpec {
        name: String::from("test"),
        layer: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        action: FWP_ACTION_BLOCK,
        hard,
        persistent,
        weight: None,
        service: None,
        sid: None,
        app: None,
        remote: Vec::new(),
        remote_port: None,
        protocol: None,
    }
}

#[test]
fn guid_string_is_lower_case_hyphenated() {
    let guid = GUID::from_u128(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef);
    assert_eq!(guid_string(&guid), "01234567-89ab-cdef-0123-456789abcdef");
}

#[test]
fn filter_key_is_stable_per_name() {
    assert!(guid_eq(&filter_key("block-a"), &filter_key("block-a")));
    assert!(!guid_eq(&filter_key("block-a"), &filter_key("block-b")));
}

#[test]
fn filter_key_sets_uuid_version_and_variant() {
    let key = filter_key("block-a");
    assert_eq!(key.data3 >> 12, 5, "version nibble");
    assert_eq!(key.data4[0] >> 6, 0b10, "RFC 9562 variant bits");
}

#[test]
fn layer_names_round_trip() {
    for name in ["connect4", "connect6", "accept4", "accept6"] {
        let guid = layer_from_name(name).expect("known layer");
        assert_eq!(layer_name(&guid), name);
    }
    assert!(layer_from_name("connect5").is_none());
}

#[test]
fn unknown_layer_is_shown_as_guid() {
    assert_eq!(layer_name(&PROVIDER_KEY), guid_string(&PROVIDER_KEY));
}

#[test]
fn action_names() {
    assert_eq!(action_name(FWP_ACTION_BLOCK), "block");
    assert_eq!(action_name(FWP_ACTION_PERMIT), "permit");
    assert_eq!(action_name(0), "other");
}

#[test]
fn addresses_become_host_order_address_and_mask() {
    let cases = [
        ("1.2.3.4", (0x0102_0304, u32::MAX)),
        ("10.1.2.3/8", (0x0a00_0000, 0xff00_0000)),
        ("1.2.3.4/0", (0, 0)),
    ];
    for (text, expected) in cases {
        assert_eq!(parse_address(text), Ok(expected), "{text}");
    }
}

#[test]
fn invalid_addresses_are_rejected() {
    assert!(parse_address("1.2.3.4/33").is_err());
    assert!(parse_address("1.2.3.4/x").is_err());
    assert!(parse_address("1.2.3/8").is_err());
    assert!(parse_address("::1").is_err());
}

#[test]
fn protocol_names_and_numbers() {
    assert_eq!(parse_protocol(None), Ok(None));
    assert_eq!(parse_protocol(Some("tcp")), Ok(Some(6)));
    assert_eq!(parse_protocol(Some("udp")), Ok(Some(17)));
    assert_eq!(parse_protocol(Some("1")), Ok(Some(1)));
}

#[test]
fn invalid_protocols_are_rejected() {
    assert!(parse_protocol(Some("icmp")).is_err());
    assert!(parse_protocol(Some("256")).is_err());
}

#[test]
fn filter_flags() {
    assert_eq!(spec(false, false).flags(), FWPM_FILTER_FLAG_NONE);
    assert_eq!(spec(true, false).flags(), FWPM_FILTER_FLAG_PERSISTENT);
    assert_eq!(
        spec(true, true).flags(),
        FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT
    );
    assert_eq!(
        spec(false, true).flags(),
        FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT
    );
}
