// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

use std::net::Ipv4Addr;

use windows_sys::core::GUID;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, FWPM_FILTER_FLAG_NONE, FWPM_FILTER_FLAG_PERSISTENT,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT,
};

use crate::address::{parse_subnet, Subnet};
use crate::args::{load_options, parse_protocol, Args};
use crate::etw::describe_payload;
use crate::filter::FilterSpec;
use crate::keys::{
    action_name, filter_key, guid_eq, guid_string, layer_from_name, layer_name, PROVIDER_KEY,
};
use crate::stats::Histogram;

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
        local_port: None,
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
    for name in [
        "connect4", "connect6", "accept4", "accept6", "listen4", "listen6",
    ] {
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
    for (text, (address, mask)) in cases {
        let expected = Subnet::V4 { address, mask };
        assert_eq!(parse_subnet(text), Ok(expected), "{text}");
    }
}

#[test]
fn ipv6_subnets_clear_the_host_bits() {
    let cases = [
        ("::1", "::1/128"),
        ("2001:db8:ffff::1/33", "2001:db8:8000::/33"),
        ("fe80::1/0", "::/0"),
    ];
    for (text, expected) in cases {
        let subnet = parse_subnet(text).expect("valid subnet");
        assert_eq!(subnet.to_string(), expected, "{text}");
    }
}

#[test]
fn invalid_addresses_are_rejected() {
    for text in ["1.2.3.4/33", "1.2.3.4/x", "1.2.3/8", "::1/129", "::g", ""] {
        assert!(parse_subnet(text).is_err(), "{text}");
    }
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
fn histogram_reports_bucket_bounds_and_the_exact_maximum() {
    let mut histogram = Histogram::new();
    assert_eq!(histogram.percentile_us(50), None);
    for us in 1..=100 {
        histogram.record(us * 100 - 1);
    }
    assert_eq!(histogram.percentile_us(50), Some(5_000));
    assert_eq!(histogram.percentile_us(99), Some(9_900));
    histogram.record(u64::MAX);
    assert_eq!(histogram.to_json()["max"], u64::MAX);
}

#[test]
fn trace_payload_has_network_order_endpoints() {
    const PID: u32 = 4321;
    let (remote, local) = (Ipv4Addr::new(8, 8, 4, 4), Ipv4Addr::LOCALHOST);
    let (remote_port, local_port) = (443u16, 50_000u16);
    let mut data = Vec::new();
    data.extend(PID.to_le_bytes());
    data.extend(0u32.to_le_bytes());
    data.extend(remote.octets());
    data.extend(local.octets());
    data.extend(remote_port.to_be_bytes());
    data.extend(local_port.to_be_bytes());
    let payload = describe_payload(&data);
    assert_eq!(payload["pid"], PID);
    assert_eq!(payload["remote"], "8.8.4.4:443");
    assert_eq!(payload["local"], "127.0.0.1:50000");
    data.pop();
    assert!(describe_payload(&data).is_null());
}

#[test]
fn load_needs_a_valid_target() {
    let args = |target: Option<&str>| Args {
        command: String::from("load"),
        options: target
            .map(|t| (String::from("--target"), t.to_owned()))
            .into_iter()
            .collect(),
        flags: Vec::new(),
    };
    assert!(load_options(&args(None)).is_err());
    assert!(load_options(&args(Some("example:443"))).is_err());
    let options = load_options(&args(Some("127.0.0.1:443"))).expect("valid target");
    assert_eq!(options.rate, 1000);
    assert!(!options.listen);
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
