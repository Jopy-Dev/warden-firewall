// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;

use windows_sys::core::GUID;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWPM_FILTER_FLAG_BOOTTIME, FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, FWPM_FILTER_FLAG_NONE,
    FWPM_FILTER_FLAG_PERSISTENT, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_BLOCK,
    FWP_ACTION_PERMIT,
};

use crate::address::{parse_subnet, Subnet};
use crate::args::{filter_specs, load_options, parse_protocol, renew_options, Args};
use crate::etw::describe_payload;
use crate::events::is_own;
use crate::exchange::{Drill, Installed, Plan};
use crate::filter::FilterSpec;
use crate::keys::{
    action_name, condition_name, filter_key, guid_eq, guid_string, layer_from_name, layer_name,
    PROVIDER_KEY,
};
use crate::net_event::{describe_briefly, describe_event, short_identity, NetEvent};
use crate::policy::{pause_filters, weight, Band, Mode, Policy};
use crate::renew;
use crate::state::{Limit, State, Wish};
use crate::stats::Histogram;
use crate::watch::{parse_cells, Kind, Track};

fn spec(persistent: bool, hard: bool) -> FilterSpec {
    FilterSpec {
        hard,
        persistent,
        ..FilterSpec::base(
            String::from("test"),
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWP_ACTION_BLOCK,
        )
    }
}

fn command(name: &str, options: &[(&str, &str)], flags: &[&str]) -> Args {
    Args {
        command: name.to_owned(),
        options: options
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect(),
        flags: flags.iter().map(|flag| (*flag).to_owned()).collect(),
    }
}

fn add(layers: &str, flags: &[&str]) -> Args {
    let options = [("--name", "x"), ("--layer", layers), ("--action", "block")];
    command("add", &options, flags)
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

#[test]
fn a_filter_is_persistent_or_boot_time() {
    let boot_time = filter_specs(&add("connect4", &["--boot-time"])).expect("valid filter");
    assert_eq!(boot_time[0].flags(), FWPM_FILTER_FLAG_BOOTTIME);
    assert!(filter_specs(&add("connect4", &["--boot-time", "--persistent"])).is_err());
}

#[test]
fn a_list_of_layers_gives_one_filter_for_each() {
    let one = filter_specs(&add("connect4", &[])).expect("valid filter");
    assert_eq!(names(&one), ["x"]);
    let two = filter_specs(&add("connect4,connect6", &[])).expect("valid filters");
    assert_eq!(names(&two), ["x-connect4", "x-connect6"]);
    assert!(guid_eq(&two[0].layer, &FWPM_LAYER_ALE_AUTH_CONNECT_V4));
    assert!(filter_specs(&add("connect4,nowhere", &[])).is_err());
}

#[test]
fn a_private_report_names_no_address_folder_or_person() {
    let event = NetEvent::sample("\\device\\volume3\\users\\somebody\\tool.exe");
    assert!(describe_event(&event).to_string().contains("203.0.113.9"));
    assert_eq!(short_identity(&event).0, "tool.exe");
    let brief = describe_briefly(&event).to_string();
    for hidden in ["203.0.113.9", "192.168.7.9", "somebody", "users"] {
        assert!(!brief.contains(hidden), "{hidden} in {brief}");
    }
}

#[test]
fn only_the_filters_of_this_tool_count_as_own() {
    let own = serde_json::json!({ "provider_key": guid_string(&PROVIDER_KEY) });
    assert!(is_own(&own));
    let other = guid_string(&filter_key("another product"));
    assert!(!is_own(&serde_json::json!({ "provider_key": other })));
    assert!(!is_own(&serde_json::json!({ "error": "not found" })));
}

#[test]
fn the_filters_of_an_exchange_differ_and_reach_only_documentation_addresses() {
    let options = renew_options(&command("renew", &[("--filters", "2000")], &[])).expect("valid");
    let (first, second) = (renew::set('a', &options), renew::set('b', &options));
    let mut seen = HashSet::new();
    for spec in first.iter().chain(&second) {
        assert!(seen.insert(spec.name.clone()), "{} twice", spec.name);
        let Subnet::V4 { address, mask } = spec.remote[0] else {
            panic!("an IPv4 address");
        };
        let [a, b, c, _] = address.to_be_bytes();
        assert!([[192, 0, 2], [198, 51, 100], [203, 0, 113]].contains(&[a, b, c]));
        assert_eq!(mask, u32::MAX);
        assert!(!spec.persistent && spec.remote_port.is_some());
    }
    assert_eq!(seen.len(), 4000);
    for wrong in ["0", "10001", "x"] {
        assert!(renew_options(&command("renew", &[("--filters", wrong)], &[])).is_err());
    }
}

#[test]
fn conditions_have_names_only_when_the_tool_knows_them() {
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_CONDITION_ALE_PACKAGE_ID;
    assert_eq!(
        condition_name(&FWPM_CONDITION_ALE_PACKAGE_ID),
        Some("package")
    );
    assert_eq!(condition_name(&PROVIDER_KEY), None);
}

const POLICY: &str = r#"{"profiles": {
    "A": {"ballast": 3, "rules": [
        {"id": "both", "band": "user", "action": "block", "remote": ["127.0.0.2", "::1"], "port": 7101},
        {"id": "swap", "band": "program", "action": "permit", "remote": ["127.0.0.2"], "port": 7102},
        {"id": "all", "band": "default", "action": "block"}]},
    "B": {"rules": [
        {"id": "swap", "band": "program", "action": "block", "remote": ["127.0.0.2"], "port": 7102}]}}}"#;

fn names(filters: &[FilterSpec]) -> Vec<&str> {
    filters.iter().map(|filter| filter.name.as_str()).collect()
}

/// The filters as Windows would report them after they were added.
fn as_installed(filters: &[FilterSpec]) -> Vec<Installed> {
    let report = |spec: &FilterSpec| Installed {
        key: filter_key(&spec.name),
        tag: spec.tag,
        action: spec.action,
    };
    filters.iter().map(report).collect()
}

#[test]
fn bands_decide_before_the_position_of_a_rule() {
    let bands = [
        Band::Essential,
        Band::User,
        Band::Privacy,
        Band::Update,
        Band::Pause,
        Band::Program,
        Band::Default,
    ];
    for pair in bands.windows(2) {
        assert!(weight(pair[0], usize::MAX) > weight(pair[1], 0), "{pair:?}");
    }
    assert!(weight(Band::User, 0) > weight(Band::User, 1));
}

#[test]
fn a_rule_becomes_one_filter_per_ip_version() {
    let policy = Policy::parse(POLICY).expect("valid policy");
    let filters = policy.wanted(Mode::Enable, "A").filters;
    let expected = [
        "both#connect4",
        "both#connect6",
        "swap#connect4",
        "all#connect4",
        "all#connect6",
        "ballast-A-0#connect4",
        "ballast-A-1#connect4",
        "ballast-A-2#connect4",
    ];
    assert_eq!(names(filters), expected);
    assert!(filters.iter().all(|filter| filter.persistent));
}

#[test]
fn pause_keeps_the_filters_and_disable_has_none() {
    let policy = Policy::parse(POLICY).expect("valid policy");
    let enabled = policy.wanted(Mode::Enable, "A").filters;
    assert_eq!(
        names(policy.wanted(Mode::Pause, "A").filters),
        names(enabled)
    );
    assert!(policy.wanted(Mode::Disable, "A").filters.is_empty());
    assert!(pause_filters().iter().all(|filter| !filter.persistent));
}

#[test]
fn invalid_policies_are_rejected() {
    for text in [
        "",
        "{}",
        r#"{"profiles": {"A": {}}}"#,
        r#"{"profiles": {"A": {"rules": [{"id": "x", "band": "none", "action": "block"}]}}}"#,
        r#"{"profiles": {"A": {"rules": [{"id": "x", "band": "user", "action": "ask"}]}}}"#,
        r#"{"profiles": {"A": {"rules": [{"id": "x", "band": "user", "action": "block", "remote": ["y"]}]}}}"#,
    ] {
        assert!(Policy::parse(text).is_err(), "{text}");
    }
}

#[test]
fn a_plan_touches_only_what_differs() {
    let policy = Policy::parse(POLICY).expect("valid policy");
    let (a, b) = (
        policy.wanted(Mode::Enable, "A").filters,
        policy.wanted(Mode::Enable, "B").filters,
    );
    let same = Plan::new(&as_installed(a), a, false);
    assert_eq!((same.delete.len(), same.add.len(), same.kept), (0, 0, 8));
    // "swap" has the same key in both profiles and another content.
    let switch = Plan::new(&as_installed(a), b, false);
    assert_eq!(
        (switch.delete.len(), switch.add.len(), switch.kept),
        (8, 1, 0)
    );
    let wiped = Plan::new(&as_installed(a), a, true);
    assert_eq!((wiped.delete.len(), wiped.add.len(), wiped.kept), (8, 8, 0));
}

#[test]
fn a_plan_repairs_missing_changed_and_unknown_filters() {
    let policy = Policy::parse(POLICY).expect("valid policy");
    let wanted = policy.wanted(Mode::Enable, "A").filters;
    let mut installed = as_installed(wanted);
    installed.remove(0);
    installed[0].tag = None;
    installed.push(Installed {
        key: filter_key("stray"),
        tag: None,
        action: FWP_ACTION_BLOCK,
    });
    let plan = Plan::new(&installed, wanted, false);
    let added: Vec<&str> = plan.add.iter().map(|spec| spec.name.as_str()).collect();
    assert_eq!(added, ["both#connect4", "both#connect6"]);
    assert_eq!((plan.delete.len(), plan.kept), (2, 6));
}

#[test]
fn drills_are_read_from_words() {
    let mut drill = Drill::default();
    for word in [
        "hold:filters-half",
        r"trace:C:\lab\trace.txt",
        "fail:permit",
        "wipe",
        "no-transaction",
        "wrong-order",
    ] {
        assert_eq!(drill.arm(word), Ok(()), "{word}");
    }
    assert_eq!(drill.hold.as_deref(), Some("filters-half"));
    assert_eq!(drill.trace, Some(PathBuf::from(r"C:\lab\trace.txt")));
    assert_eq!(drill.fail.as_deref(), Some("permit"));
    assert!(drill.wipe && drill.no_transaction && drill.wrong_order);
    for word in ["hold", "wipe:x", "other", ""] {
        assert!(drill.arm(word).is_err(), "{word}");
    }
}

fn paused(until_ms: u64, length_ms: u64) -> Wish {
    Wish {
        mode: Mode::Pause,
        profile: String::from("A"),
        limit: Some(Limit {
            until_ms,
            length_ms,
        }),
    }
}

#[test]
fn a_pause_ends_at_its_time_or_when_the_clock_was_set_back() {
    let pause = paused(5_000, 2_000);
    assert_eq!(pause.time_left(4_000), Some(Duration::from_secs(1)));
    assert_eq!(pause.clone().at(4_000), pause);
    for now in [5_000, 9_000, 2_999] {
        assert_eq!(pause.clone().at(now).mode, Mode::Enable, "{now}");
    }
    let unlimited = Wish::new(Mode::Pause, "A", None);
    assert_eq!(unlimited.time_left(u64::MAX), None);
    let enable = Wish::new(Mode::Enable, "A", Some(Duration::from_secs(1)));
    assert_eq!(enable.limit, None);
}

#[test]
fn the_mode_file_keeps_a_change_that_was_not_completed() {
    let state = State {
        done: Wish::new(Mode::Disable, "A", None),
        intent: Some(paused(5_000, 2_000)),
    };
    let text = state.to_json().to_string();
    assert_eq!(State::parse(&text), Ok(state.clone()));
    assert_eq!(state.wanted(4_000).mode, Mode::Pause);
    assert_eq!(state.wanted(5_000).mode, Mode::Enable);
    let settled = State::settled(state.done.clone());
    assert_eq!(State::parse(&settled.to_json().to_string()), Ok(settled));
}

#[test]
fn damaged_and_newer_mode_files_are_rejected() {
    let valid = State::settled(Wish::new(Mode::Enable, "A", None))
        .to_json()
        .to_string();
    assert!(State::parse(&valid).is_ok());
    for text in [
        String::new(),
        valid[..valid.len() / 2].to_owned(),
        valid.replace("\"schema\":1", "\"schema\":2"),
        valid.replace("enable", "other"),
        valid.replace("\"intent\":null", "\"intent\":{}"),
    ] {
        assert!(State::parse(&text).is_err(), "{text}");
    }
}

#[test]
fn the_mode_file_is_replaced_as_a_whole() {
    let folder = std::env::temp_dir().join(format!("wfp-lab-test-{}", std::process::id()));
    std::fs::create_dir_all(&folder).expect("temporary folder");
    let path = folder.join("state.json");
    for mode in [Mode::Enable, Mode::Disable] {
        let state = State::settled(Wish::new(mode, "A", None));
        state.store(&path).expect("stored");
        assert_eq!(State::load(&path), Ok(state));
    }
    // A folder in the place of the draft makes the next write fail; the file stays as it was.
    std::fs::create_dir(folder.join("state.json.tmp")).expect("folder");
    let refused = State::settled(Wish::new(Mode::Pause, "A", None)).store(&path);
    assert!(refused.is_err());
    assert_eq!(
        State::load(&path).map(|state| state.done.mode),
        Ok(Mode::Disable)
    );
    std::fs::remove_dir_all(&folder).expect("removed");
}

#[test]
fn a_track_lists_outcomes_in_their_order() {
    let mut track = Track::default();
    for (window, outcome, start) in [
        (0, "ok", 0),
        (1, "ok", 10),
        (1, "ok", 20),
        (1, "stop", 50),
        (1, "ok", 60),
    ] {
        track.add(window, String::from(outcome), start, start + 5);
    }
    let runs = track.describe(1);
    let order: Vec<_> = runs.as_array().expect("runs").iter().collect();
    let outcomes: Vec<_> = order.iter().map(|run| run["outcome"].as_str()).collect();
    assert_eq!(outcomes, [Some("ok"), Some("stop"), Some("ok")]);
    assert_eq!(order[0]["count"], 2);
    assert_eq!(order[1]["gap_us"], 25);
    assert_eq!(track.describe(2), serde_json::json!([]));
}

#[test]
fn cells_need_a_name_an_address_and_a_kind() {
    let cells = parse_cells(r#"[{"name": "a", "target": "[::1]:7101", "kind": "open"}]"#);
    assert_eq!(cells.map(|cells| cells[0].kind), Ok(Kind::Open));
    for text in [
        "{}",
        r#"[{"name": "a", "target": "::1", "kind": "new"}]"#,
        r#"[{"name": "a", "target": "127.0.0.1:1", "kind": "x"}]"#,
    ] {
        assert!(parse_cells(text).is_err(), "{text}");
    }
}

#[test]
fn filter_names_of_a_profile_are_unique() {
    let policy = Policy::parse(POLICY).expect("valid policy");
    let filters = policy.wanted(Mode::Enable, "A").filters;
    let keys: HashSet<String> = filters
        .iter()
        .chain(&pause_filters())
        .map(|filter| guid_string(&filter_key(&filter.name)))
        .collect();
    assert_eq!(keys.len(), filters.len() + pause_filters().len());
}
