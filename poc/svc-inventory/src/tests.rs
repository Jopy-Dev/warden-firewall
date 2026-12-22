// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

use windows_sys::Win32::System::Services::{
    SERVICE_RUNNING, SERVICE_STOPPED, SERVICE_WIN32_OWN_PROCESS, SERVICE_WIN32_SHARE_PROCESS,
};

use super::{expected_enforcement, summarize, ServiceRecord};
use crate::endpoints::{attribute, Confidence};
use crate::groups::{executable, group_by_process, others};
use crate::names::kind_name;
use crate::scm::{EnumeratedService, SERVICE_USERSERVICE_INSTANCE, SERVICE_USER_SERVICE};

const SVCHOST: &str = r"C:\Windows\system32\svchost.exe -k netsvcs -p";
const HOST_PID: u32 = 1200;

/// A running svchost service with an unrestricted service SID and no co-hosted services.
fn record(name: &str) -> ServiceRecord {
    ServiceRecord {
        name: name.to_owned(),
        display_name: name.to_owned(),
        description: None,
        kind: "share process",
        service_type: SERVICE_WIN32_SHARE_PROCESS,
        state: "running",
        start: "auto",
        process_id: Some(HOST_PID),
        account: String::from("LocalSystem"),
        image_path: SVCHOST.to_owned(),
        in_svchost: true,
        service_dll: None,
        split_disabled: false,
        sid_type: "unrestricted",
        service_sid: Some(String::from("S-1-5-80-1")),
        co_hosted: Vec::new(),
        image_shared_with: Vec::new(),
        expected_enforcement: "",
        query_error: None,
    }
}

fn enumerated(name: &str, state: u32, process_id: u32) -> EnumeratedService {
    EnumeratedService {
        name: name.to_owned(),
        display_name: name.to_owned(),
        service_type: SERVICE_WIN32_SHARE_PROCESS,
        state,
        process_id,
    }
}

#[test]
fn kind_name_prefers_per_user_flags() {
    let instance = SERVICE_USERSERVICE_INSTANCE | SERVICE_USER_SERVICE | SERVICE_WIN32_OWN_PROCESS;
    assert_eq!(kind_name(instance), "per-user instance");
    assert_eq!(
        kind_name(SERVICE_USER_SERVICE | SERVICE_WIN32_SHARE_PROCESS),
        "per-user template"
    );
    assert_eq!(kind_name(SERVICE_WIN32_OWN_PROCESS), "own process");
    assert_eq!(kind_name(SERVICE_WIN32_SHARE_PROCESS), "share process");
    assert_eq!(kind_name(0), "other");
}

#[test]
fn running_alone_is_independent() {
    assert_eq!(expected_enforcement(&record("Dnscache")), "independent");
}

#[test]
fn running_with_others_is_shared() {
    let mut shared = record("Dnscache");
    shared.co_hosted = vec![String::from("NlaSvc")];
    assert_eq!(expected_enforcement(&shared), "shared process");
}

#[test]
fn stopped_service_depends_on_split_setting() {
    let mut stopped = record("W32Time");
    stopped.process_id = None;
    assert_eq!(expected_enforcement(&stopped), "independent when running");
    stopped.split_disabled = true;
    assert_eq!(
        expected_enforcement(&stopped),
        "shared process when running (split disabled)"
    );
}

#[test]
fn service_without_sid_in_svchost_is_not_enforceable() {
    let mut no_sid = record("Legacy");
    no_sid.sid_type = "none";
    assert_eq!(
        expected_enforcement(&no_sid),
        "not enforceable: no service SID"
    );
}

#[test]
fn service_without_sid_in_own_executable_falls_back_to_image_path() {
    let mut own = record("Vendor");
    own.sid_type = "none";
    own.in_svchost = false;
    own.image_path = String::from(r"C:\Program Files\Vendor\vendor.exe");
    assert_eq!(
        expected_enforcement(&own),
        "independent by image path (no service SID)"
    );
}

#[test]
fn service_without_sid_sharing_its_executable_is_not_enforceable() {
    let mut lsass = record("SamSs");
    lsass.sid_type = "none";
    lsass.in_svchost = false;
    lsass.image_path = String::from(r"C:\Windows\system32\lsass.exe");
    lsass.image_shared_with = vec![String::from("KeyIso")];
    assert_eq!(
        expected_enforcement(&lsass),
        "not enforceable: shares its executable with another service"
    );
}

#[test]
fn executable_ignores_quotes_arguments_and_case() {
    let quoted = executable(r#""C:\Program Files\Vendor\Update.exe" /svc"#);
    assert_eq!(quoted, r"c:\program files\vendor\update.exe");
    assert_eq!(
        executable(r"C:\Program Files\Vendor\update.exe /medsvc"),
        quoted
    );
    assert!(!executable(r"%SystemRoot%\System32\lsass.exe").contains('%'));
}

#[test]
fn a_service_alone_in_its_process_is_confirmed_whatever_the_module() {
    let hosted = [String::from("Dnscache")];
    let expected = (Confidence::Confirmed, Some(String::from("Dnscache")));
    assert_eq!(attribute(&hosted, "svchost.exe"), expected);
    assert_eq!(attribute(&hosted, ""), expected);
}

#[test]
fn a_shared_process_needs_a_module_that_names_a_hosted_service() {
    let hosted = [String::from("RpcSs"), String::from("RpcEptMapper")];
    assert_eq!(
        attribute(&hosted, "rpcss"),
        (Confidence::Inferred, Some(String::from("RpcSs")))
    );
    assert_eq!(
        attribute(&hosted, "svchost.exe"),
        (Confidence::Unattributed, None)
    );
    assert_eq!(
        attribute(&hosted, "Dnscache"),
        (Confidence::Unattributed, None)
    );
}

#[test]
fn a_process_without_services_is_not_a_service() {
    assert_eq!(attribute(&[], "app.exe"), (Confidence::NotAService, None));
}

#[test]
fn others_excludes_the_service_itself() {
    let group = vec![String::from("A"), String::from("B")];
    assert_eq!(others(Some(&group), "A"), ["B"]);
    assert!(others(None, "A").is_empty());
}

#[test]
fn per_user_instance_without_sid_is_not_enforceable() {
    let mut instance = record("CDPUserSvc_1a2b3");
    instance.kind = "per-user instance";
    instance.service_sid = None;
    assert_eq!(
        expected_enforcement(&instance),
        "not enforceable: per-user instance without a service SID"
    );
}

#[test]
fn grouping_skips_stopped_services_and_pid_zero() {
    let services = [
        enumerated("A", SERVICE_RUNNING, HOST_PID),
        enumerated("B", SERVICE_RUNNING, HOST_PID),
        enumerated("C", SERVICE_STOPPED, 0),
        enumerated("D", SERVICE_RUNNING, 0),
    ];
    let map = group_by_process(&services);
    assert_eq!(map.len(), 1);
    assert_eq!(map[&HOST_PID], ["A", "B"]);
}

#[test]
fn summary_lists_only_shared_svchost_processes() {
    let services = [
        enumerated("A", SERVICE_RUNNING, HOST_PID),
        enumerated("B", SERVICE_RUNNING, HOST_PID),
        enumerated("C", SERVICE_RUNNING, HOST_PID + 1),
    ];
    let by_process = group_by_process(&services);
    let mut alone = record("C");
    alone.process_id = Some(HOST_PID + 1);
    let records = [record("A"), record("B"), alone];
    let summary = summarize(&records, &by_process, records.len());
    assert_eq!(summary.svchost_processes, 2);
    assert_eq!(summary.shared_processes, [["A", "B"]]);
    assert_eq!(summary.service_sid_resolved, records.len());
}
