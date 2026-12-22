// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Service records, the expected WFP enforcement status, and the summary.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use windows_sys::Win32::System::Services::SERVICE_RUNNING;

use crate::groups::{executable, others, ImageMap, ProcessMap};
use crate::names::{kind_name, sid_type_name, start_name, state_name};
use crate::scm::{EnumeratedService, ServiceDetails};

#[derive(Serialize)]
pub struct ServiceRecord {
    name: String,
    display_name: String,
    description: Option<String>,
    kind: &'static str,
    service_type: u32,
    state: &'static str,
    start: &'static str,
    process_id: Option<u32>,
    account: String,
    image_path: String,
    in_svchost: bool,
    service_dll: Option<String>,
    split_disabled: bool,
    sid_type: &'static str,
    service_sid: Option<String>,
    co_hosted: Vec<String>,
    /// Other services with the same executable; empty for `svchost.exe`, where the service SID counts.
    image_shared_with: Vec<String>,
    expected_enforcement: &'static str,
    query_error: Option<u32>,
}

#[derive(Serialize, Default)]
pub struct Summary {
    enumerated_win32_only: usize,
    enumerated_with_user_services: usize,
    by_kind: BTreeMap<&'static str, usize>,
    running: usize,
    running_in_svchost: usize,
    svchost_processes: usize,
    shared_processes: Vec<Vec<String>>,
    sid_types_running_svchost: BTreeMap<&'static str, usize>,
    service_sid_resolved: usize,
    expected_enforcement: BTreeMap<&'static str, usize>,
    config_query_failures: usize,
}

#[derive(Serialize)]
pub struct Report {
    tool: &'static str,
    note: &'static str,
    pub summary: Summary,
    services: Vec<ServiceRecord>,
}

impl Report {
    #[must_use]
    pub fn new(summary: Summary, services: Vec<ServiceRecord>) -> Report {
        Report {
            tool: "svc-inventory 0.1.0",
            note: "expected_enforcement is a prediction until PoC-01 to PoC-03 verify it",
            summary,
            services,
        }
    }
}

fn lacks_service_sid(record: &ServiceRecord) -> bool {
    matches!(record.sid_type, "none" | "query failed") || record.service_sid.is_none()
}

/// Status for a service without a service SID: only an executable of its own can identify it.
fn status_without_sid(record: &ServiceRecord) -> &'static str {
    if record.kind == "per-user instance" {
        "not enforceable: per-user instance without a service SID"
    } else if record.in_svchost || record.image_path.is_empty() {
        "not enforceable: no service SID"
    } else if !record.image_shared_with.is_empty() {
        "not enforceable: shares its executable with another service"
    } else {
        "independent by image path (no service SID)"
    }
}

/// The WFP enforcement status the design predicts; PoC-01 to PoC-03 verify it.
fn expected_enforcement(record: &ServiceRecord) -> &'static str {
    if lacks_service_sid(record) {
        return status_without_sid(record);
    }
    match (record.process_id.is_some(), record.co_hosted.is_empty()) {
        (true, true) => "independent",
        (true, false) => "shared process",
        (false, _) if record.in_svchost && record.split_disabled => {
            "shared process when running (split disabled)"
        }
        (false, _) => "independent when running",
    }
}

/// Combines the SCM entry, its details, and registry data into one record.
#[must_use]
pub fn build_record(
    service: EnumeratedService,
    details: ServiceDetails,
    by_process: &ProcessMap,
    by_image: &ImageMap,
) -> ServiceRecord {
    let key = format!(r"SYSTEM\CurrentControlSet\Services\{}", service.name);
    let image_path = details
        .config
        .as_ref()
        .map(|c| c.binary_path.clone())
        .unwrap_or_default();
    let process_id =
        (service.state == SERVICE_RUNNING && service.process_id != 0).then_some(service.process_id);
    let co_hosted = others(
        process_id.and_then(|pid| by_process.get(&pid)),
        &service.name,
    );
    let in_svchost = image_path.to_ascii_lowercase().contains(r"\svchost.exe");
    let image_shared_with = if in_svchost {
        Vec::new()
    } else {
        others(by_image.get(&executable(&image_path)), &service.name)
    };
    let mut record = ServiceRecord {
        service_dll: poc_win::registry_string(&format!(r"{key}\Parameters"), "ServiceDll")
            .or_else(|| poc_win::registry_string(&key, "ServiceDll")),
        split_disabled: poc_win::registry_dword(&key, "SvcHostSplitDisable") == Some(1),
        service_sid: poc_win::service_sid(&service.name),
        in_svchost,
        kind: kind_name(service.service_type),
        state: state_name(service.state),
        start: details
            .config
            .as_ref()
            .map_or("unknown", |c| start_name(c.start_type)),
        account: details.config.map(|c| c.account).unwrap_or_default(),
        sid_type: sid_type_name(details.sid_type),
        description: details.description,
        query_error: details.query_error,
        display_name: service.display_name,
        service_type: service.service_type,
        name: service.name,
        process_id,
        image_path,
        co_hosted,
        image_shared_with,
        expected_enforcement: "",
    };
    record.expected_enforcement = expected_enforcement(&record);
    record
}

/// Aggregate counts over all records.
#[must_use]
pub fn summarize(records: &[ServiceRecord], by_process: &ProcessMap, win32_only: usize) -> Summary {
    let mut summary = Summary {
        enumerated_win32_only: win32_only,
        enumerated_with_user_services: records.len(),
        ..Summary::default()
    };
    for record in records {
        count_record(&mut summary, record);
    }
    let svchost_pids: BTreeSet<u32> = records
        .iter()
        .filter(|r| r.in_svchost)
        .filter_map(|r| r.process_id)
        .collect();
    summary.svchost_processes = svchost_pids.len();
    summary.shared_processes = svchost_pids
        .iter()
        .filter_map(|pid| by_process.get(pid))
        .filter(|members| members.len() > 1)
        .cloned()
        .collect();
    summary
}

fn count_record(summary: &mut Summary, record: &ServiceRecord) {
    *summary.by_kind.entry(record.kind).or_default() += 1;
    *summary
        .expected_enforcement
        .entry(record.expected_enforcement)
        .or_default() += 1;
    summary.service_sid_resolved += usize::from(record.service_sid.is_some());
    summary.config_query_failures += usize::from(record.query_error.is_some());
    if record.process_id.is_none() {
        return;
    }
    summary.running += 1;
    if record.in_svchost {
        summary.running_in_svchost += 1;
        *summary
            .sid_types_running_svchost
            .entry(record.sid_type)
            .or_default() += 1;
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
