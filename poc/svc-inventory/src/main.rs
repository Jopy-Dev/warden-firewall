// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! M1 proof of concept: lists every Win32 service with its hosting process, service SID, SID type,
//! and the WFP enforcement status the design expects for it.
//!
//! Read-only: it only queries the Service Control Manager, the account database, and the registry,
//! so it runs unelevated. The "expected" statuses are predictions; PoC-01 to PoC-03 verify them.
//!
//! With `--endpoints` it lists the TCP and UDP endpoints instead, with the service each one is
//! attributed to and how sure that is (PoC-05). It reports local ports only, never addresses.
//!
//! Usage: `svc-inventory [--endpoints] [--json]`; without `--json` it prints only the summary.

mod endpoints;
mod groups;
mod names;
mod report;
mod scm;

use serde::Serialize;
use windows_sys::Win32::System::Services::SERVICE_WIN32;

use report::Report;
use scm::{ScHandle, ALL_SERVICE_TYPES};

fn connect_scm() -> Result<ScHandle, String> {
    ScHandle::open_manager()
        .map_err(|e| format!("OpenSCManagerW failed: {}", poc_log::error_value(e)))
}

fn to_json(value: &impl Serialize) -> Result<String, String> {
    serde_json::to_string_pretty(value).map_err(|e| format!("JSON serialization failed: {e}"))
}

fn endpoints(full: bool) -> Result<String, String> {
    let manager = connect_scm()?;
    let mut report = endpoints::collect(|| {
        scm::enumerate_services(&manager, ALL_SERVICE_TYPES)
            .map(|services| groups::group_by_process(&services))
    })
    .map_err(|e| format!("reading the endpoints failed: {}", poc_log::error_value(e)))?;
    if !full {
        report.endpoints.clear();
    }
    to_json(&report)
}

fn inventory(full: bool) -> Result<String, String> {
    let report = collect()?;
    if full {
        to_json(&report)
    } else {
        to_json(&report.summary)
    }
}

fn collect() -> Result<Report, String> {
    let manager = connect_scm()?;
    let win32_only = scm::enumerate_services(&manager, SERVICE_WIN32).map_or(0, |s| s.len());
    let services = scm::enumerate_services(&manager, ALL_SERVICE_TYPES)
        .map_err(|e| format!("EnumServicesStatusExW failed: {}", poc_log::error_value(e)))?;
    let by_process = groups::group_by_process(&services);
    let detailed: Vec<_> = services
        .into_iter()
        .map(|service| {
            let details = scm::query_details(&manager, &service.name);
            (service, details)
        })
        .collect();
    let by_image = groups::group_by_image(&detailed);
    let records: Vec<_> = detailed
        .into_iter()
        .map(|(service, details)| report::build_record(service, details, &by_process, &by_image))
        .collect();
    let summary = report::summarize(&records, &by_process, win32_only);
    Ok(Report::new(summary, records))
}

fn main() {
    let flag = |name: &str| std::env::args().any(|a| a == name);
    let output = if flag("--endpoints") {
        endpoints(flag("--json"))
    } else {
        inventory(flag("--json"))
    };
    match output {
        Ok(text) => println!("{text}"),
        Err(message) => {
            eprintln!("svc-inventory: {message}");
            std::process::exit(1);
        }
    }
}
