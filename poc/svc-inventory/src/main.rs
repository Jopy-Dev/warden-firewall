// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! M1 proof of concept: lists every Win32 service with its hosting process, service SID, SID type,
//! and the WFP enforcement status the design expects for it.
//!
//! Read-only: it only queries the Service Control Manager, the account database, and the registry,
//! so it runs unelevated. The "expected" statuses are predictions; PoC-01 to PoC-03 verify them.
//!
//! Usage: `svc-inventory [--json]`

mod report;
mod scm;

use windows_sys::Win32::System::Services::SERVICE_WIN32;

use report::Report;
use scm::{ScHandle, ALL_SERVICE_TYPES};

fn collect() -> Result<Report, String> {
    let manager = ScHandle::open_manager()
        .map_err(|e| format!("OpenSCManagerW failed: {}", poc_log::error_value(e)))?;
    let win32_only = scm::enumerate_services(&manager, SERVICE_WIN32).map_or(0, |s| s.len());
    let services = scm::enumerate_services(&manager, ALL_SERVICE_TYPES)
        .map_err(|e| format!("EnumServicesStatusExW failed: {}", poc_log::error_value(e)))?;
    let by_process = report::group_by_process(&services);
    let detailed: Vec<_> = services
        .into_iter()
        .map(|service| {
            let details = scm::query_details(&manager, &service.name);
            (service, details)
        })
        .collect();
    let by_image = report::group_by_image(&detailed);
    let records: Vec<_> = detailed
        .into_iter()
        .map(|(service, details)| report::build_record(service, details, &by_process, &by_image))
        .collect();
    let summary = report::summarize(&records, &by_process, win32_only);
    Ok(Report::new(summary, records))
}

fn main() {
    let full = std::env::args().any(|a| a == "--json");
    let output = collect().and_then(|report| {
        let text = if full {
            serde_json::to_string_pretty(&report)
        } else {
            serde_json::to_string_pretty(&report.summary)
        };
        text.map_err(|e| format!("JSON serialization failed: {e}"))
    });
    match output {
        Ok(text) => println!("{text}"),
        Err(message) => {
            eprintln!("svc-inventory: {message}");
            std::process::exit(1);
        }
    }
}
