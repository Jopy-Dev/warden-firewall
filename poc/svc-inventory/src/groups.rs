// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Services grouped by hosting process and by executable.

use std::collections::BTreeMap;

use windows_sys::Win32::System::Services::SERVICE_RUNNING;

use crate::scm::{EnumeratedService, ServiceDetails};

/// Names of the running services hosted by each process ID.
pub type ProcessMap = BTreeMap<u32, Vec<String>>;
/// Names of the registered services by [`executable`].
pub type ImageMap = BTreeMap<String, Vec<String>>;

/// Groups running services by hosting process.
#[must_use]
pub fn group_by_process(services: &[EnumeratedService]) -> ProcessMap {
    let mut map = ProcessMap::new();
    for service in services
        .iter()
        .filter(|s| s.state == SERVICE_RUNNING && s.process_id != 0)
    {
        map.entry(service.process_id)
            .or_default()
            .push(service.name.clone());
    }
    map
}

/// Lower-case path of the executable in a service command line: without quotes and arguments, with
/// `%SystemRoot%` expanded, so that different spellings of one path compare equal.
pub fn executable(image_path: &str) -> String {
    const EXTENSION: &str = ".exe";
    let lower = image_path.trim_start_matches('"').to_ascii_lowercase();
    let end = lower
        .find(EXTENSION)
        .map_or(lower.len(), |start| start + EXTENSION.len());
    let system_root = std::env::var("SystemRoot")
        .unwrap_or_default()
        .to_ascii_lowercase();
    lower[..end].replace("%systemroot%", &system_root)
}

/// Groups all services, running or not, by executable.
#[must_use]
pub fn group_by_image(services: &[(EnumeratedService, ServiceDetails)]) -> ImageMap {
    let mut map = ImageMap::new();
    for (service, details) in services {
        if let Some(config) = &details.config {
            map.entry(executable(&config.binary_path))
                .or_default()
                .push(service.name.clone());
        }
    }
    map
}

/// The members of a group other than `name`.
pub fn others(group: Option<&Vec<String>>, name: &str) -> Vec<String> {
    group
        .into_iter()
        .flatten()
        .filter(|member| *member != name)
        .cloned()
        .collect()
}
