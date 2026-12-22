// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Readable names for the numeric service properties of the Service Control Manager.

use windows_sys::Win32::System::Services::{
    SERVICE_AUTO_START, SERVICE_BOOT_START, SERVICE_CONTINUE_PENDING, SERVICE_DEMAND_START,
    SERVICE_DISABLED, SERVICE_PAUSED, SERVICE_PAUSE_PENDING, SERVICE_RUNNING,
    SERVICE_SID_TYPE_NONE, SERVICE_SID_TYPE_UNRESTRICTED, SERVICE_START_PENDING, SERVICE_STOPPED,
    SERVICE_STOP_PENDING, SERVICE_SYSTEM_START, SERVICE_WIN32_OWN_PROCESS,
    SERVICE_WIN32_SHARE_PROCESS,
};

use crate::scm::{SERVICE_SID_TYPE_RESTRICTED, SERVICE_USERSERVICE_INSTANCE, SERVICE_USER_SERVICE};

pub fn kind_name(service_type: u32) -> &'static str {
    if service_type & SERVICE_USERSERVICE_INSTANCE != 0 {
        "per-user instance"
    } else if service_type & SERVICE_USER_SERVICE != 0 {
        "per-user template"
    } else if service_type & SERVICE_WIN32_OWN_PROCESS != 0 {
        "own process"
    } else if service_type & SERVICE_WIN32_SHARE_PROCESS != 0 {
        "share process"
    } else {
        "other"
    }
}

pub fn state_name(state: u32) -> &'static str {
    match state {
        SERVICE_STOPPED => "stopped",
        SERVICE_START_PENDING => "start pending",
        SERVICE_STOP_PENDING => "stop pending",
        SERVICE_RUNNING => "running",
        SERVICE_CONTINUE_PENDING => "continue pending",
        SERVICE_PAUSE_PENDING => "pause pending",
        SERVICE_PAUSED => "paused",
        _ => "unknown",
    }
}

pub fn start_name(start_type: u32) -> &'static str {
    match start_type {
        SERVICE_BOOT_START => "boot",
        SERVICE_SYSTEM_START => "system",
        SERVICE_AUTO_START => "auto",
        SERVICE_DEMAND_START => "demand",
        SERVICE_DISABLED => "disabled",
        _ => "unknown",
    }
}

pub fn sid_type_name(value: Option<u32>) -> &'static str {
    match value {
        Some(SERVICE_SID_TYPE_NONE) => "none",
        Some(SERVICE_SID_TYPE_UNRESTRICTED) => "unrestricted",
        Some(SERVICE_SID_TYPE_RESTRICTED) => "restricted",
        Some(_) => "other",
        None => "query failed",
    }
}
