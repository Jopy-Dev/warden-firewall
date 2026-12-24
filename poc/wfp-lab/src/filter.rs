// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Filter specifications and the memory their WFP conditions point to.

use std::mem::zeroed;
use std::ptr::null_mut;

use poc_win::{last_error, wide};
use serde_json::{json, Value};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmGetAppIdFromFileName0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_ALE_PACKAGE_ID,
    FWPM_CONDITION_ALE_USER_ID, FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_FILTER_CONDITION0,
    FWPM_FILTER_FLAG_BOOTTIME, FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, FWPM_FILTER_FLAG_NONE,
    FWPM_FILTER_FLAG_PERSISTENT, FWP_ACTION_TYPE, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
    FWP_CONDITION_VALUE0_0, FWP_DATA_TYPE, FWP_MATCH_EQUAL, FWP_SECURITY_DESCRIPTOR_TYPE, FWP_SID,
    FWP_UINT16, FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK,
    FWP_V6_ADDR_MASK,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, PSID};

use crate::address::Subnet;
use crate::engine::{check, free_entries, Failure};
use crate::keys::{action_name, guid_string, layer_name};
use crate::sid::own_user;

/// Win32 `ERROR_NONE_MAPPED`: the service name does not resolve to a service SID.
const ERROR_NONE_MAPPED: u32 = 1332;
/// Stands for the account that runs this tool, so that its SID appears in no command and no log.
const OWN_USER: &str = "user";

/// A filter to add.
pub struct FilterSpec {
    pub name: String,
    pub layer: GUID,
    pub action: FWP_ACTION_TYPE,
    pub hard: bool,
    pub persistent: bool,
    /// Enforced from the start of the network until the filtering engine has loaded its filters.
    pub boot_time: bool,
    pub weight: Option<u64>,
    pub service: Option<String>,
    pub sid: Option<String>,
    pub app: Option<String>,
    /// SID of an `AppContainer`.
    pub package: Option<String>,
    pub remote: Vec<Subnet>,
    pub remote_port: Option<u16>,
    pub local_port: Option<u16>,
    pub protocol: Option<u8>,
    /// Stored with the filter as provider data, to recognize its content later.
    pub tag: Option<u64>,
}

impl FilterSpec {
    /// A filter without conditions that lasts until the filtering engine stops.
    pub fn base(name: String, layer: GUID, action: FWP_ACTION_TYPE) -> FilterSpec {
        FilterSpec {
            name,
            layer,
            action,
            hard: false,
            persistent: false,
            boot_time: false,
            weight: None,
            service: None,
            sid: None,
            app: None,
            package: None,
            remote: Vec::new(),
            remote_port: None,
            local_port: None,
            protocol: None,
            tag: None,
        }
    }

    pub fn flags(&self) -> u32 {
        let mut flags = if self.persistent {
            FWPM_FILTER_FLAG_PERSISTENT
        } else {
            FWPM_FILTER_FLAG_NONE
        };
        if self.boot_time {
            flags |= FWPM_FILTER_FLAG_BOOTTIME;
        }
        if self.hard {
            flags |= FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
        }
        flags
    }
}

fn condition(
    field: GUID,
    data_type: FWP_DATA_TYPE,
    set: impl FnOnce(&mut FWP_CONDITION_VALUE0_0),
) -> FWPM_FILTER_CONDITION0 {
    // SAFETY: a zeroed condition is valid; the caller sets the union member matching `data_type`.
    let mut cond: FWPM_FILTER_CONDITION0 = unsafe { zeroed() };
    cond.fieldKey = field;
    cond.matchType = FWP_MATCH_EQUAL;
    cond.conditionValue.r#type = data_type;
    set(&mut cond.conditionValue.Anonymous);
    cond
}

/// Owns the memory that filter conditions point to. Pointers into its vectors are taken only by
/// [`ConditionStorage::conditions`], after all pushes, so the elements do not move.
#[derive(Default)]
pub struct ConditionStorage {
    sd_blobs: Vec<FWP_BYTE_BLOB>,
    sd_buffers: Vec<PSECURITY_DESCRIPTOR>,
    app_ids: Vec<*mut FWP_BYTE_BLOB>,
    packages: Vec<PSID>,
    subnets_v4: Vec<FWP_V4_ADDR_AND_MASK>,
    subnets_v6: Vec<FWP_V6_ADDR_AND_MASK>,
    pub weight: Option<u64>,
    sid_strings: Vec<String>,
}

impl ConditionStorage {
    pub fn from_spec(spec: &FilterSpec) -> Result<ConditionStorage, Failure> {
        let mut storage = ConditionStorage::default();
        storage.weight = spec.weight;
        if let Some(service) = &spec.service {
            let sid = poc_win::service_sid(service).ok_or(Failure {
                api: "LookupAccountNameW",
                code: ERROR_NONE_MAPPED,
            })?;
            storage.push_sd(&sid)?;
        }
        match spec.sid.as_deref() {
            Some(OWN_USER) => storage.push_sd(&own_user()?)?,
            Some(sid) => storage.push_sd(sid)?,
            None => {}
        }
        if let Some(sid) = &spec.package {
            storage.push_package(sid)?;
        }
        if let Some(path) = &spec.app {
            storage.push_app_id(path)?;
        }
        for subnet in &spec.remote {
            storage.push_subnet(*subnet);
        }
        Ok(storage)
    }

    /// The filter conditions, pointing into this storage. Different fields AND; repeated fields OR.
    pub fn conditions(&mut self, spec: &FilterSpec) -> Vec<FWPM_FILTER_CONDITION0> {
        let mut conditions = Vec::new();
        for blob in &mut self.sd_blobs {
            let pointer: *mut FWP_BYTE_BLOB = blob;
            conditions.push(condition(
                FWPM_CONDITION_ALE_USER_ID,
                FWP_SECURITY_DESCRIPTOR_TYPE,
                |v| {
                    v.sd = pointer;
                },
            ));
        }
        for &pointer in &self.app_ids {
            conditions.push(condition(
                FWPM_CONDITION_ALE_APP_ID,
                FWP_BYTE_BLOB_TYPE,
                |v| {
                    v.byteBlob = pointer;
                },
            ));
        }
        for &pointer in &self.packages {
            conditions.push(condition(FWPM_CONDITION_ALE_PACKAGE_ID, FWP_SID, |v| {
                v.sid = pointer.cast();
            }));
        }
        self.push_remote_conditions(&mut conditions);
        let ports = [
            (FWPM_CONDITION_IP_REMOTE_PORT, spec.remote_port),
            (FWPM_CONDITION_IP_LOCAL_PORT, spec.local_port),
        ];
        for (field, port) in ports {
            if let Some(port) = port {
                conditions.push(condition(field, FWP_UINT16, |v| {
                    v.uint16 = port;
                }));
            }
        }
        if let Some(protocol) = spec.protocol {
            conditions.push(condition(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, |v| {
                v.uint8 = protocol;
            }));
        }
        conditions
    }

    /// WFP accepts IPv4 subnets only at IPv4 layers and IPv6 subnets only at IPv6 layers.
    fn push_remote_conditions(&mut self, conditions: &mut Vec<FWPM_FILTER_CONDITION0>) {
        let field = FWPM_CONDITION_IP_REMOTE_ADDRESS;
        for subnet in &mut self.subnets_v4 {
            let pointer: *mut FWP_V4_ADDR_AND_MASK = subnet;
            conditions.push(condition(field, FWP_V4_ADDR_MASK, |v| {
                v.v4AddrMask = pointer;
            }));
        }
        for subnet in &mut self.subnets_v6 {
            let pointer: *mut FWP_V6_ADDR_AND_MASK = subnet;
            conditions.push(condition(field, FWP_V6_ADDR_MASK, |v| {
                v.v6AddrMask = pointer;
            }));
        }
    }

    fn push_subnet(&mut self, subnet: Subnet) {
        match subnet {
            Subnet::V4 { address, mask } => self.subnets_v4.push(FWP_V4_ADDR_AND_MASK {
                addr: address,
                mask,
            }),
            Subnet::V6 { address, prefix } => self.subnets_v6.push(FWP_V6_ADDR_AND_MASK {
                addr: address,
                prefixLength: prefix,
            }),
        }
    }

    /// Security descriptor granting `FWP_ACTRL_MATCH_FILTER` ("CC") to the SID, the access right
    /// the filter engine checks for security-descriptor conditions. PoC-01 verified the match.
    fn push_sd(&mut self, sid: &str) -> Result<(), Failure> {
        let sddl = wide(&format!("D:(A;;CC;;;{sid})"));
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        let mut size: u32 = 0;
        // SAFETY: valid SDDL string; the descriptor is freed with LocalFree in Drop.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &raw mut descriptor,
                &raw mut size,
            )
        };
        if ok == 0 {
            return Err(Failure {
                api: "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                code: last_error(),
            });
        }
        self.sd_buffers.push(descriptor);
        self.sd_blobs.push(FWP_BYTE_BLOB {
            size,
            data: descriptor.cast(),
        });
        self.sid_strings.push(poc_win::public_sid(sid));
        Ok(())
    }

    fn push_package(&mut self, sid: &str) -> Result<(), Failure> {
        let text = wide(sid);
        let mut package: PSID = null_mut();
        // SAFETY: a NUL-terminated string and an out-pointer; freed with LocalFree in Drop.
        if unsafe { ConvertStringSidToSidW(text.as_ptr(), &raw mut package) } == 0 {
            return Err(Failure {
                api: "ConvertStringSidToSidW",
                code: last_error(),
            });
        }
        self.packages.push(package);
        Ok(())
    }

    fn push_app_id(&mut self, path: &str) -> Result<(), Failure> {
        let path_w = wide(path);
        let mut blob: *mut FWP_BYTE_BLOB = null_mut();
        // SAFETY: valid path; BFE allocates the blob, freed with FwpmFreeMemory0 in Drop.
        check("FwpmGetAppIdFromFileName0", unsafe {
            FwpmGetAppIdFromFileName0(path_w.as_ptr(), &raw mut blob)
        })?;
        self.app_ids.push(blob);
        Ok(())
    }
}

impl Drop for ConditionStorage {
    fn drop(&mut self) {
        for descriptor in &self.sd_buffers {
            // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
            unsafe { LocalFree(*descriptor as HLOCAL) };
        }
        for package in &self.packages {
            // SAFETY: allocated by ConvertStringSidToSidW.
            unsafe { LocalFree(*package as HLOCAL) };
        }
        for blob in &self.app_ids {
            free_entries((*blob).cast());
        }
    }
}

/// JSON description of a filter that was just added.
pub fn describe_added(
    spec: &FilterSpec,
    storage: &ConditionStorage,
    key: &GUID,
    id: u64,
    condition_count: usize,
    dynamic: bool,
) -> Value {
    let remote: Vec<String> = spec.remote.iter().map(ToString::to_string).collect();
    json!({
        "name": spec.name,
        "filter_key": guid_string(key),
        "filter_id": id,
        "layer": layer_name(&spec.layer),
        "action": action_name(spec.action),
        "hard": spec.hard,
        "persistent": spec.persistent,
        "boot_time": spec.boot_time,
        "weight": spec.weight,
        "service": spec.service,
        "sids": storage.sid_strings,
        "app": spec.app.as_deref().map(poc_log::redact),
        "package": spec.package,
        "remote": remote,
        "remote_port": spec.remote_port,
        "local_port": spec.local_port,
        "protocol": spec.protocol,
        "conditions": condition_count,
        "dynamic_session": dynamic,
    })
}
