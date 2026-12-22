// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Thin, logged wrappers over the WFP management API (`fwpuclnt.dll`).
//!
//! Every object this module creates belongs to the PoC provider, so `recover` can find and remove
//! all of them without touching any other product's objects.

use std::ffi::c_void;
use std::mem::zeroed;
use std::ptr::{null, null_mut};

use poc_win::wide;
use serde_json::{json, Value};
use windows_sys::Win32::Foundation::{FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, HANDLE};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0,
    FwpmFilterDeleteByKey0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0,
    FwpmProviderAdd0, FwpmProviderDeleteByKey0, FwpmSubLayerAdd0, FwpmSubLayerCreateEnumHandle0,
    FwpmSubLayerDeleteByKey0, FwpmSubLayerDestroyEnumHandle0, FwpmSubLayerEnum0,
    FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0, FWPM_FILTER0,
    FWPM_PROVIDER0, FWPM_PROVIDER_FLAG_PERSISTENT, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC,
    FWPM_SUBLAYER0, FWPM_SUBLAYER_FLAG_PERSISTENT, FWP_EMPTY, FWP_UINT64,
};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_DEFAULT;

use crate::filter::{describe_added, ConditionStorage, FilterSpec};
use crate::keys::{
    action_name, filter_key, guid_eq, guid_string, layer_name, PROVIDER_KEY, SUBLAYER_KEY,
};

const ERROR_SUCCESS: u32 = 0;
const ALREADY_EXISTS: u32 = FWP_E_ALREADY_EXISTS.cast_unsigned();
const FILTER_NOT_FOUND: u32 = FWP_E_FILTER_NOT_FOUND.cast_unsigned();
/// Entries requested per enumeration call.
const ENUM_PAGE: u32 = 256;

/// A failed WFP or Win32 call.
#[derive(Debug)]
pub struct Failure {
    pub api: &'static str,
    pub code: u32,
}

impl Failure {
    pub fn to_json(&self) -> Value {
        json!({ "api": self.api, "error": poc_log::error_value(self.code) })
    }
}

pub fn check(api: &'static str, code: u32) -> Result<(), Failure> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(Failure { api, code })
    }
}

/// Frees memory allocated by BFE (enumeration arrays, application IDs); null is allowed.
pub fn free_entries(entries: *mut c_void) {
    if entries.is_null() {
        return;
    }
    let mut pointer = entries;
    // SAFETY: `entries` was allocated by BFE and is freed once.
    unsafe { FwpmFreeMemory0(&raw mut pointer) };
}

fn owned_by_poc(filter: &FWPM_FILTER0) -> bool {
    // SAFETY: a non-null provider key points to a GUID inside the BFE-allocated filter.
    !filter.providerKey.is_null() && guid_eq(unsafe { &*filter.providerKey }, &PROVIDER_KEY)
}

/// An open filtering engine session. Closing a dynamic session makes BFE delete its objects.
pub struct Engine {
    pub handle: HANDLE,
    pub dynamic: bool,
}

impl Engine {
    pub fn open(dynamic: bool) -> Result<Engine, Failure> {
        // SAFETY: a zeroed FWPM_SESSION0 is a valid default session description.
        let mut session: FWPM_SESSION0 = unsafe { zeroed() };
        if dynamic {
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        }
        let mut handle: HANDLE = null_mut();
        // SAFETY: local server, default authentication, valid session and out-pointer.
        let rc = unsafe {
            FwpmEngineOpen0(
                null(),
                RPC_C_AUTHN_DEFAULT.cast_unsigned(),
                null(),
                &raw const session,
                &raw mut handle,
            )
        };
        check("FwpmEngineOpen0", rc)?;
        Ok(Engine { handle, dynamic })
    }

    pub fn begin(&self) -> Result<(), Failure> {
        // SAFETY: valid engine handle.
        check("FwpmTransactionBegin0", unsafe {
            FwpmTransactionBegin0(self.handle, 0)
        })
    }

    pub fn commit(&self) -> Result<(), Failure> {
        // SAFETY: valid engine handle with an open transaction.
        check("FwpmTransactionCommit0", unsafe {
            FwpmTransactionCommit0(self.handle)
        })
    }

    /// Aborts the open transaction; returns the WFP status, which callers may ignore.
    pub fn abort(&self) -> u32 {
        // SAFETY: valid engine handle; without a transaction the call only returns an error code.
        unsafe { FwpmTransactionAbort0(self.handle) }
    }

    /// Adds the PoC provider and sublayer; existing ones are kept.
    pub fn setup(&self, persistent: bool, sublayer_weight: u16) -> Result<Value, Failure> {
        let mut name = wide("warden PoC provider");
        let mut description = wide("warden Milestone M1 proof of concept; safe to delete");
        let mut provider_key = PROVIDER_KEY;

        // SAFETY: a zeroed provider is a valid default; its pointers point to locals that outlive
        // the call. No service name: BFE then restores persistent objects whatever the start type.
        let provider_rc = unsafe {
            let mut provider: FWPM_PROVIDER0 = zeroed();
            provider.providerKey = PROVIDER_KEY;
            provider.displayData.name = name.as_mut_ptr();
            provider.displayData.description = description.as_mut_ptr();
            provider.flags = if persistent {
                FWPM_PROVIDER_FLAG_PERSISTENT
            } else {
                0
            };
            FwpmProviderAdd0(self.handle, &raw const provider, null_mut())
        };
        let provider_existed = provider_rc == ALREADY_EXISTS;
        if !provider_existed {
            check("FwpmProviderAdd0", provider_rc)?;
        }

        let mut sublayer_name = wide("warden PoC sublayer");
        // SAFETY: as above; the sublayer references the provider key copy on the stack.
        let sublayer_rc = unsafe {
            let mut sublayer: FWPM_SUBLAYER0 = zeroed();
            sublayer.subLayerKey = SUBLAYER_KEY;
            sublayer.displayData.name = sublayer_name.as_mut_ptr();
            sublayer.displayData.description = description.as_mut_ptr();
            sublayer.flags = if persistent {
                FWPM_SUBLAYER_FLAG_PERSISTENT
            } else {
                0
            };
            sublayer.providerKey = &raw mut provider_key;
            sublayer.weight = sublayer_weight;
            FwpmSubLayerAdd0(self.handle, &raw const sublayer, null_mut())
        };
        let sublayer_existed = sublayer_rc == ALREADY_EXISTS;
        if !sublayer_existed {
            check("FwpmSubLayerAdd0", sublayer_rc)?;
        }
        Ok(json!({
            "provider_key": guid_string(&PROVIDER_KEY),
            "provider_existed": provider_existed,
            "sublayer_key": guid_string(&SUBLAYER_KEY),
            "sublayer_existed": sublayer_existed,
            "sublayer_weight": sublayer_weight,
            "persistent": persistent,
            "dynamic_session": self.dynamic,
        }))
    }

    pub fn add_filter(&self, spec: &FilterSpec) -> Result<Value, Failure> {
        let mut storage = ConditionStorage::from_spec(spec)?;
        let mut conditions = storage.conditions(spec);
        let mut name = wide(&spec.name);
        let mut description = wide("warden PoC filter");
        let mut provider_key = PROVIDER_KEY;
        let key = filter_key(&spec.name);
        let mut id: u64 = 0;

        // SAFETY: a zeroed filter is a valid default; every pointer in it points into `storage`,
        // `conditions`, or locals that live until FwpmFilterAdd0 returns.
        let rc = unsafe {
            let mut filter: FWPM_FILTER0 = zeroed();
            filter.filterKey = key;
            filter.displayData.name = name.as_mut_ptr();
            filter.displayData.description = description.as_mut_ptr();
            filter.flags = spec.flags();
            filter.providerKey = &raw mut provider_key;
            filter.layerKey = spec.layer;
            filter.subLayerKey = SUBLAYER_KEY;
            match storage.weight.as_mut() {
                Some(weight) => {
                    filter.weight.r#type = FWP_UINT64;
                    filter.weight.Anonymous.uint64 = weight;
                }
                None => filter.weight.r#type = FWP_EMPTY,
            }
            filter.numFilterConditions = u32::try_from(conditions.len()).unwrap_or(u32::MAX);
            filter.filterCondition = if conditions.is_empty() {
                null_mut()
            } else {
                conditions.as_mut_ptr()
            };
            filter.action.r#type = spec.action;
            FwpmFilterAdd0(self.handle, &raw const filter, null_mut(), &raw mut id)
        };
        check("FwpmFilterAdd0", rc)?;
        Ok(describe_added(
            spec,
            &storage,
            &key,
            id,
            conditions.len(),
            self.dynamic,
        ))
    }

    pub fn delete_filter(&self, name: &str) -> Result<Value, Failure> {
        let key = filter_key(name);
        // SAFETY: valid engine handle and key.
        let rc = unsafe { FwpmFilterDeleteByKey0(self.handle, &raw const key) };
        check("FwpmFilterDeleteByKey0", rc)?;
        Ok(json!({ "name": name, "filter_key": guid_string(&key) }))
    }

    /// All filters of the PoC provider.
    pub fn list_filters(&self) -> Result<Vec<Value>, Failure> {
        let mut result = Vec::new();
        self.for_each_filter(|filter| {
            if owned_by_poc(filter) {
                result.push(describe_filter(filter));
            }
        })?;
        Ok(result)
    }

    fn for_each_filter(&self, mut visit: impl FnMut(&FWPM_FILTER0)) -> Result<(), Failure> {
        let mut enum_handle: HANDLE = null_mut();
        // SAFETY: a null template enumerates every filter; the handle is destroyed below.
        check("FwpmFilterCreateEnumHandle0", unsafe {
            FwpmFilterCreateEnumHandle0(self.handle, null(), &raw mut enum_handle)
        })?;
        let outcome = loop {
            let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
            let mut count: u32 = 0;
            // SAFETY: valid handles; BFE allocates `entries`, freed with FwpmFreeMemory0 below.
            let rc = unsafe {
                FwpmFilterEnum0(
                    self.handle,
                    enum_handle,
                    ENUM_PAGE,
                    &raw mut entries,
                    &raw mut count,
                )
            };
            if rc != ERROR_SUCCESS {
                break Err(Failure {
                    api: "FwpmFilterEnum0",
                    code: rc,
                });
            }
            for index in 0..count as usize {
                // SAFETY: BFE returned `count` valid filter pointers.
                visit(unsafe { &**entries.add(index) });
            }
            free_entries(entries.cast());
            if count == 0 {
                break Ok(());
            }
        };
        // SAFETY: the enumeration handle came from FwpmFilterCreateEnumHandle0.
        unsafe { FwpmFilterDestroyEnumHandle0(self.handle, enum_handle) };
        outcome
    }

    /// All sublayers known to BFE, with weights, to see where Defender Firewall evaluates.
    pub fn list_sublayers(&self) -> Result<Vec<Value>, Failure> {
        let mut result = Vec::new();
        let mut enum_handle: HANDLE = null_mut();
        // SAFETY: a null template enumerates every sublayer; the handle is destroyed below.
        check("FwpmSubLayerCreateEnumHandle0", unsafe {
            FwpmSubLayerCreateEnumHandle0(self.handle, null(), &raw mut enum_handle)
        })?;
        let outcome = loop {
            let mut entries: *mut *mut FWPM_SUBLAYER0 = null_mut();
            let mut count: u32 = 0;
            // SAFETY: valid handles; BFE allocates `entries`, freed with FwpmFreeMemory0 below.
            let rc = unsafe {
                FwpmSubLayerEnum0(
                    self.handle,
                    enum_handle,
                    ENUM_PAGE,
                    &raw mut entries,
                    &raw mut count,
                )
            };
            if rc != ERROR_SUCCESS {
                break Err(Failure {
                    api: "FwpmSubLayerEnum0",
                    code: rc,
                });
            }
            for index in 0..count as usize {
                // SAFETY: BFE returned `count` valid sublayer pointers.
                result.push(describe_sublayer(unsafe { &**entries.add(index) }));
            }
            free_entries(entries.cast());
            if count == 0 {
                break Ok(());
            }
        };
        // SAFETY: the enumeration handle came from FwpmSubLayerCreateEnumHandle0.
        unsafe { FwpmSubLayerDestroyEnumHandle0(self.handle, enum_handle) };
        outcome.map(|()| result)
    }

    /// Deletes every filter of the PoC provider, then the sublayer and the provider.
    pub fn recover(&self) -> Result<Value, Failure> {
        let mut keys = Vec::new();
        self.for_each_filter(|filter| {
            if owned_by_poc(filter) {
                keys.push(filter.filterKey);
            }
        })?;
        let mut deleted = 0;
        for key in &keys {
            // SAFETY: valid engine handle and key.
            let rc = unsafe { FwpmFilterDeleteByKey0(self.handle, key) };
            if rc != FILTER_NOT_FOUND {
                check("FwpmFilterDeleteByKey0", rc)?;
                deleted += 1;
            }
        }
        let (sublayer_key, provider_key) = (SUBLAYER_KEY, PROVIDER_KEY);
        // SAFETY: valid engine handle and keys; deleting a missing object only returns an error code.
        let (sublayer_rc, provider_rc) = unsafe {
            (
                FwpmSubLayerDeleteByKey0(self.handle, &raw const sublayer_key),
                FwpmProviderDeleteByKey0(self.handle, &raw const provider_key),
            )
        };
        Ok(json!({
            "filters_deleted": deleted,
            "sublayer": poc_log::error_value(sublayer_rc),
            "provider": poc_log::error_value(provider_rc),
        }))
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: the handle came from FwpmEngineOpen0 and is closed exactly once.
        let _ = unsafe { FwpmEngineClose0(self.handle) };
    }
}

fn describe_filter(filter: &FWPM_FILTER0) -> Value {
    let weight = if filter.effectiveWeight.r#type == FWP_UINT64 {
        // SAFETY: the type tag says the union holds a u64 pointer, which may be null.
        unsafe { filter.effectiveWeight.Anonymous.uint64.as_ref().copied() }
    } else {
        None
    };
    json!({
        // SAFETY: BFE filter names are NUL-terminated or null.
        "name": unsafe { poc_win::from_wide(filter.displayData.name) },
        "filter_key": guid_string(&filter.filterKey),
        "filter_id": filter.filterId,
        "layer": layer_name(&filter.layerKey),
        "action": action_name(filter.action.r#type),
        "flags": filter.flags,
        "effective_weight": weight,
        "conditions": filter.numFilterConditions,
    })
}

fn describe_sublayer(sublayer: &FWPM_SUBLAYER0) -> Value {
    let provider = if sublayer.providerKey.is_null() {
        Value::Null
    } else {
        // SAFETY: a non-null provider key points to a GUID inside the BFE-allocated sublayer.
        Value::String(guid_string(unsafe { &*sublayer.providerKey }))
    };
    json!({
        "key": guid_string(&sublayer.subLayerKey),
        // SAFETY: BFE sublayer names are NUL-terminated or null.
        "name": unsafe { poc_win::from_wide(sublayer.displayData.name) },
        "weight": sublayer.weight,
        "flags": sublayer.flags,
        "provider": provider,
    })
}
