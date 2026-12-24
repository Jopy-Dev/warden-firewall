// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! What the filtering engine holds, without anything about the programs of the user: how many
//! filters each product has, and which conditions a layer offers. Both only read.

use std::collections::BTreeMap;
use std::ptr::null_mut;

use serde_json::{json, Value};
use windows_sys::core::GUID;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmLayerGetByKey0, FwpmProviderGetByKey0, FWPM_FILTER0, FWPM_LAYER0, FWPM_PROVIDER0,
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT,
};

use crate::engine::{check, free_entries, Engine, Failure};
use crate::keys::{condition_name, guid_string};

#[derive(Default)]
struct Count {
    block: u64,
    permit: u64,
    other: u64,
}

impl Count {
    fn add(&mut self, filter: &FWPM_FILTER0) {
        match filter.action.r#type {
            FWP_ACTION_BLOCK => self.block += 1,
            FWP_ACTION_PERMIT => self.permit += 1,
            _ => self.other += 1,
        }
    }
}

/// The display name of a provider, which is the name of a product.
fn provider_name(engine: &Engine, key: &GUID) -> Option<String> {
    let mut provider: *mut FWPM_PROVIDER0 = null_mut();
    // SAFETY: valid engine handle, key, and out-pointer; BFE allocates the provider.
    if unsafe { FwpmProviderGetByKey0(engine.handle, key, &raw mut provider) } != 0 {
        return None;
    }
    // SAFETY: the call succeeded; BFE names are NUL-terminated or null.
    let name = unsafe { poc_win::from_wide((*provider).displayData.name) };
    free_entries(provider.cast());
    Some(name)
}

/// Number of filters of each product, by action. Names of filters are left out, because products
/// name them after the programs of the user.
pub fn products(engine: &Engine) -> Result<Value, Failure> {
    let mut counts: BTreeMap<Option<String>, (Option<GUID>, Count)> = BTreeMap::new();
    engine.for_each_filter(|filter| {
        // SAFETY: a provider key is null or points into the filter that BFE returned.
        let key = unsafe { filter.providerKey.as_ref() }.copied();
        let entry = counts
            .entry(key.as_ref().map(guid_string))
            .or_insert_with(|| (key, Count::default()));
        entry.1.add(filter);
    })?;
    let products: Vec<Value> = counts
        .into_iter()
        .map(|(text, (key, count))| {
            json!({
                "provider_key": text,
                "name": key.and_then(|key| provider_name(engine, &key)),
                "block": count.block,
                "permit": count.permit,
                "other": count.other,
            })
        })
        .collect();
    Ok(Value::from(products))
}

/// The conditions that a filter can have at a layer, as this build of Windows lists them.
pub fn conditions(engine: &Engine, layer_key: &GUID) -> Result<Value, Failure> {
    let mut layer: *mut FWPM_LAYER0 = null_mut();
    // SAFETY: valid engine handle, key, and out-pointer; BFE allocates the layer.
    check("FwpmLayerGetByKey0", unsafe {
        FwpmLayerGetByKey0(engine.handle, layer_key, &raw mut layer)
    })?;
    // SAFETY: the call succeeded, so the layer holds `numFields` fields with valid keys.
    let fields: Vec<Value> = unsafe {
        std::slice::from_raw_parts((*layer).field, (*layer).numFields as usize)
            .iter()
            .map(|field| {
                let key = &*field.fieldKey;
                json!({
                    "key": guid_string(key),
                    "name": condition_name(key),
                    "data_type": field.dataType,
                })
            })
            .collect()
    };
    free_entries(layer.cast());
    Ok(Value::from(fields))
}
