// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! The parts of a WFP net event that a monitor needs, copied out of the event callback.

use std::net::Ipv4Addr;

use poc_win::filetime_ticks;
use serde_json::{json, Value};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWPM_NET_EVENT5, FWPM_NET_EVENT_HEADER3, FWPM_NET_EVENT_TYPE,
    FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW, FWPM_NET_EVENT_TYPE_CLASSIFY_DROP, FWP_IP_VERSION_V4,
};

use crate::stats::age_us;

/// The classification part of a net event.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Source {
    pub kind: FWPM_NET_EVENT_TYPE,
    pub filter_id: u64,
    pub layer_id: u16,
    pub loopback: bool,
}

pub struct NetEvent {
    pub source: Source,
    flags: u32,
    protocol: u8,
    /// Local and remote endpoint; IPv4 only, `None` for IPv6.
    endpoints: Option<(Ipv4Addr, u16, Ipv4Addr, u16)>,
    app_id: Vec<u8>,
    user: Option<String>,
    pub age_us: u64,
}

fn source(event: &FWPM_NET_EVENT5) -> Source {
    let mut source = Source {
        kind: event.r#type,
        ..Source::default()
    };
    // SAFETY: the type tag selects the union member, and BFE passes a valid pointer for it.
    unsafe {
        match event.r#type {
            FWPM_NET_EVENT_TYPE_CLASSIFY_DROP => {
                let drop = &*event.Anonymous.classifyDrop;
                source.filter_id = drop.filterId;
                source.layer_id = drop.layerId;
                source.loopback = drop.isLoopback != 0;
            }
            FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW => {
                let allow = &*event.Anonymous.classifyAllow;
                source.filter_id = allow.filterId;
                source.layer_id = allow.layerId;
                source.loopback = allow.isLoopback != 0;
            }
            _ => {}
        }
    }
    source
}

fn endpoints(header: &FWPM_NET_EVENT_HEADER3) -> Option<(Ipv4Addr, u16, Ipv4Addr, u16)> {
    if header.ipVersion != FWP_IP_VERSION_V4 {
        return None;
    }
    // SAFETY: the IP version says the unions hold IPv4 addresses, in host byte order.
    let (local, remote) = unsafe {
        (
            header.Anonymous1.localAddrV4,
            header.Anonymous2.remoteAddrV4,
        )
    };
    Some((
        Ipv4Addr::from(local),
        header.localPort,
        Ipv4Addr::from(remote),
        header.remotePort,
    ))
}

/// Copies what a monitor needs out of an event that is valid only during the callback.
pub fn copy_event(event: &FWPM_NET_EVENT5) -> NetEvent {
    let header = &event.header;
    let app_id = if header.appId.data.is_null() {
        Vec::new()
    } else {
        // SAFETY: BFE passes `size` readable bytes at `data` for the duration of the callback.
        unsafe { std::slice::from_raw_parts(header.appId.data, header.appId.size as usize) }
            .to_vec()
    };
    let user = if header.userId.is_null() {
        None
    } else {
        // SAFETY: a non-null user ID points to a valid SID for the duration of the callback.
        unsafe { poc_win::sid_to_string(header.userId.cast()) }
    };
    NetEvent {
        source: source(event),
        flags: header.flags,
        protocol: header.ipProtocol,
        endpoints: endpoints(header),
        app_id,
        user,
        age_us: age_us(filetime_ticks(header.timeStamp)),
    }
}

pub fn kind_name(kind: FWPM_NET_EVENT_TYPE) -> String {
    match kind {
        FWPM_NET_EVENT_TYPE_CLASSIFY_DROP => String::from("drop"),
        FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW => String::from("allow"),
        other => format!("type {other}"),
    }
}

/// Application IDs are NUL-terminated UTF-16 device paths.
pub fn app_path(app_id: &[u8]) -> String {
    let units: Vec<u16> = app_id
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

pub fn describe_event(event: &NetEvent) -> Value {
    json!({
        "flags": format!("{:#x}", event.flags),
        "protocol": event.protocol,
        "endpoints": event.endpoints.map(|(local, local_port, remote, remote_port)| {
            format!("{local}:{local_port} -> {remote}:{remote_port}")
        }),
        "app": app_path(&event.app_id),
        "user": event.user,
        "age_us": event.age_us,
    })
}
