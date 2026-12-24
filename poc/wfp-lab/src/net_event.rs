// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! The parts of a WFP net event that a monitor needs, copied out of the event callback.

use std::net::{IpAddr, SocketAddr};

use poc_win::filetime_ticks;
use serde_json::{json, Value};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWPM_NET_EVENT5, FWPM_NET_EVENT_HEADER3, FWPM_NET_EVENT_TYPE,
    FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW, FWPM_NET_EVENT_TYPE_CLASSIFY_DROP, FWP_IP_VERSION_V4,
    FWP_IP_VERSION_V6,
};

use crate::stats::age_us;

/// The classification part of a net event.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Source {
    pub kind: FWPM_NET_EVENT_TYPE,
    pub filter_id: u64,
    pub layer_id: u16,
    pub protocol: u8,
    pub loopback: bool,
}

pub struct NetEvent {
    pub source: Source,
    flags: u32,
    /// Local and remote endpoint; `None` when the event has no IP version.
    endpoints: Option<(SocketAddr, SocketAddr)>,
    app_id: Vec<u8>,
    user: Option<String>,
    pub age_us: u64,
}

#[cfg(test)]
impl NetEvent {
    /// A blocked connection of a program in the folder of a person, to a public address.
    pub fn sample(app: &str) -> NetEvent {
        let endpoint = |text: &str| text.parse().expect("an address with a port");
        NetEvent {
            source: Source::default(),
            flags: 0,
            endpoints: Some((endpoint("192.168.7.9:50123"), endpoint("203.0.113.9:443"))),
            app_id: app.encode_utf16().flat_map(u16::to_le_bytes).collect(),
            user: None,
            age_us: 5,
        }
    }
}

fn source(event: &FWPM_NET_EVENT5) -> Source {
    let mut source = Source {
        kind: event.r#type,
        protocol: event.header.ipProtocol,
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

fn endpoints(header: &FWPM_NET_EVENT_HEADER3) -> Option<(SocketAddr, SocketAddr)> {
    let (local, remote): (IpAddr, IpAddr) = match header.ipVersion {
        // SAFETY: the IP version says the unions hold IPv4 addresses, in host byte order.
        FWP_IP_VERSION_V4 => unsafe {
            (
                IpAddr::V4(header.Anonymous1.localAddrV4.into()),
                IpAddr::V4(header.Anonymous2.remoteAddrV4.into()),
            )
        },
        // SAFETY: the IP version says the unions hold IPv6 addresses, as bytes in network order.
        FWP_IP_VERSION_V6 => unsafe {
            (
                IpAddr::from(header.Anonymous1.localAddrV6.byteArray16),
                IpAddr::from(header.Anonymous2.remoteAddrV6.byteArray16),
            )
        },
        _ => return None,
    };
    Some((
        SocketAddr::new(local, header.localPort),
        SocketAddr::new(remote, header.remotePort),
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
        unsafe { poc_win::sid_to_string(header.userId.cast()) }.map(|sid| poc_win::public_sid(&sid))
    };
    NetEvent {
        source: source(event),
        flags: header.flags,
        endpoints: endpoints(header),
        app_id,
        user,
        age_us: age_us(filetime_ticks(header.timeStamp)),
    }
}

/// Path of the program and SID of the user, as the event names them.
pub fn identity(event: &NetEvent) -> (String, Option<String>) {
    (poc_win::decode_wide(&event.app_id), event.user.clone())
}

/// The same without the folder of the program, which can say who the user is.
pub fn short_identity(event: &NetEvent) -> (String, Option<String>) {
    let (path, user) = identity(event);
    let name = path.rsplit('\\').next().unwrap_or_default().to_owned();
    (name, user)
}

pub fn kind_name(kind: FWPM_NET_EVENT_TYPE) -> String {
    match kind {
        FWPM_NET_EVENT_TYPE_CLASSIFY_DROP => String::from("drop"),
        FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW => String::from("allow"),
        other => format!("type {other}"),
    }
}

/// An event without addresses and folders.
pub fn describe_briefly(event: &NetEvent) -> Value {
    json!({
        "flags": format!("{:#x}", event.flags),
        "protocol": event.source.protocol,
        "age_us": event.age_us,
    })
}

pub fn describe_event(event: &NetEvent) -> Value {
    json!({
        "flags": format!("{:#x}", event.flags),
        "protocol": event.source.protocol,
        "endpoints": event.endpoints.map(|(local, remote)| format!("{local} -> {remote}")),
        "app": poc_win::decode_wide(&event.app_id),
        "user": event.user,
        "age_us": event.age_us,
    })
}
