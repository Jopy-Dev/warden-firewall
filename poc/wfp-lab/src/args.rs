// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Command-line arguments: parsing, validation, and the options of each command.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Duration;

use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT,
};

use crate::events::EventOptions;
use crate::filter::FilterSpec;
use crate::keys;
use crate::load::LoadOptions;

const COMMANDS: &[&str] = &[
    "setup",
    "add",
    "hold",
    "delete",
    "list",
    "sublayers",
    "recover",
    "token",
    "events",
    "etw",
    "load",
];
const FLAGS: &[&str] = &["--persistent", "--hard", "--udp", "--listen"];
pub const DEFAULT_MEASURE_SECONDS: u64 = 5;
const DEFAULT_QUEUE: usize = 4096;
const DEFAULT_RATE: u32 = 1000;
const IPV4_BITS: u32 = 32;
const PROTOCOL_TCP: u8 = 6;
const PROTOCOL_UDP: u8 = 17;
const EXIT_INVALID_ARGUMENTS: i32 = 2;

/// The command and its options, as given.
pub struct Args {
    pub command: String,
    pub options: HashMap<String, String>,
    pub flags: Vec<String>,
}

impl Args {
    fn parse() -> Result<Args, String> {
        let mut raw = std::env::args().skip(1);
        let command = raw.next().ok_or("missing command")?;
        let mut options = HashMap::new();
        let mut flags = Vec::new();
        while let Some(arg) = raw.next() {
            if FLAGS.contains(&arg.as_str()) {
                flags.push(arg);
            } else if arg.starts_with("--") {
                let value = raw.next().ok_or(format!("missing value for {arg}"))?;
                options.insert(arg, value);
            } else {
                return Err(format!("unexpected argument {arg}"));
            }
        }
        Ok(Args {
            command,
            options,
            flags,
        })
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.options.get(key).map(String::as_str)
    }

    pub fn flag(&self, key: &str) -> bool {
        self.flags.iter().any(|f| f == key)
    }

    pub fn number<T: std::str::FromStr>(&self, key: &str) -> Result<Option<T>, String> {
        self.get(key)
            .map(|v| {
                v.parse::<T>()
                    .map_err(|_| format!("invalid number for {key}: {v}"))
            })
            .transpose()
    }
}

/// One `A.B.C.D[/LEN]` item as (address, mask) in host byte order.
pub fn parse_address(item: &str) -> Result<(u32, u32), String> {
    let (ip, len) = match item.split_once('/') {
        Some((ip, len)) => (
            ip,
            len.parse::<u32>()
                .map_err(|_| format!("invalid prefix in {item}"))?,
        ),
        None => (item, IPV4_BITS),
    };
    if len > IPV4_BITS {
        return Err(format!("invalid prefix in {item}"));
    }
    let address: Ipv4Addr = ip
        .parse()
        .map_err(|_| format!("invalid IPv4 address {ip}"))?;
    let mask = u32::MAX.checked_shl(IPV4_BITS - len).unwrap_or(0);
    // u32::from gives the host-order value that FWP_V4_ADDR_AND_MASK expects.
    Ok((u32::from(address) & mask, mask))
}

pub fn parse_protocol(text: Option<&str>) -> Result<Option<u8>, String> {
    match text {
        None => Ok(None),
        Some("tcp") => Ok(Some(PROTOCOL_TCP)),
        Some("udp") => Ok(Some(PROTOCOL_UDP)),
        Some(n) => n
            .parse::<u8>()
            .map(Some)
            .map_err(|_| format!("invalid protocol {n}")),
    }
}

pub fn filter_spec(args: &Args) -> Result<FilterSpec, String> {
    let layer_text = args.get("--layer").ok_or("--layer is required")?;
    let action = match args.get("--action").ok_or("--action is required")? {
        "block" => FWP_ACTION_BLOCK,
        "permit" => FWP_ACTION_PERMIT,
        other => return Err(format!("unknown action {other}")),
    };
    let remote = match args.get("--remote-ip") {
        Some(list) => list
            .split(',')
            .map(parse_address)
            .collect::<Result<Vec<_>, _>>()?,
        None => Vec::new(),
    };
    Ok(FilterSpec {
        name: args.get("--name").ok_or("--name is required")?.to_owned(),
        layer: keys::layer_from_name(layer_text).ok_or(format!("unknown layer {layer_text}"))?,
        action,
        hard: args.flag("--hard"),
        persistent: args.flag("--persistent"),
        weight: args.number::<u64>("--weight")?,
        service: args.get("--service").map(str::to_owned),
        sid: args.get("--sid").map(str::to_owned),
        app: args.get("--app").map(str::to_owned),
        remote,
        remote_port: args.number::<u16>("--remote-port")?,
        protocol: parse_protocol(args.get("--protocol"))?,
    })
}

pub fn event_options(args: &Args) -> Result<EventOptions, String> {
    let delay_ms = args.number::<u64>("--callback-delay-ms")?.unwrap_or(0);
    Ok(EventOptions {
        seconds: args.number("--seconds")?.unwrap_or(DEFAULT_MEASURE_SECONDS),
        keywords: args.number("--keywords")?,
        queue: args.number("--queue")?.unwrap_or(DEFAULT_QUEUE),
        callback_delay: Duration::from_millis(delay_ms),
    })
}

pub fn load_options(args: &Args) -> Result<LoadOptions, String> {
    Ok(LoadOptions {
        target: args.number("--target")?.ok_or("--target is required")?,
        rate: args.number("--rate")?.unwrap_or(DEFAULT_RATE),
        threads: args.number("--threads")?.unwrap_or(1),
        seconds: args.number("--seconds")?.unwrap_or(DEFAULT_MEASURE_SECONDS),
        udp: args.flag("--udp"),
        listen: args.flag("--listen"),
        bulk_mb: args.number("--bulk-mb")?,
    })
}

/// Checks the options of commands that need more than one of them.
fn validate(args: &Args) -> Result<(), String> {
    match args.command.as_str() {
        "add" | "hold" => filter_spec(args).map(drop),
        "events" => event_options(args).map(drop),
        "load" => load_options(args).map(drop),
        _ => Ok(()),
    }
}

/// Parses and validates the arguments, or exits with code 2.
pub fn parse_or_exit() -> Args {
    let args = Args::parse().unwrap_or_else(|message| {
        eprintln!("wfp-lab: {message}");
        std::process::exit(EXIT_INVALID_ARGUMENTS);
    });
    if !COMMANDS.contains(&args.command.as_str()) {
        eprintln!("wfp-lab: unknown command {}", args.command);
        std::process::exit(EXIT_INVALID_ARGUMENTS);
    }
    if let Err(message) = validate(&args) {
        eprintln!("wfp-lab: {message}");
        std::process::exit(EXIT_INVALID_ARGUMENTS);
    }
    args
}
