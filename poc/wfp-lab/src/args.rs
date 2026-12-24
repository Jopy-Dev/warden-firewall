// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Command-line arguments: parsing, validation, and the options of each command.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT,
};

use crate::address::parse_subnet;
use crate::events::EventOptions;
use crate::exchange::Drill;
use crate::filter::FilterSpec;
use crate::keys;
use crate::load::LoadOptions;
use crate::policy::Policy;
use crate::renew::RenewOptions;
use crate::serve::ServeOptions;
use crate::watch::{parse_cells, WatchOptions};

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
    "serve",
    "watch",
    "sessions",
    "crash",
    "lock",
    "others",
    "products",
    "conditions",
    "renew",
];
const FLAGS: &[&str] = &[
    "--persistent",
    "--boot-time",
    "--hard",
    "--udp",
    "--listen",
    "--own",
];
pub const DEFAULT_MEASURE_SECONDS: u64 = 5;
const DEFAULT_QUEUE: usize = 4096;
const DEFAULT_RATE: u32 = 1000;
const DEFAULT_INTERVAL_US: u64 = 4000;
const DEFAULT_RENEW_FILTERS: u16 = 2000;
const DEFAULT_RENEW_ROUNDS: u32 = 10;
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

/// One filter for each layer of a list such as `connect4,connect6`. With more than one, the name of
/// each ends with its layer.
pub fn filter_specs(args: &Args) -> Result<Vec<FilterSpec>, String> {
    let layers = args.get("--layer").ok_or("--layer is required")?;
    let name = args.get("--name").ok_or("--name is required")?;
    if !layers.contains(',') {
        return Ok(vec![filter_spec(args, layers, name)?]);
    }
    layers
        .split(',')
        .map(|layer| filter_spec(args, layer, &format!("{name}-{layer}")))
        .collect()
}

fn filter_spec(args: &Args, layer_text: &str, name: &str) -> Result<FilterSpec, String> {
    let action = match args.get("--action").ok_or("--action is required")? {
        "block" => FWP_ACTION_BLOCK,
        "permit" => FWP_ACTION_PERMIT,
        other => return Err(format!("unknown action {other}")),
    };
    let remote = match args.get("--remote-ip") {
        Some(list) => list
            .split(',')
            .map(parse_subnet)
            .collect::<Result<Vec<_>, _>>()?,
        None => Vec::new(),
    };
    let layer = keys::layer_from_name(layer_text).ok_or(format!("unknown layer {layer_text}"))?;
    if args.flag("--persistent") && args.flag("--boot-time") {
        return Err(String::from(
            "a filter is persistent or boot-time; for both add two filters",
        ));
    }
    Ok(FilterSpec {
        hard: args.flag("--hard"),
        persistent: args.flag("--persistent"),
        boot_time: args.flag("--boot-time"),
        weight: args.number::<u64>("--weight")?,
        service: args.get("--service").map(str::to_owned),
        sid: args.get("--sid").map(str::to_owned),
        app: args.get("--app").map(str::to_owned),
        package: args.get("--package").map(str::to_owned),
        remote,
        remote_port: args.number::<u16>("--remote-port")?,
        local_port: args.number::<u16>("--local-port")?,
        protocol: parse_protocol(args.get("--protocol"))?,
        ..FilterSpec::base(name.to_owned(), layer, action)
    })
}

pub fn event_options(args: &Args) -> Result<EventOptions, String> {
    let delay_ms = args.number::<u64>("--callback-delay-ms")?.unwrap_or(0);
    Ok(EventOptions {
        seconds: args.number("--seconds")?.unwrap_or(DEFAULT_MEASURE_SECONDS),
        keywords: args.number("--keywords")?,
        queue: args.number("--queue")?.unwrap_or(DEFAULT_QUEUE),
        callback_delay: Duration::from_millis(delay_ms),
        own: args.flag("--own"),
        program: args.get("--program").map(str::to_owned),
    })
}

pub fn renew_options(args: &Args) -> Result<RenewOptions, String> {
    let filters = args.number("--filters")?.unwrap_or(DEFAULT_RENEW_FILTERS);
    let rounds = args.number("--rounds")?.unwrap_or(DEFAULT_RENEW_ROUNDS);
    if filters == 0 || filters > RenewOptions::MOST {
        return Err(format!("--filters must be 1 to {}", RenewOptions::MOST));
    }
    Ok(RenewOptions {
        filters,
        rounds,
        persistent: args.flag("--persistent"),
    })
}

/// The layer whose conditions are asked for; the outbound one when none is named.
pub fn layer(args: &Args) -> Result<windows_sys::core::GUID, String> {
    let name = args.get("--layer").unwrap_or("connect4");
    keys::layer_from_name(name).ok_or(format!("unknown layer {name}"))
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

fn read_file(args: &Args, option: &str) -> Result<String, String> {
    let path = args.get(option).ok_or(format!("{option} is required"))?;
    std::fs::read_to_string(path).map_err(|error| format!("{option}: {error}"))
}

pub fn serve_options(args: &Args) -> Result<ServeOptions, String> {
    let mut drill = Drill::default();
    for word in args.get("--arm").unwrap_or_default().split_whitespace() {
        drill.arm(word)?;
    }
    Ok(ServeOptions {
        policy: Policy::parse(&read_file(args, "--policy")?)?,
        state_path: PathBuf::from(args.get("--state").ok_or("--state is required")?),
        drill,
    })
}

pub fn watch_options(args: &Args) -> Result<WatchOptions, String> {
    let interval_us = args.number("--interval-us")?.unwrap_or(DEFAULT_INTERVAL_US);
    Ok(WatchOptions {
        cells: parse_cells(&read_file(args, "--cells")?)?,
        interval: Duration::from_micros(interval_us),
    })
}

/// Checks the options of commands that need more than one of them.
fn validate(args: &Args) -> Result<(), String> {
    match args.command.as_str() {
        "add" => filter_specs(args).map(drop),
        "hold" => {
            args.number::<u32>("--owner-pid")?;
            filter_specs(args).map(drop)
        }
        "conditions" => layer(args).map(drop),
        "renew" => renew_options(args).map(drop),
        "events" => event_options(args).map(drop),
        "load" => load_options(args).map(drop),
        "serve" => serve_options(args).map(drop),
        "watch" => watch_options(args).map(drop),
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
