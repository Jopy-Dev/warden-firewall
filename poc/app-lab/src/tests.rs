// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

use std::path::Path;
use std::time::Duration;

use crate::container::command_line;
use crate::{identity, parse, Command, Plan};

fn words(line: &str) -> Vec<String> {
    line.split(' ').map(str::to_owned).collect()
}

#[test]
fn commands_are_read() {
    let plan = Plan {
        target: "127.0.0.1:443".parse().expect("an address"),
        time: Duration::from_secs(20),
        interval: Duration::from_millis(500),
        log: None,
    };
    let probe = parse(&words("probe --target 127.0.0.1:443 --seconds 20"));
    assert_eq!(probe, Some(Command::Probe(plan.clone())));
    let contain = parse(&words(
        "contain --name Warden.Poc --target 127.0.0.1:443 --seconds 20",
    ));
    let name = String::from("Warden.Poc");
    assert_eq!(contain, Some(Command::Contain { name, plan }));
}

#[test]
fn wrong_commands_are_refused() {
    for line in [
        "probe --target 127.0.0.1 --seconds 20",
        "probe --target example.com:443 --seconds 20",
        "probe --target 127.0.0.1:443 --seconds 0",
        "probe --target 127.0.0.1:443 --seconds 301",
        "contain --target 127.0.0.1:443 --seconds 20",
        "clean --name ..\\other",
        "clean",
        "other",
        "",
    ] {
        assert_eq!(parse(&words(line)), None, "{line}");
    }
}

#[test]
fn the_copy_in_the_container_gets_the_same_plan() {
    let Some(Command::Probe(plan)) = parse(&words(
        "probe --target 192.0.2.1:443 --seconds 20 --interval-ms 250",
    )) else {
        panic!("a valid command");
    };
    let line = command_line(Path::new("C:\\a folder\\app-lab.exe"), &plan);
    let arguments = line
        .strip_prefix("\"C:\\a folder\\app-lab.exe\" ")
        .expect("the quoted program first");
    assert_eq!(parse(&words(arguments)), Some(Command::Probe(plan)));
}

#[test]
fn a_test_runs_outside_every_container() {
    let identity = identity::describe().expect("the token of this process");
    assert_eq!(identity["app_container"], false);
    assert!(identity["container_sid"].is_null());
}
