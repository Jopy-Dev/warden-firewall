// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

use std::time::{Duration, Instant};

use serde_json::json;

use crate::account::command_line;
use crate::caller::{Caller, HIGH_INTEGRITY};
use crate::cases::bad_messages;
use crate::channel::Layers;
use crate::engine::Seats;
use crate::load::Random;
use crate::pace::Pace;
use crate::pipe::{connect, Listener, Received};
use crate::protocol::{changes, message, parse, questions, Command, Refusal, MAX_MESSAGE};

const LIMIT: Duration = Duration::from_secs(2);

fn admin() -> Caller {
    Caller {
        user: "S-1-5-21-1-2-3-1001".into(),
        administrator: true,
        elevated: true,
        elevation_type: 2,
        integrity: HIGH_INTEGRITY,
        network: false,
        app_container: false,
    }
}

#[test]
fn every_command_has_a_sample_that_parses() {
    let unknown = json!({ "version": 1, "id": 1, "command": { "?": {} } }).to_string();
    let error = serde_json::from_str::<crate::protocol::Request>(&unknown).unwrap_err();
    // serde lists all commands it knows, so a new one without a sample fails here.
    let known: Vec<String> = error
        .to_string()
        .split('`')
        .skip(3)
        .step_by(2)
        .map(str::to_owned)
        .collect();
    let samples: Vec<Command> = questions().into_iter().chain(changes()).collect();
    let names: Vec<String> = samples.iter().map(Command::name).collect();
    assert_eq!(names, known);
    for sample in &samples {
        assert_eq!(parse(&message(5, sample)).unwrap().command, *sample);
    }
}

#[test]
fn only_questions_are_no_changes() {
    assert!(questions().iter().all(|command| !command.is_change()));
    assert!(changes().iter().all(Command::is_change));
}

#[test]
fn bad_messages_get_the_expected_refusal() {
    for sample in [Command::Status {}, Command::ResetPresets {}] {
        for bad in bad_messages(&sample) {
            let result = if bad.content.len() > MAX_MESSAGE {
                Err(Refusal::TooLarge)
            } else {
                parse(&bad.content)
            };
            let text = match result {
                Ok(_) => "ok".into(),
                Err(refusal) => format!("refused:{}", json!(refusal).as_str().unwrap()),
            };
            assert_eq!(text, bad.expected, "{}", bad.case);
        }
    }
}

#[test]
fn damaged_messages_never_panic() {
    let samples: Vec<Vec<u8>> = changes().iter().map(|sample| message(1, sample)).collect();
    let mut random = Random::new(1);
    for round in 0..50_000 {
        let mut content = samples[round % samples.len()].clone();
        random.damage(&mut content);
        assert!(content.len() <= MAX_MESSAGE);
        let _ = parse(&content);
    }
}

#[test]
fn only_an_elevated_local_administrator_may_change() {
    assert_eq!(admin().may_change(), Ok(()));
    let cases = [
        (
            Caller {
                network: true,
                ..admin()
            },
            Refusal::Remote,
        ),
        (
            Caller {
                app_container: true,
                ..admin()
            },
            Refusal::AppContainer,
        ),
        (
            Caller {
                administrator: false,
                ..admin()
            },
            Refusal::NotAdministrator,
        ),
        (
            Caller {
                elevated: false,
                ..admin()
            },
            Refusal::NotElevated,
        ),
        (
            Caller {
                integrity: HIGH_INTEGRITY - 1,
                ..admin()
            },
            Refusal::LowIntegrity,
        ),
    ];
    for (caller, refusal) in cases {
        assert_eq!(caller.may_change(), Err(refusal));
    }
}

#[test]
fn an_account_gets_three_connections() {
    let seats = Seats::default();
    let taken: Vec<_> = (0..3).map(|_| seats.take("a".into())).collect();
    assert!(taken.iter().all(Option::is_some));
    assert!(seats.take("a".into()).is_none());
    assert!(seats.take("b".into()).is_some());
    drop(taken);
    assert!(seats.take("a".into()).is_some());
}

#[test]
fn a_fast_connection_waits_for_the_next_second() {
    let start = Instant::now();
    let mut pace = Pace::new(2, start);
    let at = |milliseconds| start + Duration::from_millis(milliseconds);
    assert_eq!(pace.delay(at(0)), Duration::ZERO);
    assert_eq!(pace.delay(at(100)), Duration::ZERO);
    assert_eq!(pace.delay(at(200)), Duration::from_millis(800));
    assert_eq!(pace.delay(at(1000)), Duration::ZERO);
    let mut unlimited = Pace::new(0, start);
    assert!((0..100).all(|_| unlimited.delay(start).is_zero()));
}

#[test]
fn layers_can_be_combined() {
    let parsed: Layers = "caller-check".parse().unwrap();
    assert!(parsed.caller_check && !parsed.access_list && !parsed.reject_remote);
    assert!("some".parse::<Layers>().is_err());
}

#[test]
fn command_lines_quote_spaces() {
    let line = command_line(
        std::path::Path::new(r"C:\My Lab\a.exe"),
        &["add".into(), "a b".into()],
    );
    assert_eq!(line, r#""C:\My Lab\a.exe" add "a b""#);
}

/// A pipe that only this user can reach, and only from this computer.
fn local_pipe(name: &str) -> Listener<'_> {
    Listener {
        name,
        sddl: Some("D:P(A;;GA;;;OW)"),
        reject_remote: true,
        max_instances: 1,
    }
}

#[test]
fn a_pipe_carries_messages_with_limits() {
    let name = format!("warden-lab-test-{}", std::process::id());
    let server = local_pipe(&name).create(true).unwrap();
    assert!(local_pipe(&name).create(true).is_err());
    let client = connect(".", &name, 0, LIMIT).unwrap();
    server.accept(Some(LIMIT)).unwrap();
    assert_eq!(server.client_process(), std::process::id());
    assert!(!client.belongs_to_system().unwrap());

    let mut buffer = [0u8; 8];
    let nothing = server.read(&mut buffer, Duration::from_millis(20));
    assert!(nothing.is_err());
    client.write(b"12345678", LIMIT).unwrap();
    assert!(matches!(
        server.read(&mut buffer, LIMIT),
        Ok(Received::Message(8))
    ));
    client.write(b"123456789", LIMIT).unwrap();
    assert!(matches!(
        server.read(&mut buffer, LIMIT),
        Ok(Received::TooLarge)
    ));
    assert!(matches!(
        server.read(&mut buffer, LIMIT),
        Ok(Received::Message(1))
    ));
    client.write(b"", LIMIT).unwrap();
    assert!(matches!(
        server.read(&mut buffer, LIMIT),
        Ok(Received::Message(0))
    ));

    let caller = Caller::of_client(server.raw());
    assert!(caller.is_err(), "the anonymous level must hide the caller");
    server.disconnect();
    assert!(client.read(&mut buffer, LIMIT).is_err());
}

#[test]
fn the_engine_sees_the_same_caller_as_the_client() {
    let name = format!("warden-lab-caller-{}", std::process::id());
    let server = local_pipe(&name).create(true).unwrap();
    let quality = windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;
    let client = connect(".", &name, quality, LIMIT).unwrap();
    server.accept(Some(LIMIT)).unwrap();
    client.write(b"x", LIMIT).unwrap();
    let mut buffer = [0u8; 8];
    assert!(server.read(&mut buffer, LIMIT).is_ok());
    assert_eq!(Caller::of_client(server.raw()), Caller::of_self());
}
