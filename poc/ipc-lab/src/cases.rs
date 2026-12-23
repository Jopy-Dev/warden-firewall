// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Messages that are no valid requests, with the answer of the parser that each one must get.

use serde_json::json;

use crate::protocol::{message, Command, MAX_MESSAGE};

const MALFORMED: &str = "refused:malformed";
const INVALID: &str = "refused:invalid_value";
const TOO_LARGE: &str = "refused:too_large";
const NOT_UTF8: [u8; 4] = [0xFF, 0xFE, 0x80, 0xC0];
/// Deeper than any parser should follow, and still shorter than the limit of a message.
const DEPTH: usize = 10_000;
const ONE_MEGABYTE: usize = 1 << 20;

pub struct BadMessage {
    pub case: &'static str,
    pub content: Vec<u8>,
    pub expected: &'static str,
}

fn case(case: &'static str, content: Vec<u8>, expected: &'static str) -> BadMessage {
    BadMessage {
        case,
        content,
        expected,
    }
}

fn command(json: &str) -> Vec<u8> {
    format!(r#"{{"version":1,"id":1,"command":{json}}}"#).into_bytes()
}

fn program(path: &str) -> Vec<u8> {
    command(&format!(
        r#"{{"set_access":{{"target":{{"program":{{"path":{}}}}},"access":"allow"}}}}"#,
        json!(path)
    ))
}

/// Not even JSON of the right shape.
fn broken(good: &[u8]) -> Vec<BadMessage> {
    [
        ("empty", Vec::new()),
        ("zero_bytes", vec![0; good.len()]),
        ("not_utf8", NOT_UTF8.to_vec()),
        ("truncated", good[..good.len() / 2].to_vec()),
        ("null", b"null".to_vec()),
        ("array", b"[1,2,3]".to_vec()),
        ("deep_nesting", vec![b'['; DEPTH]),
        ("deep_command", command(&"{\"a\":".repeat(DEPTH))),
        ("two_requests", [good, good].concat()),
    ]
    .into_iter()
    .map(|(name, content)| case(name, content, MALFORMED))
    .collect()
}

/// JSON with a command or a field that does not exist, or of the wrong type.
fn wrong_fields(good: &[u8]) -> Vec<BadMessage> {
    let text = String::from_utf8_lossy(good);
    let insert = |field: &str| text.replacen('{', field, 1).into_bytes();
    [
        ("unknown_command", command(r#"{"format_disk":{}}"#)),
        (
            "two_commands",
            command(r#"{"status":{},"reset_presets":{}}"#),
        ),
        ("missing_field", command(r#"{"delete_rule":{}}"#)),
        ("claims_rights", insert(r#"{"elevated":true,"#)),
        ("extra_argument", command(r#"{"status":{"as":"admin"}}"#)),
        ("repeated_field", insert(r#"{"id":2,"#)),
        ("wrong_type", command(r#"{"delete_rule":{"rule":"1"}}"#)),
        ("negative_number", command(r#"{"delete_rule":{"rule":-1}}"#)),
        ("huge_number", command(r#"{"delete_rule":{"rule":1e999}}"#)),
        (
            "overflow",
            command(r#"{"delete_rule":{"rule":4294967296}}"#),
        ),
    ]
    .into_iter()
    .map(|(name, content)| case(name, content, MALFORMED))
    .collect()
}

/// Requests in the right form with a value that is not allowed.
fn wrong_values() -> Vec<BadMessage> {
    [
        (
            "too_many_events",
            command(r#"{"recent_events":{"count":1001}}"#),
        ),
        (
            "long_pause",
            command(r#"{"set_mode":{"mode":"pause","minutes":1441}}"#),
        ),
        (
            "timed_disable",
            command(r#"{"set_mode":{"mode":"disable","minutes":5}}"#),
        ),
        (
            "control_character",
            command(r#"{"save_profile":{"profile":1,"name":"a\u0000b"}}"#),
        ),
        ("network_path", program(r"\\server\share\app.exe")),
        ("device_path", program(r"\\?\C:\app.exe")),
        ("relative_path", program(r"C:\a\..\b.exe")),
    ]
    .into_iter()
    .map(|(name, content)| case(name, content, INVALID))
    .collect()
}

/// Messages around the limit of the length. The hidden one is a valid request behind so many spaces
/// that an engine that goes on reading after the limit would find and execute it.
fn wrong_lengths(good: &[u8]) -> Vec<BadMessage> {
    let padded = |length: usize| {
        let mut content = good.to_vec();
        content.resize(length, b' ');
        content
    };
    let mut hidden = vec![b' '; MAX_MESSAGE];
    hidden.extend_from_slice(good);
    vec![
        case("one_byte_too_long", padded(MAX_MESSAGE + 1), TOO_LARGE),
        case("hidden_command", hidden, TOO_LARGE),
        case("one_megabyte", padded(ONE_MEGABYTE), TOO_LARGE),
        case("exactly_at_limit", padded(MAX_MESSAGE), "ok"),
    ]
}

/// All cases, built from a valid command where they need one.
pub fn bad_messages(valid: &Command) -> Vec<BadMessage> {
    let good = message(1, valid);
    let other_version = String::from_utf8_lossy(&good)
        .replacen(r#""version":1"#, r#""version":2"#, 1)
        .into_bytes();
    let version = case("other_version", other_version, "refused:wrong_version");
    [
        broken(&good),
        wrong_fields(&good),
        vec![version],
        wrong_values(),
        wrong_lengths(&good),
    ]
    .into_iter()
    .flatten()
    .collect()
}
