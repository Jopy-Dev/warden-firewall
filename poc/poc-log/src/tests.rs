// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

use super::{error_name, error_value, redact};

/// (code, expected name) pairs covering the WFP table, the Win32 table, and an unknown code.
const CASES: &[(u32, &str)] = &[
    (0x8032_0009, "FWP_E_ALREADY_EXISTS"),
    (0x8032_0003, "FWP_E_FILTER_NOT_FOUND"),
    (10_013, "WSAEACCES"),
    (5, "ERROR_ACCESS_DENIED"),
    (0xDEAD, "UNKNOWN"),
];

#[test]
fn error_names() {
    for (code, expected) in CASES {
        assert_eq!(error_name(*code), *expected, "code {code:#x}");
    }
}

#[test]
fn error_value_fields() {
    let value = error_value(5);
    assert_eq!(value["code"], 5);
    assert_eq!(value["hex"], "0x00000005");
    assert_eq!(value["name"], "ERROR_ACCESS_DENIED");
}

#[test]
fn redact_leaves_other_text() {
    assert_eq!(redact("C:\\poc\\out"), "C:\\poc\\out");
}
