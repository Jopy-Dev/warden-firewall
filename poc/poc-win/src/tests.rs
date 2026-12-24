// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

use super::{byte_len, decode_wide, from_wide, public_sid, service_sid, utc_timestamp, wide};

#[test]
fn wide_round_trip() {
    let text = "NT SERVICE\\BFE";
    let encoded = wide(text);
    assert_eq!(encoded.last(), Some(&0));
    // SAFETY: `encoded` is NUL-terminated and alive for the call.
    assert_eq!(unsafe { from_wide(encoded.as_ptr()) }, text);
    // SAFETY: a null pointer is explicitly allowed.
    assert_eq!(unsafe { from_wide(std::ptr::null()) }, "");
}

#[test]
fn byte_len_counts_bytes() {
    assert_eq!(byte_len(&[0u16; 3]), 6);
    assert_eq!(byte_len(&[0u64; 2]), 16);
}

#[test]
fn timestamp_shape() {
    let ts = utc_timestamp();
    assert_eq!(ts.len(), "2026-12-22T00:00:00.000Z".len());
    assert!(ts.ends_with('Z'));
    assert_eq!(&ts[10..11], "T");
}

#[test]
fn service_sid_of_known_service() {
    // Service SIDs are derived from the name, so this holds on every Windows installation.
    let sid = service_sid("BFE").expect("BFE has a service SID");
    assert!(sid.starts_with("S-1-5-80-"));
}

#[test]
fn accounts_of_persons_are_hidden() {
    for personal in ["S-1-5-21-1-2-3-1001", "S-1-12-1-1-2-3-4"] {
        assert!(!public_sid(personal).contains("S-1"), "{personal}");
    }
    for public in [
        "S-1-5-18",
        "S-1-5-80-1-2-3-4-5",
        "S-1-15-2-1",
        "S-1-5-5-0-99",
    ] {
        assert_eq!(public_sid(public), public);
    }
}

#[test]
fn decoding_stops_at_the_terminator() {
    let bytes: Vec<u8> = "\\device\\a.exe\0junk"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert_eq!(decode_wide(&bytes), "\\device\\a.exe");
    assert_eq!(decode_wide(&[]), "");
}
