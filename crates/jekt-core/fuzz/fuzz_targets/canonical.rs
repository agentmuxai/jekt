#![no_main]
//! Canonical bytes are stable: whatever parses and canonicalises, its canonical bytes parse back to the same value and
//! canonicalise to the same bytes.

use jekt_core::{canonical, envelope};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(value) = envelope::parse_wire(data) else {
        return;
    };
    let Ok(first) = canonical::canonicalize(&value) else {
        return;
    };
    let again = envelope::parse_wire(&first).expect("canonical bytes must parse");
    assert_eq!(value, again, "canonical bytes parse to a different value");
    let second = canonical::canonicalize(&again).expect("canonical bytes must canonicalise");
    assert_eq!(first, second, "canonical bytes are not stable");
});
