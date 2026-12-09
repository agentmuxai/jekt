#![no_main]
//! The receipt check never panics.

use jekt_core::envelope;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(wire) = envelope::parse_wire(data) {
        let _ = jekt_core_fuzz::receipt_result(&wire);
    }
});
