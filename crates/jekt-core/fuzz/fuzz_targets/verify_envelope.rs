#![no_main]
//! The envelope check never panics, and a message it accepts has canonical bytes that hash.

use jekt_core::envelope;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(wire) = envelope::parse_wire(data) {
        let result = jekt_core_fuzz::envelope_result(&wire);
        assert_ne!(
            result, "ok-but-unhashable",
            "accepted a message whose envelope has no hash"
        );
    }
});
