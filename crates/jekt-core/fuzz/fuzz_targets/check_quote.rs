#![no_main]
//! The quote check never panics, and a quote that is invalid with no key tying the instance to the person is invalid
//! under a key too (the checks of 8.4 step 2 do not depend on the key).

use jekt_core::envelope;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(value) = envelope::parse_wire(data) {
        let tied = jekt_core_fuzz::quote_result(&value, true);
        let untied = jekt_core_fuzz::quote_result(&value, false);
        if untied == "invalid" {
            assert_eq!(
                tied, "invalid",
                "a quote invalid with no key is not invalid under one"
            );
        }
    }
});
