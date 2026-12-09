#![no_main]
//! `receive` never panics on any bytes, and a message it stores is refused as replayed when it arrives again.

use std::sync::atomic::{AtomicU64, Ordering};

use jekt_core::Refusal;
use jekt_mailbox::receive;
use libfuzzer_sys::fuzz_target;

static RUNS: AtomicU64 = AtomicU64::new(0);

fuzz_target!(|data: &[u8]| {
    let home = jekt_mailbox_fuzz::home();
    if RUNS.fetch_add(1, Ordering::Relaxed) % 500 == 499 {
        jekt_mailbox_fuzz::clear_inbox(home);
    }
    if receive(home, data, jekt_mailbox_fuzz::NOW).is_ok() {
        assert_eq!(
            receive(home, data, jekt_mailbox_fuzz::NOW).err(),
            Some(Refusal::Replayed)
        );
    }
});
