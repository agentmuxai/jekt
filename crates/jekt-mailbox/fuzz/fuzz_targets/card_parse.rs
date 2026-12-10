#![no_main]
//! The card parser never panics; a card it accepts writes canonical JSON that parses back to the same card, has a
//! key to seal to, and has a fingerprint of five groups of five.

use jekt_mailbox::Card;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(card) = Card::parse(data) {
        assert_eq!(Card::parse(card.to_json().as_bytes()), Some(card.clone()));
        assert!(card.seal_recipient().is_some());
        let fingerprint = card.fingerprint();
        let groups: Vec<&str> = fingerprint.split('-').collect();
        assert_eq!(groups.len(), 5);
        assert!(groups
            .iter()
            .all(|g| g.len() == 5 && g.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))));
    }
});
