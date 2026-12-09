#![no_main]
//! The notice parser never panics, and a line it accepts is exactly the strict form: ASCII, within the bound, made of
//! its own text, ` mac=`, the MAC in base64url and `]`.

use jekt_core::keys::b64url;
use jekt_mailbox::{parse_notice, MAX_NOTICE_CHARS, NOTICE_LABEL};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let line = String::from_utf8_lossy(data);
    if let Some(notice) = parse_notice(&line) {
        assert!(line.is_ascii() && line.chars().count() <= MAX_NOTICE_CHARS);
        assert!(notice.text.starts_with(NOTICE_LABEL));
        assert_eq!(line, format!("{} mac={}]", notice.text, b64url(&notice.mac)));
        assert!(!notice.id.is_empty() && !notice.kind.is_empty() && notice.from.contains('@'));
    }
});
