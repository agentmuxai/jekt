#![no_main]
//! `verify_prompt` never panics on any prompt; its answer keeps the prompt's line count, lists a status for every
//! notice, and has a context only when a notice is verified.

use jekt_mailbox::{parse_notice, verify_prompt, Status};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let prompt = String::from_utf8_lossy(data);
    let home = jekt_mailbox_fuzz::home();
    let Ok(answer) = verify_prompt(home, &prompt) else {
        return;
    };
    let notice_lines = prompt.split('\n').filter(|l| parse_notice(l).is_some()).count();
    assert_eq!(answer.notices.len(), notice_lines);
    assert_eq!(answer.rewritten.split('\n').count(), prompt.split('\n').count());
    let every = answer.notices.iter().all(|(_, s)| *s == Status::Verified);
    let any = answer.notices.iter().any(|(_, s)| *s == Status::Verified);
    assert!(any || answer.context.is_empty());
    assert_eq!(answer.verdict == "none", notice_lines == 0);
    assert_eq!(answer.verdict == "verified", notice_lines > 0 && every);
});
