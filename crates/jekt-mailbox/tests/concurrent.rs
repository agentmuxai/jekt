//! Several readers and writers at once: the inbox and the verifier's shown records stay whole and give one answer each.

use std::sync::{Arc, Barrier};

use jekt_core::envelope::Kind;
use jekt_mailbox::{
    create_agent, create_instance, notice_line, receive, send, verify_prompt, Draft, Home, Mailbox,
    Status,
};

const NOW: i64 = 1_800_000_000;

fn install() -> (tempfile::TempDir, Home) {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::at(dir.path().join("jekt"));
    home.ensure().unwrap();
    let instance = create_instance(&home).unwrap();
    create_agent(&home, &instance, "me", NOW).unwrap();
    create_agent(&home, &instance, "you", NOW).unwrap();
    (dir, home)
}

#[test]
fn one_message_arriving_many_times_at_once_is_stored_once() {
    let (_dir, home) = install();
    let sent = send(&home, "me", &Draft::new("you", Kind::Info, "hello"), NOW).unwrap();
    let text = Arc::new(sent.carriage_text());
    let start = Arc::new(Barrier::new(8));
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let (home, text, start) = (home.clone(), text.clone(), start.clone());
            std::thread::spawn(move || {
                start.wait();
                receive(&home, text.as_bytes(), NOW)
            })
        })
        .collect();
    let results: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    let stored = results.iter().filter(|r| r.is_ok()).count();
    assert_eq!(stored, 1, "exactly one of the copies is delivered");
    for refused in results.iter().filter_map(|r| r.as_ref().err()) {
        assert_eq!(
            *refused,
            jekt_core::Refusal::Replayed,
            "the others are replays"
        );
    }
    assert_eq!(Mailbox::of(&home).list().unwrap().len(), 1);
}

#[test]
fn the_same_notice_in_different_prompts_at_once_is_verified_for_one_prompt_only() {
    let (_dir, home) = install();
    let sent = send(&home, "me", &Draft::new("you", Kind::Info, "hello"), NOW).unwrap();
    receive(&home, sent.carriage_text().as_bytes(), NOW).unwrap();
    let stored = Mailbox::of(&home).list().unwrap().remove(0);
    let line = notice_line(&home, &format!("{}@{}", stored.id, stored.sender))
        .unwrap()
        .line;
    let start = Arc::new(Barrier::new(8));
    let threads: Vec<_> = (0..8)
        .map(|n| {
            let (home, line, start) = (home.clone(), line.clone(), start.clone());
            std::thread::spawn(move || {
                let prompt = format!("prompt number {n}\n{line}");
                start.wait();
                verify_prompt(&home, &prompt).unwrap().notices[0].1
            })
        })
        .collect();
    let answers: Vec<Status> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    let verified = answers.iter().filter(|s| **s == Status::Verified).count();
    let replayed = answers.iter().filter(|s| **s == Status::Replayed).count();
    assert_eq!((verified, replayed), (1, 7), "{answers:?}");
}

#[test]
fn the_same_prompt_at_once_gets_the_same_answer_everywhere() {
    let (_dir, home) = install();
    let sent = send(&home, "me", &Draft::new("you", Kind::Info, "hello"), NOW).unwrap();
    receive(&home, sent.carriage_text().as_bytes(), NOW).unwrap();
    let stored = Mailbox::of(&home).list().unwrap().remove(0);
    let line = notice_line(&home, &format!("{}@{}", stored.id, stored.sender))
        .unwrap()
        .line;
    let prompt = Arc::new(format!("same prompt\n{line}"));
    let start = Arc::new(Barrier::new(8));
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let (home, prompt, start) = (home.clone(), prompt.clone(), start.clone());
            std::thread::spawn(move || {
                start.wait();
                verify_prompt(&home, &prompt).unwrap().notices[0].1
            })
        })
        .collect();
    for t in threads {
        assert_eq!(t.join().unwrap(), Status::Verified);
    }
}
