//! Hardening: the parsers and the receiving path are fed hostile and random input and must never panic, never accept
//! what they should refuse, and never leave the inbox in a state a reader trips over.

use jekt_mailbox::{
    create_agent, create_instance, parse_notice, receive, safe_text, verify_prompt, Home, Mailbox,
    Pane,
};

/// A small deterministic generator, so a failure repeats.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn pick<'a>(&mut self, items: &'a [&'a str]) -> &'a str {
        items[(self.next() % items.len() as u64) as usize]
    }
}

const PIECES: &[&str] = &[
    "[",
    "]",
    "JEKT",
    "-NOTICE",
    " id=",
    " from=",
    " kind=",
    " mac=",
    "@",
    "?",
    " ",
    "\n",
    "\r",
    "\t",
    "\u{1b}[31m",
    "\u{ff3b}",
    "\u{0422}",
    "\u{200b}",
    "\u{202e}",
    "\u{e0041}",
    "\u{26a0}",
    "a",
    "Z",
    "9",
    "_",
    "-",
    ".",
    "AAAAAAAAAAAAAAAAAAAAAA",
    "j0123456789abcdef",
    "\u{0}",
    "\u{7f}",
    "é",
    "😀",
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "[JEKT-NOTICE id=j0123456789abcdef from=a@abcdefgh kind=info mac=AAAAAAAAAAAAAAAAAAAAAA]",
];

fn junk(rng: &mut Rng, max: usize) -> String {
    let n = (rng.next() % max as u64) as usize;
    (0..n).map(|_| rng.pick(PIECES)).collect()
}

#[test]
fn the_parsers_never_panic_and_only_the_exact_line_is_a_notice() {
    let mut rng = Rng(0x9e3779b97f4a7c15);
    for _ in 0..20_000 {
        let text = junk(&mut rng, 12);
        if let Some(notice) = parse_notice(&text) {
            // Anything accepted is the exact ASCII form, and a re-made line has the same text before its mac.
            assert!(
                text.is_ascii() && text.starts_with("[JEKT-NOTICE id=") && text.ends_with(']'),
                "{text:?}"
            );
            assert!(text.chars().count() <= 200, "{text:?}");
            assert!(!text.contains(['\n', '\r']), "{text:?}");
            assert!(text.starts_with(&notice.text), "{text:?}");
        }
        let safe = safe_text(&text);
        assert!(
            !safe.contains([
                '\u{1b}',
                '\u{0}',
                '\u{7f}',
                '\u{e0041}',
                '\u{200b}',
                '\u{202e}'
            ]),
            "{safe:?}"
        );
        assert!(!safe.contains('\u{26a0}'), "{safe:?}");
        // The text is idempotent: made safe once, it is safe.
        assert_eq!(safe_text(&safe), safe, "{text:?}");
        let _ = Pane::parse(&text);
    }
}

#[test]
fn receive_and_verify_survive_garbage_and_leave_the_inbox_empty() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::at(dir.path().join("jekt"));
    home.ensure().unwrap();
    let instance = create_instance(&home).unwrap();
    create_agent(&home, &instance, "me", 1_800_000_000).unwrap();
    let mut rng = Rng(0x1234_5678_9abc_def1);
    for round in 0..3_000 {
        let text = junk(&mut rng, 30);
        let wrapped = format!("amx-jekt-v2:{{\"envelope\":{text:?},\"sig\":{text:?}}}");
        for input in [
            text.as_str(),
            wrapped.as_str(),
            "amx-jekt-v2:",
            "{",
            "[]",
            "null",
            "{\"envelope\":{}}",
        ] {
            assert!(
                receive(&home, input.as_bytes(), 1_800_000_000 + round).is_err(),
                "{input:?}"
            );
        }
        let answer = verify_prompt(&home, &text).unwrap();
        // Garbage holds no real notice: whatever is in it is never verified.
        assert!(
            answer
                .notices
                .iter()
                .all(|(_, s)| *s != jekt_mailbox::Status::Verified),
            "{text:?}"
        );
        assert!(answer.context.is_empty());
    }
    assert!(Mailbox::of(&home).list().unwrap().is_empty());
    // And the refusals log holds one line per refusal, none of them broken by the input.
    let log = std::fs::read_to_string(home.root().join("log").join("refusals.log")).unwrap();
    assert!(log.lines().all(|l| !l.is_empty()));
    assert_eq!(log.lines().count(), 3_000 * 7);
}

#[test]
fn the_refusal_log_is_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::at(dir.path().join("jekt"));
    home.ensure().unwrap();
    let instance = create_instance(&home).unwrap();
    create_agent(&home, &instance, "me", 1_800_000_000).unwrap();
    let log = home.root().join("log");
    std::fs::create_dir_all(&log).unwrap();
    std::fs::write(log.join("refusals.log"), vec![b'x'; 1024 * 1024]).unwrap();
    assert!(receive(&home, b"nonsense", 1_800_000_000).is_err());
    let now = std::fs::read_to_string(log.join("refusals.log")).unwrap();
    assert_eq!(now.lines().count(), 1, "{now:?}");
    assert_eq!(
        std::fs::metadata(log.join("refusals.log.1")).unwrap().len(),
        1024 * 1024
    );
}

#[test]
fn a_bad_mac_for_an_id_that_is_not_in_the_inbox_is_forged_not_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::at(dir.path().join("jekt"));
    home.ensure().unwrap();
    let instance = create_instance(&home).unwrap();
    create_agent(&home, &instance, "me", 1_800_000_000).unwrap();
    let line =
        "[JEKT-NOTICE id=jnotinthere0000 from=me@abcdefgh kind=info mac=AAAAAAAAAAAAAAAAAAAAAA]";
    let answer = verify_prompt(&home, line).unwrap();
    assert_eq!(
        answer.notices,
        vec![("jnotinthere0000".to_string(), jekt_mailbox::Status::Forged)]
    );
    assert_eq!(answer.rewritten, "[JEKT-UNVERIFIED id=jnotinthere0000]");
}

/// A message file that is a link, a pipe or too big is an error and never read through, waited for or held in memory.
#[test]
fn a_message_file_that_is_a_link_a_pipe_or_too_big_is_refused() {
    use std::os::unix::fs::symlink;
    use std::sync::mpsc;
    use std::time::Duration;

    let dir = tempfile::tempdir().unwrap();
    let home = Home::at(dir.path().join("jekt"));
    home.ensure().unwrap();
    let mailbox = Mailbox::of(&home);
    let mut keep = Vec::new();
    for (n, id) in ["j00000001", "j00000002", "j00000003"]
        .into_iter()
        .enumerate()
    {
        mailbox
            .deliver(1_800_000_000 + n as i64, id, "abcdef01", b"{}")
            .unwrap();
        keep.push(mailbox.find(id).unwrap().unwrap().path);
    }
    // 1: replaced by a link to a file elsewhere.
    let secret = dir.path().join("elsewhere");
    std::fs::write(&secret, b"not a message").unwrap();
    std::fs::remove_file(&keep[0]).unwrap();
    symlink(&secret, &keep[0]).unwrap();
    assert!(mailbox.bytes("j00000001").is_err());
    // 2: replaced by a pipe: this must return, not wait for a writer.
    std::fs::remove_file(&keep[1]).unwrap();
    let status = std::process::Command::new("mkfifo")
        .arg(&keep[1])
        .status()
        .unwrap();
    assert!(status.success());
    let (tx, rx) = mpsc::channel();
    let reader = mailbox.clone();
    std::thread::spawn(move || tx.send(reader.bytes("j00000002").is_err()).unwrap());
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(10)),
        Ok(true),
        "a pipe in the inbox hangs the reader"
    );
    // 3: bigger than a message can be.
    std::fs::write(&keep[2], vec![b'x'; jekt_mailbox::MAX_MESSAGE_BYTES + 1]).unwrap();
    assert!(matches!(
        mailbox.bytes("j00000003"),
        Err(jekt_mailbox::Error::TooLarge)
    ));
    // The listing still names all three, and nothing was read through the link.
    assert_eq!(mailbox.list().unwrap().len(), 3);
}

#[test]
fn a_secret_file_over_a_megabyte_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("big");
    jekt_mailbox::write_secret(&path, &vec![b'k'; 1024 * 1024 + 1]).unwrap();
    assert!(matches!(
        jekt_mailbox::read_secret(&path),
        Err(jekt_mailbox::Error::TooLarge)
    ));
    jekt_mailbox::write_secret(&path, &vec![b'k'; 1024]).unwrap();
    assert_eq!(jekt_mailbox::read_secret(&path).unwrap().len(), 1024);
}
