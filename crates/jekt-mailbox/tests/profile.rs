//! The mailbox profile: the tree and its modes, secret files, and the inbox's atomic delivery.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use jekt_mailbox::{read_secret, write_secret, Error, Home, Mailbox};

fn made_home() -> (tempfile::TempDir, Home) {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::at(dir.path().join("jekt"));
    home.ensure().unwrap();
    (dir, home)
}

fn mode(path: &std::path::Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn the_tree_is_made_with_mode_0700_all_the_way_down() {
    let (_guard, home) = made_home();
    for dir in [
        home.root().to_path_buf(),
        home.identity_dir(),
        home.agents_dir(),
        home.peers_dir(),
        home.targets_dir(),
        home.inbox_dir(),
        home.inbox_dir().join("tmp"),
        home.inbox_dir().join("new"),
        home.inbox_dir().join("cur"),
        home.outbox_dir(),
        home.receipts_dir(),
    ] {
        assert_eq!(mode(&dir), 0o700, "{}", dir.display());
    }
}

#[test]
fn ensure_twice_changes_nothing_and_a_loosened_directory_is_refused_not_repaired() {
    let (_guard, home) = made_home();
    home.ensure().unwrap();
    let peers = home.peers_dir();
    fs::set_permissions(&peers, fs::Permissions::from_mode(0o750)).unwrap();
    match home.ensure() {
        Err(Error::InsecureMode { path, mode }) => {
            assert_eq!(path, peers);
            assert_eq!(mode & 0o777, 0o750);
        }
        other => panic!("expected InsecureMode, got {other:?}"),
    }
    assert_eq!(mode(&peers), 0o750, "the mode is left as the person set it");
}

#[test]
fn a_secret_is_written_0600_and_read_back() {
    let (_guard, home) = made_home();
    let path = home.identity_dir().join("instance.key");
    write_secret(&path, b"seed-bytes").unwrap();
    assert_eq!(mode(&path), 0o600);
    assert_eq!(read_secret(&path).unwrap(), b"seed-bytes");
    write_secret(&path, b"newer").unwrap();
    assert_eq!(
        read_secret(&path).unwrap(),
        b"newer",
        "a rewrite replaces it"
    );
    let leftovers: Vec<_> = fs::read_dir(home.identity_dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "no temp file is left: {leftovers:?}");
}

#[test]
fn a_secret_open_to_others_is_refused_and_a_symlink_is_not_followed() {
    let (_guard, home) = made_home();
    let path = home.identity_dir().join("instance.key");
    write_secret(&path, b"seed").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        read_secret(&path),
        Err(Error::InsecureMode { .. })
    ));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(
        matches!(read_secret(&path), Err(Error::InsecureMode { .. })),
        "group read is refused too"
    );

    let link = home.identity_dir().join("link.key");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(
        read_secret(&link).is_err(),
        "a link to a secret is not a secret file"
    );
}

#[test]
fn a_delivered_message_is_in_new_whole_and_nothing_is_left_in_tmp() {
    let (_guard, home) = made_home();
    let inbox = Mailbox::of(&home);
    let stored = inbox
        .deliver(
            1_790_000_000,
            "msg-0001.a",
            "abcd1234",
            b"{\"envelope\":{}}",
        )
        .unwrap();
    assert_eq!(
        stored.path,
        home.inbox_dir()
            .join("new")
            .join("1790000000-msg-0001.a@abcd1234.json")
    );
    assert_eq!(mode(&stored.path), 0o600);
    assert_eq!(inbox.bytes("msg-0001.a").unwrap(), b"{\"envelope\":{}}");
    assert_eq!(
        fs::read_dir(home.inbox_dir().join("tmp")).unwrap().count(),
        0
    );
}

#[test]
fn a_repeated_id_is_a_duplicate_in_new_and_after_it_is_read() {
    let (_guard, home) = made_home();
    let inbox = Mailbox::of(&home);
    inbox
        .deliver(10, "dup-message-1", "abcd1234", b"first")
        .unwrap();
    assert!(matches!(
        inbox.deliver(11, "dup-message-1", "abcd1234", b"second"),
        Err(Error::Duplicate)
    ));
    inbox.mark_read("dup-message-1").unwrap();
    assert!(
        matches!(
            inbox.deliver(12, "dup-message-1", "abcd1234", b"third"),
            Err(Error::Duplicate)
        ),
        "also once it is in cur"
    );
    assert_eq!(
        inbox.bytes("dup-message-1").unwrap(),
        b"first",
        "the first copy is the one kept"
    );
}

#[test]
fn reading_moves_a_message_from_new_to_cur_and_listing_is_oldest_first() {
    let (_guard, home) = made_home();
    let inbox = Mailbox::of(&home);
    inbox
        .deliver(30, "third-message", "abcd1234", b"c")
        .unwrap();
    inbox
        .deliver(10, "first-message", "abcd1234", b"a")
        .unwrap();
    inbox
        .deliver(20, "second-message", "abcd1234", b"b")
        .unwrap();
    inbox.mark_read("second-message").unwrap();
    inbox.mark_read("second-message").unwrap();
    let listed = inbox.list().unwrap();
    let order: Vec<(&str, bool)> = listed.iter().map(|s| (s.id.as_str(), s.read)).collect();
    assert_eq!(
        order,
        [
            ("first-message", false),
            ("second-message", true),
            ("third-message", false)
        ]
    );
    assert!(matches!(
        inbox.mark_read("absent-message"),
        Err(Error::NotFound)
    ));
    assert_eq!(inbox.find("absent-message").unwrap(), None);
}

#[test]
fn an_id_that_could_name_another_path_is_refused_before_any_file_is_made() {
    let (_guard, home) = made_home();
    let inbox = Mailbox::of(&home);
    for bad in [
        "../../etc/passwd",
        "a/b/c/d/e/f/g/h",
        "short",
        "........",
        "has space here",
        "nul\0byte-id",
        &"x".repeat(65),
    ] {
        assert!(
            matches!(inbox.deliver(1, bad, "abcd1234", b"x"), Err(Error::BadId)),
            "{bad:?}"
        );
        assert!(matches!(inbox.find(bad), Err(Error::BadId)), "{bad:?}");
    }
    assert_eq!(
        fs::read_dir(home.inbox_dir().join("new")).unwrap().count(),
        0
    );
}

#[test]
fn a_message_over_the_bound_is_refused() {
    let (_guard, home) = made_home();
    let inbox = Mailbox::of(&home);
    let big = vec![b'x'; jekt_mailbox::MAX_MESSAGE_BYTES + 1];
    assert!(matches!(
        inbox.deliver(1, "big-message-1", "abcd1234", &big),
        Err(Error::TooLarge)
    ));
    let edge = vec![b'x'; jekt_mailbox::MAX_MESSAGE_BYTES];
    inbox
        .deliver(1, "edge-message-1", "abcd1234", &edge)
        .unwrap();
}

#[test]
fn many_writers_of_one_id_give_exactly_one_winner() {
    let (_guard, home) = made_home();
    let inbox = Arc::new(Mailbox::of(&home));
    let handles: Vec<_> = (0..16)
        .map(|n| {
            let inbox = Arc::clone(&inbox);
            std::thread::spawn(move || {
                inbox.deliver(
                    100 + n,
                    "race-message-1",
                    "abcd1234",
                    format!("copy {n}").as_bytes(),
                )
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let won = results.iter().filter(|r| r.is_ok()).count();
    let dups = results
        .iter()
        .filter(|r| matches!(r, Err(Error::Duplicate)))
        .count();
    assert_eq!((won, dups), (1, 15), "{results:?}");
    assert_eq!(inbox.list().unwrap().len(), 1);
    assert_eq!(
        fs::read_dir(home.inbox_dir().join("tmp")).unwrap().count(),
        0
    );
}

#[test]
fn a_stray_file_in_the_inbox_is_not_a_message() {
    let (_guard, home) = made_home();
    let inbox = Mailbox::of(&home);
    fs::write(home.inbox_dir().join("new").join("notes.txt"), "x").unwrap();
    fs::write(home.inbox_dir().join("new").join("abc-short.json"), "x").unwrap();
    assert!(inbox.list().unwrap().is_empty());
}

#[test]
fn a_time_before_1970_is_refused_and_leaves_no_file_that_cannot_be_found() {
    let (_guard, home) = made_home();
    let inbox = Mailbox::of(&home);
    assert!(matches!(
        inbox.deliver(-5, "early-message", "abcd1234", b"x"),
        Err(Error::BadTime)
    ));
    assert_eq!(
        fs::read_dir(home.inbox_dir().join("new")).unwrap().count(),
        0
    );
    assert_eq!(
        fs::read_dir(home.inbox_dir().join("tmp")).unwrap().count(),
        0
    );
    inbox.deliver(0, "epoch-message", "abcd1234", b"x").unwrap();
    assert_eq!(
        inbox.list().unwrap().len(),
        1,
        "time 0 is a message like any other"
    );
}

#[test]
fn reading_while_another_process_marks_read_never_fails_or_shows_a_message_twice() {
    let (_guard, home) = made_home();
    let inbox = Arc::new(Mailbox::of(&home));
    let ids: Vec<String> = (0..40).map(|n| format!("busy-message-{n:03}")).collect();
    for (n, id) in ids.iter().enumerate() {
        inbox
            .deliver(n as i64, id, "abcd1234", id.as_bytes())
            .unwrap();
    }
    let marker = {
        let inbox = Arc::clone(&inbox);
        let ids = ids.clone();
        std::thread::spawn(move || {
            for id in &ids {
                inbox.mark_read(id).unwrap();
            }
        })
    };
    let reader = {
        let inbox = Arc::clone(&inbox);
        let ids = ids.clone();
        std::thread::spawn(move || {
            for _ in 0..5 {
                for id in &ids {
                    assert_eq!(inbox.bytes(id).unwrap(), id.as_bytes());
                }
                let listed = inbox.list().unwrap();
                let mut seen: Vec<&str> = listed.iter().map(|s| s.id.as_str()).collect();
                seen.sort_unstable();
                seen.dedup();
                assert_eq!(seen.len(), listed.len(), "a message is listed once");
            }
        })
    };
    marker.join().unwrap();
    reader.join().unwrap();
}

#[test]
fn a_secret_path_with_no_parent_is_refused_with_its_own_error() {
    match write_secret(std::path::Path::new("/"), b"x") {
        Err(Error::BadPath { path }) => assert_eq!(path, std::path::Path::new("/")),
        other => panic!("expected BadPath, got {other:?}"),
    }
}

#[test]
fn the_same_id_from_two_senders_is_two_messages_and_a_bare_id_is_then_ambiguous() {
    let (_guard, home) = made_home();
    let inbox = Mailbox::of(&home);
    inbox
        .deliver(10, "counter-id-1", "aaaa1111", b"from a")
        .unwrap();
    inbox
        .deliver(11, "counter-id-1", "bbbb2222", b"from b")
        .unwrap();
    assert!(matches!(
        inbox.deliver(12, "counter-id-1", "aaaa1111", b"a again"),
        Err(Error::Duplicate)
    ));
    assert!(matches!(inbox.find("counter-id-1"), Err(Error::Ambiguous)));
    assert!(matches!(inbox.bytes("counter-id-1"), Err(Error::Ambiguous)));
    assert!(matches!(
        inbox.mark_read("counter-id-1"),
        Err(Error::Ambiguous)
    ));
    assert_eq!(inbox.bytes("counter-id-1@aaaa1111").unwrap(), b"from a");
    assert_eq!(inbox.bytes("counter-id-1@bbbb2222").unwrap(), b"from b");
    inbox.mark_read("counter-id-1@bbbb2222").unwrap();
    let listed = inbox.list().unwrap();
    let state: Vec<(&str, bool)> = listed.iter().map(|s| (s.sender.as_str(), s.read)).collect();
    assert_eq!(state, [("aaaa1111", false), ("bbbb2222", true)]);
    assert_eq!(inbox.find("counter-id-1@cccc3333").unwrap(), None);
}

#[test]
fn a_bare_id_names_a_message_when_only_one_has_it_and_a_bad_sender_token_is_refused() {
    let (_guard, home) = made_home();
    let inbox = Mailbox::of(&home);
    inbox.deliver(10, "only-one-id", "aaaa1111", b"x").unwrap();
    assert_eq!(
        inbox.find("only-one-id").unwrap().unwrap().sender,
        "aaaa1111"
    );
    for bad in ["", "UPPER", "has-dash", "a/b", "../x", "0123456789abcdefg"] {
        assert!(
            matches!(
                inbox.deliver(1, "some-message", bad, b"x"),
                Err(Error::BadId)
            ),
            "{bad:?}"
        );
    }
    assert!(matches!(inbox.find("only-one-id@UP"), Err(Error::BadId)));
}
