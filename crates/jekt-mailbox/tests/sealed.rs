//! Part 5 in the mailbox: a message that leaves this install is sealed to the pinned peer it names, stored sealed,
//! opened when it is read, and, with `require_sealed` on, never sent plain.

use std::fs;

use jekt_core::envelope::Kind;
use jekt_core::Refusal;
use jekt_mailbox::{
    create_agent, create_instance, list_peers, load_instance, pin_peer, receive, render,
    require_sealed, send, set_require_sealed, unpin_peer, Card, Draft, Error, Home, Mailbox,
    SendError,
};
use serde_json::Value;

const NOW: i64 = 1_790_000_000;
const TEXT: &str = "the build is green";

struct Install {
    _dir: tempfile::TempDir,
    home: Home,
    name: &'static str,
}

fn install(name: &'static str, agent: &str) -> Install {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::at(dir.path().join("jekt"));
    home.ensure().unwrap();
    let instance = create_instance(&home).unwrap();
    create_agent(&home, &instance, agent, NOW).unwrap();
    Install {
        _dir: dir,
        home,
        name,
    }
}

fn id(of: &Install) -> String {
    load_instance(&of.home).unwrap().instance_id
}

fn card(of: &Install) -> Card {
    Card::new(
        of.name,
        &load_instance(&of.home).unwrap().signing.verifying_key(),
    )
    .unwrap()
}

fn to(peer: &Install, agent: &str) -> Draft {
    let mut draft = Draft::new(agent, Kind::Info, TEXT);
    draft.to_instance = Some(id(peer));
    draft
}

fn two() -> (Install, Install) {
    let (a, b) = (install("alpha", "builder"), install("bravo", "reviewer"));
    pin_peer(&a.home, &card(&b), "test", NOW).unwrap();
    pin_peer(&b.home, &card(&a), "test", NOW).unwrap();
    (a, b)
}

fn outbox_files(of: &Install) -> usize {
    fs::read_dir(of.home.outbox_dir()).unwrap().count()
}

#[test]
fn a_message_to_a_pinned_peer_is_sealed_stored_sealed_and_opened_when_read() {
    let (a, b) = two();
    let sent = send(&a.home, "builder", &to(&b, "reviewer"), NOW).unwrap();
    assert!(!sent.wire.contains(TEXT), "{}", sent.wire);
    let wire: Value = serde_json::from_str(&sent.wire).unwrap();
    assert_eq!(wire["envelope"]["body"]["sealed"]["to"], id(&b).as_str());
    receive(&b.home, sent.carriage_text().as_bytes(), NOW).unwrap();
    let stored = Mailbox::of(&b.home).bytes(&sent.id).unwrap();
    assert_eq!(
        stored,
        sent.wire.as_bytes(),
        "what is kept is what was signed"
    );
    assert_eq!(render(&b.home, &sent.id).unwrap().body, TEXT);
}

#[test]
fn a_sealed_body_that_does_not_open_is_refused_and_not_stored() {
    let (a, b) = two();
    // Sealed to a key that is not bravo's: the card alpha pinned names a seal key nobody holds.
    unpin_peer(&a.home, &id(&b)).unwrap();
    let other = Card {
        seal_key: Some(jekt_core::keys::b64url(&jekt_core::seal::seal_key_of(
            &load_instance(&a.home).unwrap().signing.verifying_key(),
        ))),
        ..card(&b)
    };
    pin_peer(&a.home, &other, "test", NOW).unwrap();
    let sent = send(&a.home, "builder", &to(&b, "reviewer"), NOW).unwrap();
    assert_eq!(
        receive(&b.home, sent.wire.as_bytes(), NOW).unwrap_err(),
        Refusal::Malformed
    );
    assert!(Mailbox::of(&b.home).list().unwrap().is_empty());
}

#[test]
fn require_sealed_is_on_unless_set_and_then_nothing_goes_plain() {
    let a = install("alpha", "builder");
    let stranger = install("charlie", "reviewer");
    assert!(require_sealed(&a.home).unwrap());
    // No install named, and an install named that is not pinned: neither has a key.
    for draft in [
        Draft::new("reviewer", Kind::Info, TEXT),
        to(&stranger, "reviewer"),
    ] {
        assert!(matches!(
            send(&a.home, "builder", &draft, NOW),
            Err(SendError::NoSealKey)
        ));
    }
    assert_eq!(outbox_files(&a), 0, "nothing was written");
}

#[test]
fn with_require_sealed_off_a_message_with_no_known_key_goes_plain() {
    let a = install("alpha", "builder");
    set_require_sealed(&a.home, false).unwrap();
    assert!(!require_sealed(&a.home).unwrap());
    let sent = send(
        &a.home,
        "builder",
        &Draft::new("reviewer", Kind::Info, TEXT),
        NOW,
    )
    .unwrap();
    assert!(sent.wire.contains(TEXT));
    set_require_sealed(&a.home, true).unwrap();
    assert!(require_sealed(&a.home).unwrap());
}

#[test]
fn a_message_that_stays_on_this_install_is_plain() {
    let a = install("alpha", "builder");
    let instance = load_instance(&a.home).unwrap();
    create_agent(&a.home, &instance, "reviewer", NOW).unwrap();
    let sent = send(
        &a.home,
        "builder",
        &Draft::new("reviewer", Kind::Info, TEXT),
        NOW,
    )
    .unwrap();
    assert!(sent.wire.contains(TEXT));
    assert!(receive(&a.home, sent.wire.as_bytes(), NOW).is_ok());
}

#[test]
fn a_settings_file_that_cannot_be_understood_is_an_error_and_not_off() {
    let a = install("alpha", "builder");
    for bad in ["not json", "[]", r#"{"require_sealed":"off"}"#] {
        jekt_mailbox::write_secret(&a.home.root().join("config.json"), bad.as_bytes()).unwrap();
        assert!(
            matches!(require_sealed(&a.home), Err(Error::BadConfig { .. })),
            "{bad}"
        );
        assert!(send(&a.home, "builder", &Draft::new("x", Kind::Info, TEXT), NOW).is_err());
    }
    assert_eq!(outbox_files(&a), 0);
}

#[test]
fn a_removed_peer_is_gone_and_its_new_card_can_be_pinned() {
    let (a, b) = two();
    let rotated = Card {
        seal_key: Some(jekt_core::keys::b64url(&[9; 32])),
        ..card(&b)
    };
    assert!(matches!(
        pin_peer(&a.home, &rotated, "test", NOW),
        Err(Error::Exists { .. })
    ));
    unpin_peer(&a.home, &id(&b)).unwrap();
    assert!(list_peers(&a.home).unwrap().is_empty());
    assert!(matches!(unpin_peer(&a.home, &id(&b)), Err(Error::NotFound)));
    pin_peer(&a.home, &rotated, "test", NOW).unwrap();
    assert_eq!(list_peers(&a.home).unwrap()[0].card, rotated);
}
