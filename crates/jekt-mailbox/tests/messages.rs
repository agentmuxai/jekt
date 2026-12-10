//! Sending and receiving between installs: the chain of part 2 section 2.2, the refusals of section 9, replay.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use jekt_core::envelope::{Kind, Priority, Reply, Tier};
use jekt_core::Refusal;
use jekt_mailbox::{
    classify, create_agent, create_instance, load_instance, pin_peer, receive, send,
    set_require_sealed, Card, Chain, Draft, Home, Mailbox, CARRIAGE_PREFIX,
};
use serde_json::Value;

const NOW: i64 = 1_790_000_000;

struct Install {
    _dir: tempfile::TempDir,
    home: Home,
    name: &'static str,
}

fn install(name: &'static str, agents: &[&str]) -> Install {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::at(dir.path().join("jekt"));
    home.ensure().unwrap();
    // These tests are about the plain form; `tests/sealed.rs` covers the default.
    set_require_sealed(&home, false).unwrap();
    let instance = create_instance(&home).unwrap();
    for agent in agents {
        create_agent(&home, &instance, agent, NOW).unwrap();
    }
    Install {
        _dir: dir,
        home,
        name,
    }
}

fn card(of: &Install) -> Card {
    let instance = load_instance(&of.home).unwrap();
    Card::new(of.name, &instance.signing.verifying_key()).unwrap()
}

/// Each install pins the other, as two people would after comparing fingerprints.
fn pair(a: &Install, b: &Install) {
    pin_peer(&a.home, &card(b), "test", NOW).unwrap();
    pin_peer(&b.home, &card(a), "test", NOW).unwrap();
}

fn draft(to: &str, text: &str) -> Draft {
    Draft::new(to, Kind::Info, text)
}

fn instance_id(of: &Install) -> String {
    load_instance(&of.home).unwrap().instance_id
}

#[test]
fn a_message_from_a_pinned_peer_arrives_verified_and_is_stored_whole() {
    let (a, b) = (
        install("alpha", &["builder"]),
        install("bravo", &["reviewer"]),
    );
    pair(&a, &b);
    let sent = send(&a.home, "builder", &draft("reviewer", "hello there"), NOW).unwrap();
    let got = receive(&b.home, sent.carriage_text().as_bytes(), NOW + 1).unwrap();
    assert_eq!(got.id, sent.id);
    assert_eq!(got.from_agent, "builder");
    assert_eq!(got.from_instance, instance_id(&a));
    assert_eq!(got.chain, Chain::PeerVerified { by: "alpha".into() });
    let stored = Mailbox::of(&b.home).bytes(&sent.id).unwrap();
    assert_eq!(stored, sent.wire.as_bytes(), "the file is the wire object");
    let outbox = a.home.outbox_dir().join(format!("{NOW}-{}.json", sent.id));
    assert_eq!(
        fs::metadata(&outbox).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn the_wire_object_alone_is_taken_as_well_as_the_carriage_text() {
    let (a, b) = (
        install("alpha", &["builder"]),
        install("bravo", &["reviewer"]),
    );
    pair(&a, &b);
    let sent = send(&a.home, "builder", &draft("reviewer", "no prefix"), NOW).unwrap();
    let got = receive(&b.home, format!("{}\n", sent.wire).as_bytes(), NOW).unwrap();
    assert_eq!(got.chain, Chain::PeerVerified { by: "alpha".into() });
}

#[test]
fn what_the_sender_said_is_in_the_envelope() {
    let (a, b) = (
        install("alpha", &["builder"]),
        install("bravo", &["reviewer"]),
    );
    pair(&a, &b);
    let mut d = draft("reviewer", "please look");
    d.kind = Kind::Question;
    d.reply = Some(Reply::Required);
    d.priority = Priority::Urgent;
    d.tier = Tier::Sensitive;
    d.task = Some("T-7".into());
    d.expires_in = Some(600);
    d.to_instance = Some(instance_id(&b));
    let sent = send(&a.home, "builder", &d, NOW).unwrap();
    let wire: Value = serde_json::from_str(&sent.wire).unwrap();
    let e = &wire["envelope"];
    assert_eq!(e["kind"], "question");
    assert_eq!(e["reply"], "required");
    assert_eq!(e["priority"], "urgent");
    assert_eq!(e["tier"], "sensitive");
    assert_eq!(e["task"], "T-7");
    assert_eq!(e["expires"], NOW + 600);
    assert_eq!(e["to"]["instance"], instance_id(&b).as_str());
    assert_eq!(e["from"]["instance"], instance_id(&a).as_str());
    assert!(
        e["body"]["sealed"].is_object(),
        "to a pinned install it is sealed, whatever the setting"
    );
    assert!(
        wire["cert"].is_object(),
        "the certificate rides beside the envelope"
    );
    assert!(receive(&b.home, sent.wire.as_bytes(), NOW).is_ok());
}

#[test]
fn an_expiry_is_cut_to_seven_days() {
    let a = install("alpha", &["builder"]);
    let mut d = draft("reviewer", "long");
    d.expires_in = Some(100 * 24 * 3600);
    let sent = send(&a.home, "builder", &d, NOW).unwrap();
    let wire: Value = serde_json::from_str(&sent.wire).unwrap();
    assert_eq!(wire["envelope"]["expires"], NOW + 7 * 24 * 3600);
}

#[test]
fn a_sender_nobody_pinned_is_stored_as_self_declared() {
    let (a, b) = (
        install("alpha", &["builder"]),
        install("bravo", &["reviewer"]),
    );
    let sent = send(&a.home, "builder", &draft("reviewer", "who am I"), NOW).unwrap();
    let got = receive(&b.home, sent.wire.as_bytes(), NOW).unwrap();
    assert_eq!(got.chain, Chain::SelfDeclared);
    assert!(
        Mailbox::of(&b.home).find(&sent.id).unwrap().is_some(),
        "it is stored, and not called verified"
    );
}

#[test]
fn a_pinned_install_whose_certificate_is_missing_is_unverified_and_one_for_another_agent_is_malformed(
) {
    let (a, b) = (
        install("alpha", &["builder", "other"]),
        install("bravo", &["reviewer"]),
    );
    pair(&a, &b);
    let sent = send(&a.home, "builder", &draft("reviewer", "no cert"), NOW).unwrap();
    let mut wire: Value = serde_json::from_str(&sent.wire).unwrap();
    wire.as_object_mut().unwrap().remove("cert");
    assert_eq!(
        receive(&b.home, wire.to_string().as_bytes(), NOW)
            .unwrap()
            .chain,
        Chain::Unverified
    );

    // Another agent's certificate under this agent's name: no honest sender attaches it (part 2, section 2.2).
    let other = send(
        &a.home,
        "other",
        &draft("reviewer", "borrowed cert"),
        NOW + 1,
    )
    .unwrap();
    let other_wire: Value = serde_json::from_str(&other.wire).unwrap();
    let swapped = send(&a.home, "builder", &draft("reviewer", "swap"), NOW + 2).unwrap();
    let mut swapped_wire: Value = serde_json::from_str(&swapped.wire).unwrap();
    swapped_wire["cert"] = other_wire["cert"].clone();
    assert_eq!(
        receive(&b.home, swapped_wire.to_string().as_bytes(), NOW + 2).unwrap_err(),
        Refusal::Malformed
    );
    // Only the message without a certificate was stored.
    assert_eq!(Mailbox::of(&b.home).list().unwrap().len(), 1);
}

#[test]
fn a_certificate_that_does_not_name_the_sender_is_malformed_and_one_that_names_it_but_does_not_check_is_unverified(
) {
    let (a, b) = (
        install("alpha", &["builder"]),
        install("bravo", &["reviewer"]),
    );
    pair(&a, &b);
    let sent = send(&a.home, "builder", &draft("reviewer", "base"), NOW).unwrap();
    let wire: Value = serde_json::from_str(&sent.wire).unwrap();
    for (member, value) in [
        ("agent", "someone-else"),
        ("instance", "aaaaaaaaaaaaaaaaaaaaaaaaaa"),
        ("key", "not-the-key"),
    ] {
        let mut changed = wire.clone();
        changed["cert"][member] = Value::from(value);
        assert_eq!(
            receive(&b.home, changed.to_string().as_bytes(), NOW).unwrap_err(),
            Refusal::Malformed,
            "{member}"
        );
    }
    let mut missing = wire.clone();
    missing["cert"].as_object_mut().unwrap().remove("agent");
    assert_eq!(
        receive(&b.home, missing.to_string().as_bytes(), NOW).unwrap_err(),
        Refusal::Malformed
    );
    // The names are right but the signature is not the install's: unproven, not malformed.
    let mut unsigned = wire.clone();
    unsigned["cert"]["sig"] = Value::from("A".repeat(86));
    assert_eq!(
        receive(&b.home, unsigned.to_string().as_bytes(), NOW)
            .unwrap()
            .chain,
        Chain::Unverified
    );
    assert_eq!(Mailbox::of(&b.home).list().unwrap().len(), 1);
}

#[test]
fn the_wire_object_is_on_one_line_right_after_the_prefix() {
    let (a, b) = (
        install("alpha", &["builder"]),
        install("bravo", &["reviewer"]),
    );
    pair(&a, &b);
    let sent = send(&a.home, "builder", &draft("reviewer", "one line"), NOW).unwrap();
    let wire: Value = serde_json::from_str(&sent.wire).unwrap();
    let pretty = serde_json::to_string_pretty(&wire).unwrap();
    for refused in [
        format!("amx-jekt-v2: {}", sent.wire),
        format!("amx-jekt-v2:\t{}", sent.wire),
        format!("amx-jekt-v2:\n{}", sent.wire),
        format!("amx-jekt-v2:{pretty}"),
        format!("amx-jekt-v2:{}\n{}", &sent.wire[..10], &sent.wire[10..]),
        format!("amx-jekt-v2:{}\r\n", sent.wire),
        format!(" {}", sent.wire),
        pretty.clone(),
        "amx-jekt-v2:".to_string(),
        String::new(),
    ] {
        assert_eq!(
            receive(&b.home, refused.as_bytes(), NOW).unwrap_err(),
            Refusal::Malformed,
            "{refused:?}"
        );
    }
    assert!(Mailbox::of(&b.home).list().unwrap().is_empty());
    // The same message, on one line, with a single line feed after it, is taken.
    receive(
        &b.home,
        format!("amx-jekt-v2:{}\n", sent.wire).as_bytes(),
        NOW,
    )
    .unwrap();
}

#[test]
fn a_certified_key_with_a_bad_signature_is_refused() {
    let (a, b) = (
        install("alpha", &["builder"]),
        install("bravo", &["reviewer"]),
    );
    pair(&a, &b);
    let sent = send(&a.home, "builder", &draft("reviewer", "as sent"), NOW).unwrap();
    let mut wire: Value = serde_json::from_str(&sent.wire).unwrap();
    wire["envelope"]["body"]["text"] = Value::from("as changed on the way");
    assert_eq!(
        receive(&b.home, wire.to_string().as_bytes(), NOW).unwrap_err(),
        Refusal::SignatureInvalid
    );
    assert!(Mailbox::of(&b.home).list().unwrap().is_empty());
}

#[test]
fn a_repeat_of_an_id_is_refused_as_replayed_even_after_it_is_read() {
    let (a, b) = (
        install("alpha", &["builder"]),
        install("bravo", &["reviewer"]),
    );
    pair(&a, &b);
    let sent = send(&a.home, "builder", &draft("reviewer", "once"), NOW).unwrap();
    receive(&b.home, sent.wire.as_bytes(), NOW).unwrap();
    assert_eq!(
        receive(&b.home, sent.wire.as_bytes(), NOW).unwrap_err(),
        Refusal::Replayed
    );
    Mailbox::of(&b.home).mark_read(&sent.id).unwrap();
    assert_eq!(
        receive(&b.home, sent.wire.as_bytes(), NOW + 5).unwrap_err(),
        Refusal::Replayed
    );
    assert_eq!(Mailbox::of(&b.home).list().unwrap().len(), 1);
}

#[test]
fn a_message_for_an_agent_or_install_that_is_not_here_is_refused() {
    let (a, b) = (
        install("alpha", &["builder"]),
        install("bravo", &["reviewer"]),
    );
    pair(&a, &b);
    let nobody = send(&a.home, "builder", &draft("nobody", "to no one"), NOW).unwrap();
    assert_eq!(
        receive(&b.home, nobody.wire.as_bytes(), NOW).unwrap_err(),
        Refusal::UnknownRecipient
    );
    let mut d = draft("reviewer", "wrong install");
    d.to_instance = Some(instance_id(&a));
    let wrong = send(&a.home, "builder", &d, NOW + 1).unwrap();
    assert_eq!(
        receive(&b.home, wrong.wire.as_bytes(), NOW + 1).unwrap_err(),
        Refusal::UnknownRecipient
    );
    let mut path = draft("../etc", "path-like name");
    path.to_instance = None;
    let odd = send(&a.home, "builder", &path, NOW + 2).unwrap();
    assert_eq!(
        receive(&b.home, odd.wire.as_bytes(), NOW + 2).unwrap_err(),
        Refusal::UnknownRecipient
    );
    assert!(Mailbox::of(&b.home).list().unwrap().is_empty());
}

#[test]
fn a_message_too_old_or_already_expired_is_refused() {
    let (a, b) = (
        install("alpha", &["builder"]),
        install("bravo", &["reviewer"]),
    );
    pair(&a, &b);
    let old = send(&a.home, "builder", &draft("reviewer", "stale"), NOW).unwrap();
    assert_eq!(
        receive(&b.home, old.wire.as_bytes(), NOW + 4000).unwrap_err(),
        Refusal::TooOld
    );
    let mut d = draft("reviewer", "short lived");
    d.expires_in = Some(10);
    let soon = send(&a.home, "builder", &d, NOW + 100).unwrap();
    assert_eq!(
        receive(&b.home, soon.wire.as_bytes(), NOW + 111).unwrap_err(),
        Refusal::Expired
    );
    let ahead = send(
        &a.home,
        "builder",
        &draft("reviewer", "from the future"),
        NOW + 5000,
    )
    .unwrap();
    assert_eq!(
        receive(&b.home, ahead.wire.as_bytes(), NOW).unwrap_err(),
        Refusal::TooOld
    );
}

#[test]
fn input_that_is_not_a_message_is_refused_as_malformed() {
    let b = install("bravo", &["reviewer"]);
    for bad in [
        &b"not json"[..],
        b"[]",
        b"{}",
        b"{\"envelope\":{},\"sig\":{}}",
        b"",
        b"amx-jekt-v2:{",
        &vec![b'x'; jekt_core::MAX_WIRE_BYTES + 1],
    ] {
        assert_eq!(
            receive(&b.home, bad, NOW).unwrap_err(),
            Refusal::Malformed,
            "{:?}",
            String::from_utf8_lossy(&bad[..bad.len().min(20)])
        );
    }
}

#[test]
fn a_body_in_a_form_this_build_does_not_know_is_refused() {
    let (a, b) = (
        install("alpha", &["builder"]),
        install("bravo", &["reviewer"]),
    );
    pair(&a, &b);
    let sent = send(&a.home, "builder", &draft("reviewer", "plain"), NOW).unwrap();
    let mut wire: Value = serde_json::from_str(&sent.wire).unwrap();
    wire["envelope"]["body"] = serde_json::json!({ "sealed": "x" });
    assert_eq!(
        receive(&b.home, wire.to_string().as_bytes(), NOW).unwrap_err(),
        Refusal::UnsupportedBody
    );
}

#[test]
fn a_refusal_is_logged_with_its_code_and_never_with_the_body() {
    let (a, b) = (
        install("alpha", &["builder"]),
        install("bravo", &["reviewer"]),
    );
    pair(&a, &b);
    let sent = send(
        &a.home,
        "builder",
        &draft("nobody", "SECRET BODY TEXT"),
        NOW,
    )
    .unwrap();
    assert!(receive(&b.home, sent.wire.as_bytes(), NOW).is_err());
    // A message that writes a line of its own into the log through its sender name.
    let mut forged: Value = serde_json::from_str(&sent.wire).unwrap();
    forged["envelope"]["from"]["agent"] = Value::from("x\n1790000000 signature_invalid from=fake");
    assert!(receive(&b.home, forged.to_string().as_bytes(), NOW).is_err());
    let log = fs::read_to_string(b.home.root().join("log/refusals.log")).unwrap();
    assert!(!log.contains("SECRET BODY TEXT"));
    assert_eq!(log.lines().count(), 2, "{log}");
    assert!(
        log.lines().next().unwrap().starts_with(&format!(
            "{NOW} unknown_recipient from={}/builder",
            instance_id(&a)
        )),
        "{log}"
    );
    assert!(
        !log.contains("from=fake"),
        "the sender name cannot add a line: {log}"
    );
    assert_eq!(
        fs::metadata(b.home.root().join("log/refusals.log"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[test]
fn an_agent_of_this_install_can_send_to_another_and_it_is_verified_as_this_install() {
    let a = install("alpha", &["builder", "reviewer"]);
    let sent = send(&a.home, "builder", &draft("reviewer", "local"), NOW).unwrap();
    let got = receive(&a.home, sent.wire.as_bytes(), NOW).unwrap();
    assert_eq!(
        got.chain,
        Chain::PeerVerified {
            by: "this install".into()
        }
    );
}

#[test]
fn classify_is_the_same_when_asked_again_later_and_notices_an_unpinned_peer() {
    let (a, b) = (
        install("alpha", &["builder"]),
        install("bravo", &["reviewer"]),
    );
    pair(&a, &b);
    let sent = send(&a.home, "builder", &draft("reviewer", "later"), NOW).unwrap();
    receive(&b.home, sent.wire.as_bytes(), NOW).unwrap();
    let wire: Value = serde_json::from_str(&sent.wire).unwrap();
    assert_eq!(
        classify(&b.home, &wire).unwrap(),
        Chain::PeerVerified { by: "alpha".into() }
    );
    for peer in fs::read_dir(b.home.peers_dir()).unwrap() {
        fs::remove_file(peer.unwrap().path()).unwrap();
    }
    assert_eq!(
        classify(&b.home, &wire).unwrap(),
        Chain::SelfDeclared,
        "no longer pinned, no longer verified"
    );
}

#[test]
fn a_message_cannot_be_made_by_an_agent_that_does_not_exist_or_with_a_bad_name() {
    let a = install("alpha", &["builder"]);
    assert!(send(&a.home, "ghost", &draft("reviewer", "x"), NOW).is_err());
    assert!(send(&a.home, "../x", &draft("reviewer", "x"), NOW).is_err());
    assert_eq!(fs::read_dir(a.home.outbox_dir()).unwrap().count(), 0);
    assert!(CARRIAGE_PREFIX.ends_with(':'));
}

#[test]
fn two_senders_that_chose_the_same_id_both_arrive_and_neither_blocks_the_other() {
    let b = install("bravo", &["reviewer"]);
    let (a, c) = (
        install("alpha", &["builder"]),
        install("charlie", &["builder"]),
    );
    // Neither sender is pinned here, so the signatures are not checked and ids can be set by hand, as another
    // implementation with counter-style ids would have them.
    let mut wires = Vec::new();
    for (who, text) in [(&a, "from alpha"), (&c, "from charlie")] {
        let sent = send(&who.home, "builder", &draft("reviewer", text), NOW).unwrap();
        let mut wire: Value = serde_json::from_str(&sent.wire).unwrap();
        wire["envelope"]["id"] = Value::from("counter-0001");
        wires.push(wire.to_string());
    }
    let first = receive(&b.home, wires[0].as_bytes(), NOW).unwrap();
    let second = receive(&b.home, wires[1].as_bytes(), NOW).unwrap();
    assert_ne!(first.sender, second.sender);
    assert_eq!(Mailbox::of(&b.home).list().unwrap().len(), 2);
    assert_eq!(
        receive(&b.home, wires[0].as_bytes(), NOW).unwrap_err(),
        Refusal::Replayed
    );
    assert!(
        Mailbox::of(&b.home).bytes("counter-0001").is_err(),
        "a bare id is ambiguous now"
    );
    let by_sender = Mailbox::of(&b.home)
        .bytes(&format!("counter-0001@{}", second.sender))
        .unwrap();
    assert!(String::from_utf8_lossy(&by_sender).contains("from charlie"));
}

#[test]
fn a_stored_message_without_its_mark_and_a_mark_without_its_message_both_refuse_a_retransmission() {
    let (a, b) = (
        install("alpha", &["builder"]),
        install("bravo", &["reviewer"]),
    );
    pair(&a, &b);
    let sent = send(&a.home, "builder", &draft("reviewer", "twice"), NOW).unwrap();
    receive(&b.home, sent.wire.as_bytes(), NOW).unwrap();
    let marks: Vec<_> = fs::read_dir(b.home.receipts_dir().join("seen"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(marks.len(), 1, "the delivery left its mark");
    // A crash between storing and marking leaves the message and no mark: the inbox refuses the repeat.
    fs::remove_file(&marks[0]).unwrap();
    assert_eq!(
        receive(&b.home, sent.wire.as_bytes(), NOW).unwrap_err(),
        Refusal::Replayed
    );
    assert_eq!(Mailbox::of(&b.home).list().unwrap().len(), 1);
    // A message taken out of the inbox later leaves its mark, which refuses the repeat.
    let sent2 = send(&a.home, "builder", &draft("reviewer", "taken out"), NOW + 1).unwrap();
    receive(&b.home, sent2.wire.as_bytes(), NOW + 1).unwrap();
    let stored = Mailbox::of(&b.home).find(&sent2.id).unwrap().unwrap();
    fs::remove_file(stored.path).unwrap();
    assert_eq!(
        receive(&b.home, sent2.wire.as_bytes(), NOW + 1).unwrap_err(),
        Refusal::Replayed
    );
}
