//! Cards, fingerprints and pinned peers (part 2 of the specification, section 2.3).

use std::fs;
use std::os::unix::fs::PermissionsExt;

use ed25519_dalek::SigningKey;
use jekt_mailbox::{list_peers, pin_peer, same_fingerprint, Card, Error, Home};

fn made_home() -> (tempfile::TempDir, Home) {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::at(dir.path().join("jekt"));
    home.ensure().unwrap();
    (dir, home)
}

fn card(name: &str, seed: u8) -> Card {
    Card::new(name, &SigningKey::from_bytes(&[seed; 32]).verifying_key()).unwrap()
}

#[test]
fn a_card_reads_back_and_its_fingerprint_is_five_groups_of_five() {
    let c = card("laptop", 1);
    assert_eq!(Card::parse(c.to_json().as_bytes()), Some(c.clone()));
    let fp = c.fingerprint();
    let groups: Vec<&str> = fp.split('-').collect();
    assert_eq!(groups.len(), 5, "{fp}");
    assert!(
        groups.iter().all(|g| g.len() == 5
            && g.bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))),
        "{fp}"
    );
    assert_eq!(c.fingerprint(), fp, "the same card, the same fingerprint");
}

#[test]
fn the_fingerprint_changes_with_any_member_of_the_card() {
    let base = card("laptop", 1);
    assert_ne!(
        base.fingerprint(),
        card("laptop2", 1).fingerprint(),
        "the name"
    );
    assert_ne!(
        base.fingerprint(),
        card("laptop", 2).fingerprint(),
        "the key (and so the id)"
    );
}

#[test]
fn a_card_that_is_not_exactly_a_card_is_refused() {
    let c = card("laptop", 1);
    let good = c.to_json();
    assert!(Card::parse(good.as_bytes()).is_some());
    let mut value: serde_json::Value = serde_json::from_str(&good).unwrap();
    value["extra"] = serde_json::json!("x");
    assert!(
        Card::parse(value.to_string().as_bytes()).is_none(),
        "an extra member"
    );
    let mut other_id = serde_json::from_str::<serde_json::Value>(&good).unwrap();
    other_id["instance"] = serde_json::json!(card("laptop", 2).instance);
    assert!(
        Card::parse(other_id.to_string().as_bytes()).is_none(),
        "an id that is not the key's"
    );
    let mut short_key = serde_json::from_str::<serde_json::Value>(&good).unwrap();
    short_key["key"] = serde_json::json!("AAAA");
    assert!(
        Card::parse(short_key.to_string().as_bytes()).is_none(),
        "a short key"
    );
    let mut bad_name = serde_json::from_str::<serde_json::Value>(&good).unwrap();
    bad_name["name"] = serde_json::json!("../x");
    assert!(
        Card::parse(bad_name.to_string().as_bytes()).is_none(),
        "a name that is not a file name"
    );
    assert!(Card::parse(b"not json").is_none());
    assert!(Card::parse(b"[]").is_none());
    assert!(Card::new("a b", &SigningKey::from_bytes(&[1; 32]).verifying_key()).is_err());
}

#[test]
fn a_typed_fingerprint_matches_whatever_its_dashes_and_case() {
    let fp = card("laptop", 1).fingerprint();
    assert!(same_fingerprint(&fp, &fp));
    assert!(same_fingerprint(&fp.replace('-', "").to_uppercase(), &fp));
    assert!(same_fingerprint(
        &format!("  {}  ", fp.replace('-', " ")),
        &fp
    ));
    assert!(!same_fingerprint(&card("laptop", 2).fingerprint(), &fp));
    assert!(!same_fingerprint("", &fp));
    assert!(
        !same_fingerprint(&fp[..fp.len() - 2], &fp),
        "a fingerprint typed short does not match"
    );
    assert!(
        !same_fingerprint(&format!("{fp}x"), &fp),
        "nor one typed long"
    );
}

#[test]
fn a_pinned_peer_is_a_0600_file_named_for_it_and_lists_back() {
    let (_guard, home) = made_home();
    let c = card("laptop", 1);
    let path = pin_peer(&home, &c, "card, fingerprint confirmed", 1_790_000_000).unwrap();
    assert_eq!(
        path,
        home.peers_dir()
            .join(format!("laptop@{}.json", &c.instance[..8]))
    );
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let peers = list_peers(&home).unwrap();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].card, c);
    assert_eq!(peers[0].pinned_at, 1_790_000_000);
    assert_eq!(peers[0].how, "card, fingerprint confirmed");
}

#[test]
fn a_peer_pinned_already_is_not_pinned_again_even_under_another_name() {
    let (_guard, home) = made_home();
    pin_peer(&home, &card("laptop", 1), "first", 1).unwrap();
    assert!(matches!(
        pin_peer(&home, &card("laptop", 1), "again", 2),
        Err(Error::Exists { .. })
    ));
    assert!(
        matches!(
            pin_peer(&home, &card("renamed", 1), "again", 3),
            Err(Error::Exists { .. })
        ),
        "the same install under a new name"
    );
    let peers = list_peers(&home).unwrap();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].how, "first");
    pin_peer(&home, &card("laptop", 2), "other install, same name", 4).unwrap();
    assert_eq!(list_peers(&home).unwrap().len(), 2);
}

#[test]
fn a_peer_file_that_is_open_to_others_or_is_not_a_peer_stops_the_listing() {
    let (_guard, home) = made_home();
    let path = pin_peer(&home, &card("laptop", 1), "first", 1).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(list_peers(&home), Err(Error::InsecureMode { .. })));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&path, "{\"name\":\"laptop\"}").unwrap();
    assert!(matches!(list_peers(&home), Err(Error::BadKey { .. })));
}

#[test]
fn a_body_is_sealed_to_the_cards_own_seal_key_when_it_has_one() {
    let install = SigningKey::from_bytes(&[1; 32]);
    let plain = card("laptop", 1);
    assert_eq!(
        plain.seal_recipient(),
        Some(jekt_core::seal::seal_key_of(&install.verifying_key()))
    );
    let own = Card {
        seal_key: Some(jekt_core::keys::b64url(&[9; 32])),
        ..plain.clone()
    };
    assert_eq!(own.seal_recipient(), Some([9; 32]));
    assert_ne!(own.fingerprint(), plain.fingerprint(), "the seal key");
    assert_eq!(Card::parse(own.to_json().as_bytes()), Some(own));
}

#[test]
fn a_pinned_peer_keeps_its_seal_key() {
    let (_dir, home) = made_home();
    let own = Card {
        seal_key: Some(jekt_core::keys::b64url(&[9; 32])),
        ..card("laptop", 1)
    };
    pin_peer(&home, &own, "card, fingerprint confirmed", 5).unwrap();
    let peers = list_peers(&home).unwrap();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].card, own);
    assert_eq!(peers[0].card.fingerprint(), own.fingerprint());
}
