//! Pairing (part 2 of the Jekt 2.0, section 2.3): two installs exchange **identity cards** and a person confirms that
//! the **fingerprint** each side shows is the same on both. Only then is a peer pinned.

use std::fs;
use std::path::PathBuf;

use ed25519_dalek::VerifyingKey;
use jekt_core::keys::{b64url, b64url_decode, instance_id};
use jekt_core::seal::seal_key_of;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::error::{io, Error};
use crate::identity::valid_agent_name;
use crate::Home;

/// What an install shows another: a name for it, its id, and its public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Card {
    pub name: String,
    /// The install id (26 characters).
    pub instance: String,
    /// The install public key, unpadded base64url.
    pub key: String,
    /// The X25519 public key bodies for this install are sealed to, unpadded base64url, when it has one of its own
    /// (part 5, section 2). Without it a body is sealed to the key derived from `key`.
    pub seal_key: Option<String>,
}

impl Card {
    /// The card of an install: `name` is a label for it (a host name, say) in the same characters an agent name has.
    pub fn new(name: &str, instance_public: &VerifyingKey) -> Result<Card, Error> {
        if !valid_agent_name(name) {
            return Err(Error::BadName);
        }
        let public = instance_public.to_bytes();
        Ok(Card {
            name: name.to_string(),
            instance: instance_id(&public),
            key: b64url(&public),
            seal_key: None,
        })
    }

    /// The X25519 public key a body for this install is sealed to: `seal_key` when the card has one, else the
    /// Montgomery form of `key`. `None` for a card whose keys are not 32 bytes (never one [`Card::parse`] gave).
    pub fn seal_recipient(&self) -> Option<[u8; 32]> {
        match &self.seal_key {
            Some(own) => b64url_decode(own)?.try_into().ok(),
            None => {
                let public: [u8; 32] = b64url_decode(&self.key)?.try_into().ok()?;
                Some(seal_key_of(&VerifyingKey::from_bytes(&public).ok()?))
            }
        }
    }

    /// The card as JSON text in the canonical form of RFC 8785 (members sorted, no spaces), so two sides write the same
    /// bytes and any implementation can check the fingerprint.
    pub fn to_json(&self) -> String {
        let mut value = json!({ "name": self.name, "instance": self.instance, "key": self.key });
        if let Some(seal_key) = &self.seal_key {
            value["seal_key"] = json!(seal_key);
        }
        let bytes =
            jekt_core::canonical::canonicalize(&value).expect("a card is a few short strings");
        String::from_utf8(bytes).expect("canonical JSON is UTF-8")
    }

    /// Read a card, refusing one with members other than `name`, `instance`, `key` and an optional `seal_key`, whose
    /// keys are not 32 bytes, or whose instance id is not the id of its key (a card must not name an install by an id
    /// the key does not give).
    pub fn parse(text: &[u8]) -> Option<Card> {
        let value: Value = serde_json::from_slice(text).ok()?;
        let members = value.as_object()?;
        let text = |name: &str| members.get(name)?.as_str().map(str::to_string);
        let seal_key = match members.contains_key("seal_key") {
            true => Some(text("seal_key")?),
            false => None,
        };
        if members.len() != 3 + usize::from(seal_key.is_some()) {
            return None;
        }
        let card = Card {
            name: text("name")?,
            instance: text("instance")?,
            key: text("key")?,
            seal_key,
        };
        card.seal_recipient()?;
        let public: [u8; 32] = b64url_decode(&card.key)?.try_into().ok()?;
        VerifyingKey::from_bytes(&public).ok()?;
        (valid_agent_name(&card.name) && instance_id(&public) == card.instance).then_some(card)
    }

    /// The fingerprint two people compare: the SHA-256 of the card (the bytes of [`Card::to_json`]) in lower-case
    /// base32, its first 25 characters in five groups of five, as `xxxxx-xxxxx-xxxxx-xxxxx-xxxxx`.
    pub fn fingerprint(&self) -> String {
        const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
        let digest = Sha256::digest(self.to_json().as_bytes());
        let mut chars = String::new();
        let (mut buffer, mut bits) = (0u32, 0u32);
        for &byte in digest.iter() {
            buffer = (buffer << 8) | u32::from(byte);
            bits += 8;
            while bits >= 5 && chars.len() < 25 {
                bits -= 5;
                chars.push(ALPHABET[((buffer >> bits) & 31) as usize] as char);
            }
        }
        chars
            .as_bytes()
            .chunks(5)
            .map(|c| std::str::from_utf8(c).expect("ascii"))
            .collect::<Vec<_>>()
            .join("-")
    }

    /// The file a pinned peer lives in: `peers/<name>@<first 8 characters of the id>.json`.
    fn file_name(&self) -> String {
        format!("{}@{}.json", self.name, &self.instance[..8])
    }
}

/// A peer this install's person pinned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub card: Card,
    pub pinned_at: i64,
    /// How it was pinned, in words (`card, fingerprint confirmed`).
    pub how: String,
}

/// Pin the peer `card` (after the person has confirmed its fingerprint): `peers/<name>@<id8>.json`. A peer with that
/// install id that is pinned already is [`Error::Exists`] and is left as it is.
pub fn pin_peer(home: &Home, card: &Card, how: &str, now: i64) -> Result<PathBuf, Error> {
    let dir = home.peers_dir();
    if list_peers(home)?
        .iter()
        .any(|p| p.card.instance == card.instance)
    {
        return Err(Error::Exists {
            path: dir.join(card.file_name()),
        });
    }
    let path = dir.join(card.file_name());
    let mut value = json!({
        "name": card.name,
        "instance": card.instance,
        "key": card.key,
        "agents": [],
        "pinned_at": now,
        "how": how,
    });
    if let Some(seal_key) = &card.seal_key {
        value["seal_key"] = json!(seal_key);
    }
    crate::secret::create_secret(&path, value.to_string().as_bytes())?;
    Ok(path)
}

/// Forget the peer with install id `instance`. [`Error::NotFound`] when none is pinned.
pub fn unpin_peer(home: &Home, instance: &str) -> Result<(), Error> {
    let mut found = false;
    for (path, peer) in peer_files(home)? {
        if peer.card.instance == instance {
            fs::remove_file(&path).map_err(io("removing", &path))?;
            found = true;
        }
    }
    found.then_some(()).ok_or(Error::NotFound)
}

/// Every pinned peer, by file name.
pub fn list_peers(home: &Home) -> Result<Vec<Peer>, Error> {
    Ok(peer_files(home)?
        .into_iter()
        .map(|(_, peer)| peer)
        .collect())
}

fn peer_files(home: &Home) -> Result<Vec<(PathBuf, Peer)>, Error> {
    let dir = home.peers_dir();
    let mut names = Vec::new();
    for entry in fs::read_dir(&dir).map_err(io("listing", &dir))? {
        let entry = entry.map_err(io("listing", &dir))?;
        if let Some(name) = entry.file_name().to_str().filter(|n| n.ends_with(".json")) {
            names.push(name.to_string());
        }
    }
    names.sort();
    let mut peers = Vec::new();
    for name in names {
        let path = dir.join(&name);
        let bytes = crate::secret::read_secret(&path)?;
        let value: Value =
            serde_json::from_slice(&bytes).map_err(|_| Error::BadKey { path: path.clone() })?;
        let text = |field: &str| value.get(field).and_then(Value::as_str).map(str::to_string);
        let peer = (|| {
            let mut card = json!({ "name": text("name")?, "instance": text("instance")?, "key": text("key")? });
            if let Some(seal_key) = value.get("seal_key") {
                card["seal_key"] = seal_key.clone();
            }
            let card = Card::parse(card.to_string().as_bytes())?;
            Some(Peer { card, pinned_at: value.get("pinned_at")?.as_i64()?, how: text("how")? })
        })()
        .ok_or(Error::BadKey { path: path.clone() })?;
        peers.push((path, peer));
    }
    Ok(peers)
}

/// Whether `typed` is `fingerprint` once the separators and the case are ignored (a person typing it may leave the
/// dashes out or use capitals).
pub fn same_fingerprint(typed: &str, fingerprint: &str) -> bool {
    let plain = |s: &str| {
        s.chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect::<String>()
    };
    let typed = plain(typed);
    typed.len() == 25 && typed == plain(fingerprint)
}
