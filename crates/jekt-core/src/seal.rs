//! Sealed bodies (see `spec/JEKT_V2_PART5_SEALED_BODIES.md`): the text of a message sealed to the receiving install, so a hop
//! that carries it sees the routing fields and a ciphertext. HPKE (RFC 9180), base mode, DHKEM(X25519, HKDF-SHA256),
//! HKDF-SHA256 and ChaCha20-Poly1305. The ciphertext is bound to the envelope it is made for by its additional data.
//!
//! The envelope signature covers the sealed form as it is on the wire; this module only seals and opens the text. A caller
//! decides when to seal (the sender policy) and which key a receiver opens with.

use crate::canonical::canonicalize;
use crate::keys::{b64url, b64url_decode};
use crate::Refusal;
use ed25519_dalek::{SigningKey, VerifyingKey};
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, OpModeR, OpModeS, Serializable};
use serde_json::{json, Value};

/// The `alg` of a sealed body.
pub const ALG: &str = "hpke-x25519-chacha20poly1305-v1";
/// The HPKE `info`.
pub const INFO: &[u8] = b"amx-jekt-v2-seal";
/// The plaintext is padded with spaces to a multiple of this many bytes.
pub const BUCKET: usize = 256;

/// The members of `body.sealed`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    pub alg: String,
    /// The id of the install it is sealed to.
    pub to: String,
    /// The unpadded base64url of the 32-byte encapsulated key.
    pub enc: String,
    /// The unpadded base64url of the ciphertext.
    pub ct: String,
}

impl Sealed {
    /// The object that goes in `body.sealed`.
    pub fn to_value(&self) -> Value {
        json!({ "alg": self.alg, "to": self.to, "enc": self.enc, "ct": self.ct })
    }

    /// Read `body.sealed`: exactly the four string members.
    pub fn from_value(value: &Value) -> Option<Sealed> {
        let members = value.as_object()?;
        if members.len() != 4 {
            return None;
        }
        let text = |name: &str| members.get(name)?.as_str().map(str::to_string);
        Some(Sealed {
            alg: text("alg")?,
            to: text("to")?,
            enc: text("enc")?,
            ct: text("ct")?,
        })
    }
}

/// The envelope fields a sealed body is bound to (the additional authenticated data).
#[derive(Clone, Copy, Debug)]
pub struct Binding<'a> {
    pub created: i64,
    pub from_key: &'a str,
    pub id: &'a str,
    pub to_agent: &'a str,
    pub to_instance: &'a str,
}

impl Binding<'_> {
    fn aad(&self) -> Option<Vec<u8>> {
        let value = json!({
            "created": self.created,
            "from_key": self.from_key,
            "id": self.id,
            "to_agent": self.to_agent,
            "to_instance": self.to_instance,
        });
        canonicalize(&value).ok()
    }
}

/// The X25519 public key an install is sealed to when its card has no `seal_key`: the Montgomery form of its Ed25519 key.
pub fn seal_key_of(install_public: &VerifyingKey) -> [u8; 32] {
    install_public.to_montgomery().to_bytes()
}

/// The X25519 secret that goes with [`seal_key_of`], from the install's Ed25519 key.
pub fn secret_of(install: &SigningKey) -> [u8; 32] {
    install.to_scalar_bytes()
}

/// The rule a plain body's text is held to (part 1, 5.1): no control character other than tab and line feed.
fn text_is_valid(text: &str) -> bool {
    !text
        .chars()
        .any(|c| (c as u32) < 0x20 && c != '\t' && c != '\n')
}

fn padded(text: &str) -> Vec<u8> {
    let mut bytes =
        serde_json::to_vec(&json!({ "text": text })).expect("a string object is serialisable");
    let target = bytes.len().div_ceil(BUCKET) * BUCKET;
    bytes.resize(target, b' ');
    bytes
}

/// Seal `text` to the install whose id is `binding.to_instance` and whose X25519 public key is `recipient`. `None` when the
/// key is not a valid one or the binding has no canonical form.
pub fn seal(text: &str, binding: &Binding<'_>, recipient: &[u8; 32]) -> Option<Sealed> {
    if !text_is_valid(text) {
        return None;
    }
    let public = <X25519HkdfSha256 as hpke::Kem>::PublicKey::from_bytes(recipient).ok()?;
    let (enc, ct) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeS::Base,
        &public,
        INFO,
        &padded(text),
        &binding.aad()?,
    )
    .ok()?;
    Some(Sealed {
        alg: ALG.to_string(),
        to: binding.to_instance.to_string(),
        enc: b64url(&enc.to_bytes()),
        ct: b64url(&ct),
    })
}

/// Open a sealed body with the X25519 secret `secret` of the install it is sealed to (part 5 section 4): an `alg` this
/// implementation does not know is `UnsupportedBody`, a body sealed to another install than `binding.to_instance` is
/// `UnknownRecipient`, and one that does not open, or whose plaintext is not the object of section 2, is `Malformed`.
pub fn open(sealed: &Sealed, binding: &Binding<'_>, secret: &[u8; 32]) -> Result<String, Refusal> {
    if sealed.alg != ALG {
        return Err(Refusal::UnsupportedBody);
    }
    if sealed.to != binding.to_instance {
        return Err(Refusal::UnknownRecipient);
    }
    let bad = Refusal::Malformed;
    let enc = b64url_decode(&sealed.enc).ok_or(bad)?;
    let ct = b64url_decode(&sealed.ct).ok_or(bad)?;
    let enc = <X25519HkdfSha256 as hpke::Kem>::EncappedKey::from_bytes(&enc).map_err(|_| bad)?;
    let private =
        <X25519HkdfSha256 as hpke::Kem>::PrivateKey::from_bytes(secret).map_err(|_| bad)?;
    let aad = binding.aad().ok_or(bad)?;
    let plain = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        &private,
        &enc,
        INFO,
        &ct,
        &aad,
    )
    .map_err(|_| bad)?;
    let end = plain.iter().rposition(|b| *b != b' ').map_or(0, |i| i + 1);
    let value: Value = serde_json::from_slice(&plain[..end]).map_err(|_| bad)?;
    let object = value.as_object().ok_or(bad)?;
    match (object.len(), object.get("text").and_then(Value::as_str)) {
        (1, Some(text)) if text_is_valid(text) => Ok(text.to_string()),
        _ => Err(bad),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn install() -> SigningKey {
        SigningKey::from_bytes(&[11; 32])
    }

    fn binding<'a>() -> Binding<'a> {
        Binding {
            created: 1_790_000_000,
            from_key: "fromkey",
            id: "msg-0000001",
            to_agent: "bob",
            to_instance: "instanceid",
        }
    }

    fn sealed(text: &str) -> Sealed {
        seal(text, &binding(), &seal_key_of(&install().verifying_key())).unwrap()
    }

    #[test]
    fn a_body_sealed_to_an_installs_derived_key_opens_with_its_derived_secret() {
        let s = sealed("the words,\nas written");
        assert_eq!(s.alg, ALG);
        assert_eq!(
            open(&s, &binding(), &secret_of(&install())),
            Ok("the words,\nas written".to_string())
        );
        assert_eq!(Sealed::from_value(&s.to_value()), Some(s));
    }

    #[test]
    fn the_ciphertext_is_a_multiple_of_the_bucket_plus_the_tag() {
        for (len, buckets) in [(10, 1), (230, 1), (260, 2), (600, 3)] {
            let ct = b64url_decode(&sealed(&"a".repeat(len)).ct).unwrap();
            assert_eq!(ct.len(), buckets * BUCKET + 16, "{len} bytes of text");
        }
    }

    #[test]
    fn a_body_that_was_changed_or_moved_does_not_open() {
        let s = sealed("hello");
        let secret = secret_of(&install());
        let mut other_ct = s.clone();
        other_ct.ct = sealed("another").ct;
        assert_eq!(
            open(&other_ct, &binding(), &secret),
            Err(Refusal::Malformed),
            "another body's ciphertext"
        );
        let mut other_enc = s.clone();
        other_enc.enc = sealed("another").enc;
        assert_eq!(
            open(&other_enc, &binding(), &secret),
            Err(Refusal::Malformed)
        );
        for moved in [
            Binding {
                id: "msg-0000002",
                ..binding()
            },
            Binding {
                created: 1,
                ..binding()
            },
            Binding {
                from_key: "other",
                ..binding()
            },
            Binding {
                to_agent: "carol",
                ..binding()
            },
        ] {
            assert_eq!(
                open(&s, &moved, &secret),
                Err(Refusal::Malformed),
                "{moved:?}"
            );
        }
        assert_eq!(
            open(
                &s,
                &Binding {
                    to_instance: "elsewhere",
                    ..binding()
                },
                &secret
            ),
            Err(Refusal::UnknownRecipient)
        );
        assert_eq!(
            open(
                &s,
                &binding(),
                &secret_of(&SigningKey::from_bytes(&[12; 32]))
            ),
            Err(Refusal::Malformed),
            "another install's key"
        );
    }

    #[test]
    fn an_algorithm_it_does_not_know_is_an_unsupported_body() {
        let mut s = sealed("hello");
        s.alg = "hpke-x25519-aes-v2".to_string();
        assert_eq!(
            open(&s, &binding(), &secret_of(&install())),
            Err(Refusal::UnsupportedBody)
        );
    }

    #[test]
    fn text_a_plain_body_would_be_refused_for_is_not_sealed_and_does_not_open() {
        let recipient = seal_key_of(&install().verifying_key());
        assert_eq!(
            seal("a\u{1b}[31mred", &binding(), &recipient),
            None,
            "a control character is not sealed"
        );
        assert!(seal("tab\tand\nnewline", &binding(), &recipient).is_some());
        // A sealer that did not check: the same bytes a receiver must refuse.
        let public = <X25519HkdfSha256 as hpke::Kem>::PublicKey::from_bytes(&recipient).unwrap();
        let mut plain = serde_json::to_vec(&json!({ "text": "a\u{1b}[31mred" })).unwrap();
        plain.resize(BUCKET, b' ');
        let (enc, ct) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
            &OpModeS::Base,
            &public,
            INFO,
            &plain,
            &binding().aad().unwrap(),
        )
        .unwrap();
        let sealed = Sealed {
            alg: ALG.to_string(),
            to: "instanceid".to_string(),
            enc: b64url(&enc.to_bytes()),
            ct: b64url(&ct),
        };
        assert_eq!(
            open(&sealed, &binding(), &secret_of(&install())),
            Err(Refusal::Malformed)
        );
    }

    #[test]
    fn the_sealed_object_has_exactly_four_members() {
        let mut value = sealed("hello").to_value();
        value["extra"] = json!("x");
        assert_eq!(Sealed::from_value(&value), None);
        assert_eq!(Sealed::from_value(&json!({ "alg": ALG })), None);
    }
}
