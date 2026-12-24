//! Contact requests (see `spec/JEKT_V2_3_CONTACT_REQUESTS.md`): a signed introduction from someone the receiving person does
//! not know. A receiver files it for its person and never gives it to an agent. This module holds the form of a request and of
//! the answer to it, the stamp, the proof of an invitation and the order of the receiver's checks; what a sealed body holds is
//! [`crate::contact_body`]'s. The Secure Lobby that keeps what was filed, the invitations, the contacts and the limits are the
//! machine's.

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::contact_body::shown_agent_ok;
pub use crate::contact_body::{Answer, Introduction, MAX_ADDRESS_CHARS, MAX_ANSWER_AGENTS};
use crate::envelope::{self, valid_id, Envelope, Kind, Priority, Reply, Tier, VerifyOptions};
use crate::{canonical, cert, keys, Refusal};

/// The recipient of every contact request. A name that begins with `_` is handled by the receiving machine and is no agent's.
pub const RECIPIENT: &str = "_contact";
/// Longest name a sender gives, in characters.
pub const MAX_NAME_CHARS: usize = 64;
/// Longest introduction, in characters.
pub const MAX_INTRO_CHARS: usize = 500;
/// The size a receiver SHOULD refuse a request over, before it parses it.
pub const MAX_REQUEST_BYTES: usize = 8 * 1024;
/// The most bits a stamp may claim or a receiver may ask for.
pub const MAX_STAMP_BITS: u32 = 32;
/// Domain prefix of a stamp's hash.
pub const STAMP_DOMAIN: &str = "jekt-contact-stamp-v1";
/// Domain of the key made from an invitation's secret.
pub const INVITE_KEY_DOMAIN: &str = "jekt-contact-invite-key-v1";
/// Domain of the proof a request carries for an invitation.
pub const INVITE_DOMAIN: &str = "jekt-contact-invite-v1";
/// The fewest bytes of an invitation's secret.
pub const MIN_SECRET_BYTES: usize = 16;

/// The `contact` member of an envelope. What a person reads is not here: it is sealed in the body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contact {
    #[serde(rename = "type")]
    pub kind: ContactType,
    /// The sender's instance public key, unpadded base64url. The receiver of a request has no other way to it, and checks the
    /// certificate beside the envelope against it; `from.instance` is its id.
    pub instance_key: String,
    /// An answer only: the id of the request it answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<String>,
    /// A request only: proof that the sender holds the secret of an invitation the receiving person made
    /// ([`invitation_proof`]). The secret itself is never sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite: Option<String>,
    /// A request only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stamp: Option<Stamp>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContactType {
    Request,
    Answer,
}

/// A small proof of work: SHA-256 over the request's binding and `nonce` begins with `bits` zero bits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stamp {
    pub bits: u32,
    pub nonce: String,
}

/// A request a receiver may file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filed {
    /// The sender's claimed name.
    pub name: String,
    pub intro: String,
    /// The key to seal an answer to, when the sender gave one.
    pub seal_key: Option<String>,
    /// It proved a live invitation. It still waits for the person.
    pub invited: bool,
    /// The zero bits its stamp really has; 0 with no stamp.
    pub stamp_bits: u32,
}

/// Characters that hide or reorder text on a screen: the invisible and bidirectional controls. The two joiners (U+200C,
/// U+200D) are not among them: several scripts are not written correctly without them.
pub(crate) fn hides(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{200B}' | '\u{200E}' | '\u{200F}' | '\u{2028}'..='\u{202E}'
        | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206F}' | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}' | '\u{E0000}'..='\u{E007F}')
}

impl Contact {
    fn instance_key_bytes(&self) -> Option<[u8; 32]> {
        keys::b64url_decode(&self.instance_key)?.try_into().ok()
    }

    /// The bounds on the member itself (the specification, sections 5.1 and 8.2).
    pub fn well_formed(&self) -> bool {
        let invite_ok = self
            .invite
            .as_deref()
            .is_none_or(|i| keys::b64url_decode(i).is_some_and(|proof| proof.len() == 32));
        let stamp_ok = self.stamp.as_ref().is_none_or(|s| {
            (1..=MAX_STAMP_BITS).contains(&s.bits)
                && (1..=64).contains(&s.nonce.len())
                && s.nonce
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        });
        let of_its_kind = match self.kind {
            ContactType::Request => self.request.is_none(),
            ContactType::Answer => {
                self.request.as_deref().is_some_and(valid_id)
                    && self.invite.is_none()
                    && self.stamp.is_none()
            }
        };
        of_its_kind && invite_ok && stamp_ok && self.instance_key_bytes().is_some()
    }
}

/// The rules of section 5.1 for an envelope that has a `contact` member. Its body is sealed, and everything that could carry
/// a second piece of text to the person, or anything to an agent, is refused.
pub(crate) fn validate(envelope: &Envelope) -> Result<(), Refusal> {
    let Some(contact) = &envelope.contact else {
        return Ok(());
    };
    let plain = envelope.crit.iter().flatten().any(|c| c == "contact")
        && envelope.to.agent == RECIPIENT
        && envelope.to.instance.is_some()
        && envelope.body.sealed.is_some()
        && envelope.body.text.is_empty()
        && envelope.kind == Kind::Info
        && envelope.reply == Reply::Never
        && envelope.priority == Priority::Normal
        && envelope.tier == Tier::Info
        && envelope.reply_by.is_none()
        && envelope.task.is_none()
        && envelope.thread.is_none()
        && envelope.in_reply_to.is_none()
        && envelope.service.is_none()
        && envelope.files.is_none()
        && envelope.quote.is_none()
        && envelope.seq.is_none()
        && envelope.chain.is_none()
        && envelope.action.is_none();
    let of_the_instance = contact
        .instance_key_bytes()
        .is_some_and(|key| keys::instance_id(&key) == envelope.from.instance);
    if plain && of_the_instance && shown_agent_ok(&envelope.from.agent) && contact.well_formed() {
        Ok(())
    } else {
        Err(Refusal::Malformed)
    }
}

fn leading_zero_bits(hash: &[u8]) -> u32 {
    let mut bits = 0;
    for byte in hash {
        bits += byte.leading_zeros();
        if *byte != 0 {
            break;
        }
    }
    bits
}

/// The zero bits of the stamp hash for this nonce. The sender's key is in it, so that one stamp is worth nothing to another.
pub fn stamp_bits(
    receiver_instance: &str,
    from_key: &str,
    id: &str,
    created: i64,
    nonce: &str,
) -> u32 {
    let hour = created.div_euclid(3600).to_string();
    let mut hash = Sha256::new();
    for (i, part) in [STAMP_DOMAIN, receiver_instance, from_key, id, &hour, nonce]
        .into_iter()
        .enumerate()
    {
        if i > 0 {
            hash.update([0u8]);
        }
        hash.update(part.as_bytes());
    }
    leading_zero_bits(&hash.finalize())
}

/// Find a stamp of at least `bits` bits. `None` when `bits` is 0 or over [`MAX_STAMP_BITS`].
pub fn make_stamp(
    receiver_instance: &str,
    from_key: &str,
    id: &str,
    created: i64,
    bits: u32,
) -> Option<Stamp> {
    if !(1..=MAX_STAMP_BITS).contains(&bits) {
        return None;
    }
    (0u64..).find_map(|n| {
        let nonce = keys::b64url(&n.to_be_bytes());
        (stamp_bits(receiver_instance, from_key, id, created, &nonce) >= bits)
            .then_some(Stamp { bits, nonce })
    })
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut padded = [0u8; BLOCK];
    if key.len() > BLOCK {
        padded[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        padded[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(padded.map(|b| b ^ 0x36));
    inner.update(message);
    let mut outer = Sha256::new();
    outer.update(padded.map(|b| b ^ 0x5c));
    outer.update(inner.finalize());
    outer.finalize().into()
}

/// The key both sides compute proofs with. A receiver keeps this, sealed as it seals its other secrets, and not the secret.
/// `None` for a secret of fewer than [`MIN_SECRET_BYTES`] bytes.
pub fn invitation_key(secret: &[u8]) -> Option<[u8; 32]> {
    (secret.len() >= MIN_SECRET_BYTES).then(|| hmac_sha256(secret, INVITE_KEY_DOMAIN.as_bytes()))
}

/// What a proof is made over: the domain, the receiver, the sender's key, the message id and the digest of the whole envelope
/// without the proof, each behind its length, so that no two sets of fields give the same bytes.
fn proof_input(envelope: &Value) -> Option<Vec<u8>> {
    let mut rest = envelope.clone();
    rest.get_mut("contact")?.as_object_mut()?.remove("invite");
    let digest = Sha256::digest(canonical::canonicalize(&rest).ok()?);
    let receiver = rest.get("to")?.get("instance")?.as_str()?;
    let from_key = rest.get("from")?.get("key")?.as_str()?;
    let id = rest.get("id")?.as_str()?;
    let mut out = Vec::new();
    for part in [
        INVITE_DOMAIN.as_bytes(),
        receiver.as_bytes(),
        from_key.as_bytes(),
        id.as_bytes(),
        digest.as_slice(),
    ] {
        out.extend_from_slice(&u32::try_from(part.len()).ok()?.to_be_bytes());
        out.extend_from_slice(part);
    }
    Some(out)
}

/// The proof for this envelope, as it is put in `contact.invite`. Make it last: it covers every other field, the stamp
/// included. `None` for a value that is not an envelope with a `contact` member and a `to.instance`.
pub fn invitation_proof(key: &[u8; 32], envelope: &Value) -> Option<String> {
    Some(keys::b64url(&hmac_sha256(key, &proof_input(envelope)?)))
}

/// Whether the received envelope carries the proof made with `key`. Give it the envelope as received, not one written again
/// from its fields. The comparison does not stop at the first difference.
pub fn proves(key: &[u8; 32], envelope: &Value) -> bool {
    let shown = envelope
        .get("contact")
        .and_then(|c| c.get("invite"))
        .and_then(Value::as_str)
        .and_then(keys::b64url_decode);
    match (shown, proof_input(envelope)) {
        (Some(shown), Some(input)) if shown.len() == 32 => {
            let expected = hmac_sha256(key, &input);
            shown
                .iter()
                .zip(expected)
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0
        }
        _ => false,
    }
}

/// The agent key the message's certificate gives, when that certificate is the instance's and `from` is of that instance.
fn certified_key(wire: &Value, instance_key: &[u8; 32]) -> Result<VerifyingKey, Refusal> {
    let envelope = wire.get("envelope").ok_or(Refusal::Malformed)?;
    let from = |name: &str| envelope.get("from")?.get(name)?.as_str();
    if from("instance") != Some(keys::instance_id(instance_key).as_str()) {
        return Err(Refusal::NotCertified);
    }
    let instance_key = VerifyingKey::from_bytes(instance_key).map_err(|_| Refusal::NotCertified)?;
    let (Some(agent), Some(key_id)) = (from("agent"), from("key")) else {
        return Err(Refusal::Malformed);
    };
    let agent_key: [u8; 32] = wire
        .get("cert")
        .and_then(|c| cert::check_cert(c, &instance_key, agent, key_id))
        .and_then(|c| keys::b64url_decode(&c.public))
        .and_then(|k| k.try_into().ok())
        .ok_or(Refusal::NotCertified)?;
    VerifyingKey::from_bytes(&agent_key).map_err(|_| Refusal::NotCertified)
}

/// Verify a request or an answer from a sender this machine has no key for. The message brings what is needed: the instance
/// key in `contact`, and beside the envelope the certificate that instance made for the agent key. This shows that the keys
/// belong together and that the message is theirs, and nothing about who holds them.
pub fn verify(wire: &Value, options: &VerifyOptions) -> Result<Envelope, Refusal> {
    let instance_key: [u8; 32] = wire
        .get("envelope")
        .and_then(|e| e.get("contact")?.get("instance_key")?.as_str())
        .and_then(keys::b64url_decode)
        .and_then(|k| k.try_into().ok())
        .ok_or(Refusal::Malformed)?;
    envelope::verify(wire, &certified_key(wire, &instance_key)?, options)
}

/// Verify a message from a contact (section 8.3): `pinned` is the instance key of the live contact it is from, and `None`
/// when there is none, never or no longer, which is answered as a stranger is. Its body must be sealed; the caller opens it
/// with [`Envelope::open_body`] and delivers it within the contact's scope and ceiling.
pub fn verify_message(
    wire: &Value,
    pinned: Option<&[u8; 32]>,
    options: &VerifyOptions,
) -> Result<Envelope, Refusal> {
    let instance_key = pinned.ok_or(Refusal::UnknownRecipient)?;
    let envelope = envelope::verify(wire, &certified_key(wire, instance_key)?, options)?;
    if envelope.contact.is_some() || !shown_agent_ok(&envelope.from.agent) {
        return Err(Refusal::Malformed);
    }
    if envelope.body.sealed.is_none() {
        return Err(Refusal::NotPermitted);
    }
    Ok(envelope)
}

/// The member of an envelope for this machine that is of the kind wanted.
fn member<'a>(
    envelope: &'a Envelope,
    receiver_instance: &str,
    kind: ContactType,
) -> Result<&'a Contact, Refusal> {
    let Some(contact) = &envelope.contact else {
        return Err(Refusal::Malformed);
    };
    validate(envelope)?;
    if envelope.to.instance.as_deref() != Some(receiver_instance) {
        return Err(Refusal::UnknownRecipient);
    }
    if contact.kind == kind {
        Ok(contact)
    } else {
        Err(Refusal::Malformed)
    }
}

/// The receiver's checks of section 6 for a request, after the keys, the signature, the field rules and the clock have
/// verified ([`verify`]): it is for this machine, it shows a live invitation or the stamp asked for, and its introduction
/// opens with `secret`, the X25519 secret of this install. `invitation` is called only for a request that carries a proof: it
/// says whether a live invitation of this machine [`proves`] it. The caller uses that invitation up in the same step that
/// files the request, and not when this refuses it.
pub fn check(
    envelope: &Envelope,
    receiver_instance: &str,
    required_bits: u32,
    secret: &[u8; 32],
    invitation: impl FnOnce() -> bool,
) -> Result<Filed, Refusal> {
    let contact = member(envelope, receiver_instance, ContactType::Request)?;
    let bits = contact.stamp.as_ref().map_or(0, |s| {
        stamp_bits(
            receiver_instance,
            &envelope.from.key,
            &envelope.id,
            envelope.created,
            &s.nonce,
        )
    });
    let invited = contact.invite.is_some() && invitation();
    if !invited && bits < required_bits {
        return Err(Refusal::NotPermitted);
    }
    let introduction = Introduction::open(envelope, secret)?;
    Ok(Filed {
        name: introduction.name,
        intro: introduction.intro,
        seal_key: introduction.seal_key,
        invited,
        stamp_bits: bits,
    })
}

/// What a machine still waits for of one request, from one instance. A request that has closed has no standing: cancelled,
/// or its contact revoked or blocked, or answered and no contact left of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// Sent and not yet answered: an answer makes the contact, and closes this.
    Outstanding,
    /// A contact made from that request: an answer updates where and whom to write, and nothing else.
    Contact,
}

/// The checks for an answer (sections 6 and 8.2), after [`verify`]. `standing` is given the sending instance's id and the id
/// of the request answered, and says what this machine waits for of them. `None` is an answer nothing waits for, which is
/// dropped; otherwise the answer comes with what it may do.
pub fn check_answer(
    envelope: &Envelope,
    receiver_instance: &str,
    secret: &[u8; 32],
    standing: impl FnOnce(&str, &str) -> Option<Standing>,
) -> Result<Option<(Standing, Answer)>, Refusal> {
    let contact = member(envelope, receiver_instance, ContactType::Answer)?;
    let request = contact.request.as_deref().ok_or(Refusal::Malformed)?;
    let Some(standing) = standing(&envelope.from.instance, request) else {
        return Ok(None);
    };
    Ok(Some((standing, Answer::open(envelope, secret)?)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::test_support;
    use crate::seal::{seal_key_of, secret_of};

    const NOW: i64 = 1_790_000_000;
    const HERE: &str = "abcdefghijklmnopqrstuvwxy2";
    /// The seed of the receiving install's key, which a request is sealed to.
    const RECEIVER: u8 = 200;

    /// One way to make a request something else.
    type Change = fn(&mut Envelope);

    fn receiver_key() -> [u8; 32] {
        seal_key_of(&test_support::signing_key(RECEIVER).verifying_key())
    }

    fn receiver_secret() -> [u8; 32] {
        secret_of(&test_support::signing_key(RECEIVER))
    }

    fn introduction() -> Introduction {
        Introduction {
            name: "Dana".into(),
            intro: "We met at the meetup.\nMay I write?".into(),
            seal_key: None,
        }
    }

    /// The envelope of a request before its introduction is sealed into it.
    fn unsealed() -> Envelope {
        let mut env = test_support::envelope(NOW);
        env.to.agent = RECIPIENT.into();
        env.to.instance = Some(HERE.into());
        env.kind = Kind::Info;
        env.reply = Reply::Never;
        env.body.text = String::new();
        env.contact = Some(Contact {
            kind: ContactType::Request,
            instance_key: public_of(101),
            request: None,
            invite: None,
            stamp: None,
        });
        env.crit = Some(vec!["contact".into()]);
        env
    }

    fn request() -> Envelope {
        let mut env = unsealed();
        introduction().seal_into(&mut env, &receiver_key()).unwrap();
        env
    }

    /// A request whose sealed text is `text`, sealed by someone who did not check it.
    fn request_holding(text: &str) -> Envelope {
        let mut env = unsealed();
        env.body.text = text.into();
        env.seal_body(&receiver_key()).unwrap();
        env
    }

    fn filed(env: &Envelope, bits: u32, invitation: bool) -> Result<Filed, Refusal> {
        check(env, HERE, bits, &receiver_secret(), || invitation)
    }

    /// `test_support::sender(1)` is of the instance whose key has seed 101.
    fn public_of(seed: u8) -> String {
        keys::b64url(&test_support::signing_key(seed).verifying_key().to_bytes())
    }

    fn contact_of(env: &mut Envelope) -> &mut Contact {
        env.contact.as_mut().unwrap()
    }

    const SECRET: [u8; 16] = [42; 16];

    /// The request as it arrives, with the proof made with `key` in it.
    fn invited(env: &Envelope, key: &[u8; 32]) -> Value {
        let mut value = env.to_value();
        value["contact"]["invite"] = Value::String(invitation_proof(key, &value).unwrap());
        value
    }

    #[test]
    fn a_plain_request_is_well_formed_and_filed() {
        let env = request();
        assert_eq!(env.validate_syntax(), Ok(()));
        let got = filed(&env, 0, false).unwrap();
        assert_eq!(got.name, "Dana");
        assert_eq!(got.intro, introduction().intro);
        assert!(!got.invited);
        assert_eq!(got.stamp_bits, 0);
        let wire = env.to_value().to_string();
        assert!(
            !wire.contains("Dana") && !wire.contains("meetup"),
            "a carrier reads neither"
        );
    }

    #[test]
    fn a_request_that_could_carry_anything_else_is_malformed() {
        let changes: [(&str, Change); 17] = [
            ("not in crit", |e| e.crit = None),
            ("another recipient", |e| e.to.agent = "bob".into()),
            ("no instance", |e| e.to.instance = None),
            ("a plain body", |e| e.body.sealed = None),
            ("work", |e| e.kind = Kind::Work),
            ("a reply asked", |e| e.reply = Reply::Optional),
            ("urgent", |e| e.priority = Priority::Urgent),
            ("coord", |e| e.tier = Tier::Coord),
            ("task", |e| e.task = Some("read this".into())),
            ("thread", |e| e.thread = Some("msg-0000002".into())),
            ("in_reply_to", |e| {
                e.in_reply_to = Some("msg-0000002".into())
            }),
            ("files", |e| e.files = Some(Vec::new())),
            ("quote", |e| e.quote = Some(serde_json::json!({}))),
            ("seq", |e| e.seq = Some(1)),
            ("chain", |e| e.chain = Some(serde_json::json!({}))),
            ("a request that names a request", |e| {
                contact_of(e).request = Some("msg-0000002".into())
            }),
            ("an answer with no request", |e| {
                contact_of(e).kind = ContactType::Answer
            }),
        ];
        for (what, change) in changes {
            let mut env = request();
            change(&mut env);
            assert_eq!(env.validate_syntax(), Err(Refusal::Malformed), "{what}");
        }
    }

    #[test]
    fn text_that_hides_or_reorders_is_refused_and_the_joiners_are_not() {
        for c in [
            '\u{202E}',
            '\u{2066}',
            '\u{200B}',
            '\u{FEFF}',
            '\u{E0041}',
            '\t',
            '\u{9b}',
        ] {
            let name = Introduction {
                name: format!("Da{c}na"),
                ..introduction()
            };
            let intro = Introduction {
                intro: format!("hi{c}"),
                ..introduction()
            };
            for bad in [name, intro] {
                let text = serde_json::to_string(&bad).unwrap();
                assert_eq!(
                    filed(&request_holding(&text), 0, false),
                    Err(Refusal::Malformed),
                    "U+{:04X}",
                    c as u32
                );
                assert_eq!(bad.seal_into(&mut unsealed(), &receiver_key()), None);
            }
        }
        let joined = Introduction {
            intro: "می\u{200C}خواهم".into(),
            ..introduction()
        };
        assert_eq!(joined.seal_into(&mut unsealed(), &receiver_key()), Some(()));
    }

    #[test]
    fn a_sending_agent_s_name_is_one_a_person_can_be_shown() {
        for agent in [
            "_dana",
            " _dana",
            "da\u{202E}na",
            "da\u{200B}na",
            "da\u{85}na",
            "da\u{9B}na",
            "  ",
        ] {
            let mut env = request();
            env.from.agent = agent.into();
            assert_eq!(env.validate_syntax(), Err(Refusal::Malformed), "{agent:?}");
        }
    }

    #[test]
    fn an_introduction_keeps_its_bounds() {
        let long = |n: usize| Introduction {
            intro: "é".repeat(n),
            ..introduction()
        };
        let mut env = unsealed();
        long(MAX_INTRO_CHARS)
            .seal_into(&mut env, &receiver_key())
            .unwrap();
        assert!(filed(&env, 0, false).is_ok());
        for text in [
            serde_json::to_string(&long(MAX_INTRO_CHARS + 1)).unwrap(),
            r#"{"name":"  ","intro":""}"#.into(),
            format!(
                r#"{{"name":"{}","intro":""}}"#,
                "n".repeat(MAX_NAME_CHARS + 1)
            ),
            r#"{"name":"Dana"}"#.into(),
            r#"{"name":"Dana","intro":"","link":"https://example.com"}"#.into(),
            r#"{"name":"Dana","intro":"","seal_key":"AAAA"}"#.into(),
            "May I write?".into(),
        ] {
            assert_eq!(
                filed(&request_holding(&text), 0, false),
                Err(Refusal::Malformed),
                "{text}"
            );
        }
    }

    #[test]
    fn a_request_sealed_to_another_key_is_not_filed() {
        let mut env = unsealed();
        let other = seal_key_of(&test_support::signing_key(9).verifying_key());
        introduction().seal_into(&mut env, &other).unwrap();
        assert_eq!(filed(&env, 0, true), Err(Refusal::Malformed));
    }

    #[test]
    fn a_stamp_counts_only_for_its_own_receiver_sender_and_message() {
        let mut env = request();
        let stamp = make_stamp(HERE, &env.from.key, &env.id, env.created, 12).unwrap();
        let nonce = stamp.nonce.clone();
        contact_of(&mut env).stamp = Some(stamp);
        assert!(filed(&env, 12, false).unwrap().stamp_bits >= 12);
        assert!(stamp_bits(HERE, &env.from.key, &env.id, env.created, &nonce) >= 12);
        assert!(stamp_bits(HERE, "another-key", &env.id, env.created, &nonce) < 12);
        assert!(stamp_bits(HERE, &env.from.key, "msg-0000009", env.created, &nonce) < 12);
        assert!(stamp_bits(HERE, &env.from.key, &env.id, env.created + 3600, &nonce) < 12);
        assert_eq!(
            make_stamp(HERE, &env.from.key, &env.id, env.created, 0),
            None
        );
    }

    #[test]
    fn without_the_stamp_asked_for_or_a_live_invitation_nothing_is_filed() {
        let mut env = request();
        assert_eq!(filed(&env, 12, false), Err(Refusal::NotPermitted));
        contact_of(&mut env).invite = Some("A".repeat(43));
        assert_eq!(filed(&env, 12, false), Err(Refusal::NotPermitted));
        assert!(filed(&env, 12, true).unwrap().invited);
        // With no stamp asked for, a proof of no live invitation files the request like any other.
        assert!(!filed(&env, 0, false).unwrap().invited);
        // A request with no proof is never asked about, so no invitation is used up by it.
        contact_of(&mut env).invite = None;
        let got = check(&env, HERE, 0, &receiver_secret(), || {
            panic!("nothing to prove")
        });
        assert!(!got.unwrap().invited);
    }

    #[test]
    fn a_proof_holds_for_the_request_it_was_made_for_and_no_other() {
        let key = invitation_key(&SECRET).unwrap();
        let env = request();
        let value = invited(&env, &key);
        assert!(proves(&key, &value));
        assert!(
            !proves(&invitation_key(&[43; 16]).unwrap(), &value),
            "another invitation"
        );
        let proof = value["contact"]["invite"].clone();
        let changes: [(&str, Change); 5] = [
            ("another sender key", |e| {
                e.from.key = keys::key_id(&[1; 32])
            }),
            ("another receiver", |e| {
                e.to.instance = Some("abcdefghijklmnopqrstuvwxy3".into())
            }),
            ("another message", |e| e.id = "msg-0000009".into()),
            ("another body", |e| {
                e.body = request().body;
            }),
            ("another time", |e| e.created += 1),
        ];
        for (what, change) in changes {
            let mut other = env.clone();
            change(&mut other);
            let mut copied = other.to_value();
            copied["contact"]["invite"] = proof.clone();
            assert!(!proves(&key, &copied), "{what}");
        }
        assert!(!proves(&key, &env.to_value()), "no proof at all");
        assert_eq!(invitation_key(&[42; 15]), None, "a secret under 128 bits");
    }

    /// The request as sent: signed, with the certificate the instance of seed `by` made beside it.
    fn wire_of(env: &Envelope, by: u8) -> Value {
        let agent = test_support::signing_key(1);
        let mut wire = envelope::sign(env, &agent).unwrap().to_value();
        let made = cert::make_cert(
            &test_support::signing_key(by),
            &env.from.agent,
            &agent.verifying_key().to_bytes(),
            NOW,
        );
        wire["cert"] = made.to_value();
        wire
    }

    #[test]
    fn a_stranger_is_verified_only_with_keys_that_belong_together() {
        let options = VerifyOptions::new(NOW);
        let env = request();
        assert!(verify(&wire_of(&env, 101), &options).is_ok());
        let mut bare = wire_of(&env, 101);
        bare.as_object_mut().unwrap().remove("cert");
        assert_eq!(verify(&bare, &options), Err(Refusal::NotCertified));
        assert_eq!(
            verify(&wire_of(&env, 102), &options),
            Err(Refusal::NotCertified),
            "another install's certificate"
        );
        let mut other = wire_of(&env, 101);
        other["envelope"]["contact"]["instance_key"] = Value::String(public_of(102));
        assert_eq!(verify(&other, &options), Err(Refusal::NotCertified));
        let mut altered = wire_of(&env, 101);
        altered["envelope"]["body"] = request().to_value()["body"].clone();
        assert_eq!(verify(&altered, &options), Err(Refusal::SignatureInvalid));
        let mut mismatched = request();
        contact_of(&mut mismatched).instance_key = public_of(102);
        assert_eq!(mismatched.validate_syntax(), Err(Refusal::Malformed));
    }

    #[test]
    fn the_secret_is_not_in_the_request() {
        let key = invitation_key(&SECRET).unwrap();
        let text = invited(&request(), &key).to_string();
        assert!(!text.contains(&keys::b64url(&SECRET)));
        assert!(!text.contains(&keys::b64url(&key)));
    }

    #[test]
    fn a_request_for_another_machine_is_not_filed_here() {
        let env = request();
        assert_eq!(
            check(
                &env,
                "abcdefghijklmnopqrstuvwxy3",
                0,
                &receiver_secret(),
                || false
            ),
            Err(Refusal::UnknownRecipient)
        );
        let mut plain = request();
        plain.contact = None;
        assert_eq!(filed(&plain, 0, false), Err(Refusal::Malformed));
    }

    fn answer() -> Answer {
        Answer {
            name: "Robin".into(),
            agents: vec!["front".into()],
            address: "addr-1".into(),
            seal_key: None,
        }
    }

    fn answering(payload: &str) -> Envelope {
        let mut env = unsealed();
        contact_of(&mut env).kind = ContactType::Answer;
        contact_of(&mut env).request = Some("req-0000001".into());
        env.body.text = payload.into();
        env.seal_body(&receiver_key()).unwrap();
        env
    }

    #[test]
    fn an_answer_is_read_only_when_it_is_waited_for() {
        let env = answering(&serde_json::to_string(&answer()).unwrap());
        assert_eq!(env.validate_syntax(), Ok(()));
        let secret = receiver_secret();
        let sender = env.from.instance.clone();
        for standing in [Standing::Outstanding, Standing::Contact] {
            let got = check_answer(&env, HERE, &secret, |from, request| {
                (from == sender && request == "req-0000001").then_some(standing)
            });
            assert_eq!(got, Ok(Some((standing, answer()))));
        }
        assert_eq!(check_answer(&env, HERE, &secret, |_, _| None), Ok(None));
        // An answer is not a request, and the other way round.
        assert_eq!(filed(&env, 0, false), Err(Refusal::Malformed));
        assert_eq!(
            check_answer(&request(), HERE, &secret, |_, _| Some(
                Standing::Outstanding
            )),
            Err(Refusal::Malformed)
        );
    }

    #[test]
    fn an_answer_names_agents_and_a_place_to_write_to() {
        let cases = [
            Answer {
                agents: Vec::new(),
                ..answer()
            },
            Answer {
                agents: vec!["a".into(); MAX_ANSWER_AGENTS + 1],
                ..answer()
            },
            Answer {
                agents: vec![String::new()],
                ..answer()
            },
            Answer {
                agents: vec!["_contact".into()],
                ..answer()
            },
            Answer {
                agents: vec!["fr\u{202E}ont".into()],
                ..answer()
            },
            Answer {
                agents: vec!["fr\u{200B}ont".into()],
                ..answer()
            },
            Answer {
                agents: vec!["fr\u{9B}ont".into()],
                ..answer()
            },
            Answer {
                address: String::new(),
                ..answer()
            },
            Answer {
                address: "two words".into(),
                ..answer()
            },
            Answer {
                address: "a".repeat(MAX_ADDRESS_CHARS + 1),
                ..answer()
            },
            Answer {
                name: "Ro\u{202E}bin".into(),
                ..answer()
            },
        ];
        for bad in cases {
            assert_eq!(bad.seal_into(&mut unsealed(), &receiver_key()), None);
            let env = answering(&serde_json::to_string(&bad).unwrap());
            assert_eq!(
                check_answer(&env, HERE, &receiver_secret(), |_, _| Some(
                    Standing::Outstanding
                )),
                Err(Refusal::Malformed),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_contacts_message_is_sealed_and_of_the_pinned_instance() {
        let instance = |seed: u8| test_support::signing_key(seed).verifying_key().to_bytes();
        let options = VerifyOptions::new(NOW);
        let mut env = test_support::envelope(NOW);
        env.to.instance = Some(HERE.into());
        assert_eq!(
            verify_message(&wire_of(&env, 101), Some(&instance(101)), &options),
            Err(Refusal::NotPermitted),
            "a plain body"
        );
        env.seal_body(&receiver_key()).unwrap();
        let wire = wire_of(&env, 101);
        let got = verify_message(&wire, Some(&instance(101)), &options).unwrap();
        assert_eq!(got.open_body(&receiver_secret()).unwrap(), "hello");
        assert_eq!(
            verify_message(&wire, Some(&instance(102)), &options),
            Err(Refusal::NotCertified),
            "not the pinned instance"
        );
        assert_eq!(
            verify_message(&wire_of(&request(), 101), Some(&instance(101)), &options),
            Err(Refusal::Malformed),
            "a request is not a message"
        );
        assert_eq!(
            verify_message(&wire, None, &options),
            Err(Refusal::UnknownRecipient),
            "a former contact hears what a stranger does"
        );
    }

    #[test]
    fn a_request_verifies_and_an_unknown_member_in_it_is_refused() {
        let env = request();
        let wire = wire_of(&env, 101);
        assert_eq!(verify(&wire, &VerifyOptions::new(NOW)).unwrap(), env);
        for member in ["link", "name", "intro"] {
            let mut value = env.to_value();
            value["contact"][member] = serde_json::json!("x");
            assert!(
                serde_json::from_value::<Envelope>(value).is_err(),
                "{member}"
            );
        }
    }
}
