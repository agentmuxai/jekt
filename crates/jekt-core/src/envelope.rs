//! The envelope, its signature, and the checks a receiver makes before it builds a marker (part 1, sections 5.1 to 5.3).
//!
//! Checks that need what only the caller has stay with the caller: that the key is certified for the sending agent by the
//! sending instance (part 1, 5.3 step 2), that the id was not delivered before (step 5) and that the recipient is on this
//! machine (step 7). [`verify`] does the rest, on the received JSON itself, so a field this build does not know is still
//! covered by the signature.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

use crate::canonical::{self, CanonError};
use crate::error::Refusal;
use crate::keys;
use crate::{domain_bytes, ENVELOPE_VERSION, MAX_EXPIRY_SECS, MAX_WIRE_BYTES, SIGN_DOMAIN};

/// Fields this implementation understands: a name in `crit` that is not one of these is refused.
pub const KNOWN_FIELDS: [&str; 25] = [
    "v",
    "id",
    "from",
    "to",
    "created",
    "expires",
    "kind",
    "reply",
    "reply_by",
    "priority",
    "tier",
    "task",
    "thread",
    "in_reply_to",
    "receipt",
    "service",
    "body",
    "files",
    "quote",
    "attempt",
    "seq",
    "chain",
    "action",
    "contact",
    "crit",
];

/// Longest name of an agent, in characters.
pub const MAX_NAME_CHARS: usize = 128;
/// Smallest and largest `attempt` an envelope may carry (2.1, section 3).
pub const MIN_ATTEMPT_FIELD: u64 = 2;
pub const MAX_ATTEMPT_FIELD: u64 = 64;
/// Longest `task`, in characters.
pub const MAX_TASK_CHARS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sender {
    pub agent: String,
    /// The sending agent key's identifier ([`keys::key_id`]).
    pub key: String,
    /// The sending instance's identifier ([`keys::instance_id`]).
    pub instance: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recipient {
    pub agent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Work,
    Info,
    Question,
    Result,
    Status,
}

impl Kind {
    /// The reply expectation a sender gets when it names none (part 1, 7.2).
    pub fn default_reply(self) -> Reply {
        match self {
            Kind::Work => Reply::Optional,
            Kind::Question => Reply::Required,
            Kind::Info | Kind::Status | Kind::Result => Reply::Never,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Work => "work",
            Kind::Info => "info",
            Kind::Question => "question",
            Kind::Result => "result",
            Kind::Status => "status",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reply {
    #[serde(rename = "none")]
    Never,
    #[serde(rename = "optional")]
    Optional,
    #[serde(rename = "required")]
    Required,
}

impl Reply {
    pub fn as_str(self) -> &'static str {
        match self {
            Reply::Never => "none",
            Reply::Optional => "optional",
            Reply::Required => "required",
        }
    }

    /// The reply a marker shows for a message that stated none: `optional` (part 1, 4.3).
    pub fn parse_or_default(text: Option<&str>) -> Reply {
        match text {
            Some("none") => Reply::Never,
            Some("required") => Reply::Required,
            _ => Reply::Optional,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Priority {
    Normal,
    Urgent,
}

impl Priority {
    /// A priority as a marker shows it: `urgent` only for exactly `urgent`, anything else `normal` (part 1, 4.2).
    pub fn normalise(text: &str) -> Priority {
        if text == "urgent" {
            Priority::Urgent
        } else {
            Priority::Normal
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Priority::Normal => "normal",
            Priority::Urgent => "urgent",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    Info,
    Coord,
    Sensitive,
}

/// The body of a message: its text, or (part 5) the text sealed to the receiving install. On the wire it is `{ "text": ... }` or
/// `{ "sealed": { ... } }`; a sealed body has no text until it is opened ([`Envelope::open_body`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Body {
    pub text: String,
    pub sealed: Option<crate::seal::Sealed>,
}

impl Serialize for Body {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match &self.sealed {
            Some(sealed) => {
                serde_json::json!({ "sealed": sealed.to_value() }).serialize(serializer)
            }
            None => serde_json::json!({ "text": self.text }).serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for Body {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Body, D::Error> {
        let value = Value::deserialize(deserializer)?;
        let members = value
            .as_object()
            .filter(|m| m.len() == 1)
            .ok_or_else(|| de::Error::custom("not a body"))?;
        if let Some(text) = members.get("text").and_then(Value::as_str) {
            return Ok(Body {
                text: text.to_string(),
                sealed: None,
            });
        }
        match members
            .get("sealed")
            .and_then(crate::seal::Sealed::from_value)
        {
            Some(sealed) => Ok(Body {
                text: String::new(),
                sealed: Some(sealed),
            }),
            None => Err(de::Error::custom("not a body")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

/// An envelope (part 1, 5.1). Fields not listed here, in a received message, are ignored unless named in `crit`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub v: u64,
    pub id: String,
    pub from: Sender,
    pub to: Recipient,
    pub created: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<i64>,
    pub kind: Kind,
    pub reply: Reply,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_by: Option<i64>,
    pub priority: Priority,
    pub tier: Tier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_reply_to: Option<String>,
    /// `true`: the sender's machine takes receipts for this message (part 1, 7.4), so the receiving machine may send them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<bool>,
    /// The name of the service that sent this (part 4): the sender is that service and not an agent a person works with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    pub body: Body,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<Vec<FileEntry>>,
    /// An attested quote, kept as received: it is checked on its own ([`crate::quote::check_quote`]) and a bad one does not
    /// refuse the message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quote: Option<Value>,
    /// 2 or more on a resend (2.1, section 3); a hint, never a trust input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<u64>,
    /// The message's number in its conversation (2.1, section 5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    /// A provenance chain (2.2, section 3), kept as received: it is checked on its own ([`crate::chain::check`]) and a bad one
    /// does not refuse the message unless it declares an `action`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<Value>,
    /// A sensitive action the message asks for (2.2, section 6.1): one of [`crate::chain::Action`]'s codes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// A contact request (2.3): a sender the receiving person does not know asks to be heard. A receiver files it and gives
    /// none of it to an agent ([`crate::contact`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact: Option<crate::contact::Contact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crit: Option<Vec<String>>,
}

impl Envelope {
    /// A new envelope with the defaults of part 1, 7.2: `reply` from the kind, `normal` priority, `info` tier.
    pub fn new(
        id: &str,
        from: Sender,
        to: Recipient,
        created: i64,
        kind: Kind,
        text: &str,
    ) -> Envelope {
        Envelope {
            v: ENVELOPE_VERSION,
            id: id.to_string(),
            from,
            to,
            created,
            expires: None,
            kind,
            reply: kind.default_reply(),
            reply_by: None,
            priority: Priority::Normal,
            tier: Tier::Info,
            task: None,
            thread: None,
            in_reply_to: None,
            receipt: None,
            service: None,
            body: Body {
                text: text.to_string(),
                sealed: None,
            },
            files: None,
            quote: None,
            attempt: None,
            seq: None,
            chain: None,
            action: None,
            contact: None,
            crit: None,
        }
    }

    /// What a sealed body is bound to: the fields of this envelope its additional data is made from (part 5 section 2).
    /// `None` when the envelope names no install in `to.instance`.
    pub fn binding(&self) -> Option<crate::seal::Binding<'_>> {
        Some(crate::seal::Binding {
            created: self.created,
            from_key: &self.from.key,
            id: &self.id,
            to_agent: &self.to.agent,
            to_instance: self.to.instance.as_deref()?,
        })
    }

    /// Seal this envelope's text to the install `to.instance` names, whose X25519 public key is `recipient` (part 5): the body
    /// becomes the sealed form, and the envelope is signed after. `None` (nothing changed) when `to.instance` is not set, the
    /// body is already sealed, or the key is not usable.
    pub fn seal_body(&mut self, recipient: &[u8; 32]) -> Option<()> {
        if self.body.sealed.is_some() {
            return None;
        }
        let sealed = crate::seal::seal(&self.body.text, &self.binding()?, recipient)?;
        self.body = Body {
            text: String::new(),
            sealed: Some(sealed),
        };
        Some(())
    }

    /// The text of the body: as it is, or opened with the X25519 secret of the install it was sealed to (part 5 section 4).
    pub fn open_body(&self, secret: &[u8; 32]) -> Result<String, Refusal> {
        match &self.body.sealed {
            None => Ok(self.body.text.clone()),
            Some(sealed) => {
                crate::seal::open(sealed, &self.binding().ok_or(Refusal::Malformed)?, secret)
            }
        }
    }

    /// The envelope as the JSON value that is signed.
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).expect("an envelope is always serialisable")
    }

    /// Every bound on the fields that does not depend on the clock (part 1, 5.3 steps 1 and 6, and 7.3 items 3 and 4).
    pub fn validate_syntax(&self) -> Result<(), Refusal> {
        let bad = Refusal::Malformed;
        if self.v != ENVELOPE_VERSION {
            return Err(Refusal::UnsupportedVersion);
        }
        if !valid_id(&self.id) {
            return Err(bad);
        }
        for linked in [&self.thread, &self.in_reply_to].into_iter().flatten() {
            if !valid_id(linked) {
                return Err(bad);
            }
        }
        if !valid_name(&self.from.agent) || !valid_name(&self.to.agent) {
            return Err(bad);
        }
        if keys::b64url_decode(&self.from.key).map(|k| k.len()) != Some(32) {
            return Err(bad);
        }
        if !valid_instance_id(&self.from.instance)
            || !self.to.instance.as_deref().is_none_or(valid_instance_id)
        {
            return Err(bad);
        }
        if self.created < 0 {
            return Err(bad);
        }
        if let Some(expires) = self.expires {
            if expires <= self.created || expires > self.created.saturating_add(MAX_EXPIRY_SECS) {
                return Err(bad);
            }
        }
        match self.reply_by {
            Some(by) if self.reply != Reply::Required || by <= self.created => return Err(bad),
            _ => {}
        }
        if let Some(task) = &self.task {
            if task.is_empty() || task.chars().count() > MAX_TASK_CHARS || has_control(task) {
                return Err(bad);
            }
        }
        if self
            .body
            .text
            .chars()
            .any(|c| (c as u32) < 0x20 && c != '\t' && c != '\n')
        {
            return Err(bad);
        }
        if let Some(sealed) = &self.body.sealed {
            if self.to.instance.as_deref() != Some(sealed.to.as_str()) {
                return Err(bad);
            }
        }
        for file in self.files.iter().flatten() {
            if !(1..=255).contains(&file.name.chars().count()) || has_control(&file.name) {
                return Err(bad);
            }
            if !(1..=128).contains(&file.sha256.chars().count()) || has_control(&file.sha256) {
                return Err(bad);
            }
        }
        if self
            .attempt
            .is_some_and(|a| !(MIN_ATTEMPT_FIELD..=MAX_ATTEMPT_FIELD).contains(&a))
            || self
                .seq
                .is_some_and(|n| n == 0 || n > canonical::MAX_SAFE_INTEGER)
        {
            return Err(bad);
        }
        if self
            .action
            .as_deref()
            .is_some_and(|a| crate::chain::Action::from_code(a).is_none())
        {
            return Err(bad);
        }
        for name in self.crit.iter().flatten() {
            if !KNOWN_FIELDS.contains(&name.as_str()) {
                return Err(Refusal::UnsupportedCritical);
            }
        }
        crate::contact::validate(self)?;
        self.validate_service()
    }

    /// Part 4 section 2: what an envelope from a service must and must not say.
    fn validate_service(&self) -> Result<(), Refusal> {
        let Some(name) = &self.service else {
            return Ok(());
        };
        if !crate::service::valid_name(name)
            || self.from.agent != *name
            || self.reply != Reply::Never
            || self.receipt.is_some()
            || self.quote.is_some()
        {
            return Err(Refusal::Malformed);
        }
        if !self.crit.iter().flatten().any(|c| c == "service") {
            return Err(Refusal::Malformed);
        }
        Ok(())
    }

    /// The clock rules (part 1, 5.3 step 4): `created` not further ahead than the skew allowance and not older than the
    /// window; `expires` still in the future.
    pub fn check_time(&self, opts: &VerifyOptions) -> Result<(), Refusal> {
        if self.created > opts.now.saturating_add(opts.skew_secs)
            || opts.now.saturating_sub(self.created) > opts.window_secs
        {
            return Err(Refusal::TooOld);
        }
        if self.expires.is_some_and(|e| e <= opts.now) {
            return Err(Refusal::Expired);
        }
        Ok(())
    }
}

fn has_control(text: &str) -> bool {
    text.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7f)
}

pub(crate) fn valid_name(name: &str) -> bool {
    (1..=MAX_NAME_CHARS).contains(&name.chars().count()) && !has_control(name)
}

pub(crate) fn valid_id(id: &str) -> bool {
    (8..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_instance_id(id: &str) -> bool {
    id.len() == 26
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
}

/// The signature object of a wire message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireSignature {
    pub alg: String,
    /// The signing agent key's identifier.
    pub key: String,
    /// Unpadded base64url of the 64-byte signature.
    pub sig: String,
}

/// A message as it travels: the envelope as a JSON value (so a received one keeps fields this build does not know) and its signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedMessage {
    pub envelope: Value,
    pub sig: WireSignature,
    /// A certificate for the signing key, for a transport whose receiver has no other way to find the chain (the mailbox
    /// profile). It is not covered by the signature: a receiver checks it on its own and [`verify`] does not read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<Value>,
}

impl SignedMessage {
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).expect("a signed message is always serialisable")
    }
}

/// Why a message could not be signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignError {
    /// The envelope's `from.key` is not the identifier of the signing key.
    KeyMismatch,
    /// The envelope is out of bounds (part 1, 5.1) or breaks a sender rule.
    Invalid(Refusal),
    /// The envelope has a number that cannot be written canonically.
    Canonical(CanonError),
}

impl std::fmt::Display for SignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignError::KeyMismatch => {
                f.write_str("the envelope names a different key than the one signing")
            }
            SignError::Invalid(r) => write!(f, "the envelope is out of bounds ({r})"),
            SignError::Canonical(e) => {
                write!(f, "the envelope cannot be written canonically ({e})")
            }
        }
    }
}

impl std::error::Error for SignError {}

/// The bytes a signature covers: `amx-jekt-v2`, a line feed, then the canonical envelope.
pub fn signed_bytes(envelope: &Value) -> Result<Vec<u8>, CanonError> {
    Ok(domain_bytes(
        SIGN_DOMAIN,
        &canonical::canonicalize(envelope)?,
    ))
}

/// The hash a receipt names: unpadded base64url SHA-256 of the signed bytes.
pub fn envelope_hash(envelope: &Value) -> Result<String, CanonError> {
    Ok(keys::sha256_b64url(&signed_bytes(envelope)?))
}

/// Sign `envelope` with the sending agent's key.
pub fn sign(envelope: &Envelope, key: &SigningKey) -> Result<SignedMessage, SignError> {
    if envelope.from.key != keys::key_id(&key.verifying_key().to_bytes()) {
        return Err(SignError::KeyMismatch);
    }
    envelope.validate_syntax().map_err(SignError::Invalid)?;
    let value = envelope.to_value();
    let bytes = signed_bytes(&value).map_err(SignError::Canonical)?;
    let signature = key.sign(&bytes);
    Ok(SignedMessage {
        envelope: value,
        sig: WireSignature {
            alg: "ed25519".to_string(),
            key: envelope.from.key.clone(),
            sig: keys::b64url(&signature.to_bytes()),
        },
        cert: None,
    })
}

/// The clock and its allowances for [`verify`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyOptions {
    pub now: i64,
    /// How far ahead of `now` a `created` may be.
    pub skew_secs: i64,
    /// How old a `created` may be.
    pub window_secs: i64,
}

impl VerifyOptions {
    /// v1's loosest windows: five minutes of skew, thirty-five minutes of age.
    pub fn new(now: i64) -> VerifyOptions {
        VerifyOptions {
            now,
            skew_secs: 300,
            window_secs: 2100,
        }
    }
}

/// Check a received message against the key found for `sig.key` (part 1, 5.3 steps 1, 3, 4 and 6) and return its envelope.
pub fn verify(wire: &Value, key: &VerifyingKey, opts: &VerifyOptions) -> Result<Envelope, Refusal> {
    let members = wire.as_object().ok_or(Refusal::Malformed)?;
    // `envelope` and `sig`, and optionally `cert` (not covered by the signature, checked by the caller).
    if members.get("cert").is_some_and(|cert| !cert.is_object()) {
        return Err(Refusal::Malformed);
    }
    let extra = usize::from(members.contains_key("cert"));
    if members.len() != 2 + extra {
        return Err(Refusal::Malformed);
    }
    let envelope_value = members.get("envelope").ok_or(Refusal::Malformed)?;
    let sig_value = members.get("sig").ok_or(Refusal::Malformed)?;
    let envelope_members = envelope_value.as_object().ok_or(Refusal::Malformed)?;
    match envelope_members.get("v") {
        Some(v) if v.as_u64() == Some(ENVELOPE_VERSION) => {}
        // Any other integer in range (the range envelopes are written in), a negative one included, is a version this build
        // does not implement; one beyond it is not an integer this protocol has.
        Some(v) if in_safe_range(v) => return Err(Refusal::UnsupportedVersion),
        _ => return Err(Refusal::Malformed),
    }
    let wire_sig: WireSignature =
        serde_json::from_value(sig_value.clone()).map_err(|_| Refusal::Malformed)?;
    if wire_sig.alg != "ed25519" {
        return Err(Refusal::Malformed);
    }
    // The key and the signature are checked on the JSON as received, before any field is read as a type (part 1, 5.3).
    let from_key = envelope_members
        .get("from")
        .and_then(Value::as_object)
        .and_then(|from| from.get("key"))
        .and_then(Value::as_str)
        .ok_or(Refusal::Malformed)?;
    if wire_sig.key != from_key || wire_sig.key != keys::key_id(&key.to_bytes()) {
        return Err(Refusal::SignatureInvalid);
    }
    let bytes = signed_bytes(envelope_value).map_err(|_| Refusal::Malformed)?;
    let sig_bytes: [u8; 64] = keys::b64url_decode(&wire_sig.sig)
        .and_then(|b| b.try_into().ok())
        .ok_or(Refusal::SignatureInvalid)?;
    key.verify_strict(&bytes, &Signature::from_bytes(&sig_bytes))
        .map_err(|_| Refusal::SignatureInvalid)?;
    check_body_form(envelope_members)?;
    let envelope: Envelope =
        serde_json::from_value(envelope_value.clone()).map_err(|_| Refusal::Malformed)?;
    envelope.validate_syntax()?;
    envelope.check_time(opts)?;
    Ok(envelope)
}

/// The body must be exactly `{ "text": <string> }` or a sealed form with an `alg` this build implements (part 5); any other
/// form is one this build does not implement.
fn check_body_form(envelope: &Map<String, Value>) -> Result<(), Refusal> {
    let body = envelope
        .get("body")
        .ok_or(Refusal::Malformed)?
        .as_object()
        .ok_or(Refusal::Malformed)?;
    let sealed_known = body
        .get("sealed")
        .and_then(crate::seal::Sealed::from_value)
        .is_some_and(|s| s.alg == crate::seal::ALG);
    if body.len() == 1 && (body.get("text").is_some_and(Value::is_string) || sealed_known) {
        Ok(())
    } else {
        Err(Refusal::UnsupportedBody)
    }
}

/// Whether `v` is an integer within +/- (2^53 - 1), the range envelopes are written in.
fn in_safe_range(v: &Value) -> bool {
    let max = canonical::MAX_SAFE_INTEGER;
    v.as_i64().is_some_and(|n| n.unsigned_abs() <= max) || v.as_u64().is_some_and(|n| n <= max)
}

/// Parse a message from the wire, refusing one that is too large, is not JSON, or repeats a member name (a repeated name
/// has no single canonical form).
pub fn parse_wire(bytes: &[u8]) -> Result<Value, Refusal> {
    if bytes.len() > MAX_WIRE_BYTES {
        return Err(Refusal::Malformed);
    }
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let strict = StrictValue::deserialize(&mut de).map_err(|_| Refusal::Malformed)?;
    de.end().map_err(|_| Refusal::Malformed)?;
    Ok(strict.0)
}

struct StrictValue(Value);

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(StrictVisitor).map(StrictValue)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JSON with no repeated member names")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        Ok(Value::from(v))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        Ok(Value::from(v))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("not a finite number"))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_string()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(StrictValue(item)) = seq.next_element()? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some((name, StrictValue(value))) = map.next_entry::<String, StrictValue>()? {
            if out.contains_key(&name) {
                return Err(de::Error::custom("a member name is repeated"));
            }
            out.insert(name, value);
        }
        Ok(Value::Object(out))
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    pub fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    pub fn sender(seed: u8) -> Sender {
        let sk = signing_key(seed);
        let inst = signing_key(seed.wrapping_add(100));
        Sender {
            agent: "alice".to_string(),
            key: keys::key_id(&sk.verifying_key().to_bytes()),
            instance: keys::instance_id(&inst.verifying_key().to_bytes()),
        }
    }

    pub fn envelope(created: i64) -> Envelope {
        Envelope::new(
            "msg-0000001",
            sender(1),
            Recipient {
                agent: "bob".to_string(),
                instance: None,
            },
            created,
            Kind::Work,
            "hello",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use serde_json::json;

    const NOW: i64 = 1_790_000_000;

    fn opts() -> VerifyOptions {
        VerifyOptions::new(NOW)
    }

    fn signed(env: &Envelope) -> Value {
        sign(env, &signing_key(1)).unwrap().to_value()
    }

    fn key() -> VerifyingKey {
        signing_key(1).verifying_key()
    }

    /// `wire` with its signature made again over its (altered) envelope, by the key of `key()`.
    fn resigned(mut wire: Value) -> Value {
        let bytes = signed_bytes(&wire["envelope"]).unwrap();
        let sig = signing_key(1).sign(&bytes);
        wire["sig"]["sig"] = json!(keys::b64url(&sig.to_bytes()));
        wire
    }

    #[test]
    fn a_signed_envelope_verifies_and_comes_back_unchanged() {
        let env = envelope(NOW);
        let got = verify(&signed(&env), &key(), &opts()).unwrap();
        assert_eq!(got, env);
    }

    #[test]
    fn any_field_changed_after_signing_fails() {
        let mut wire = signed(&envelope(NOW));
        wire["envelope"]["body"]["text"] = json!("hullo");
        assert_eq!(
            verify(&wire, &key(), &opts()),
            Err(Refusal::SignatureInvalid)
        );
        let mut wire = signed(&envelope(NOW));
        wire["envelope"]["priority"] = json!("urgent");
        assert_eq!(
            verify(&wire, &key(), &opts()),
            Err(Refusal::SignatureInvalid)
        );
        let mut wire = signed(&envelope(NOW));
        wire["envelope"]["extra"] = json!("added");
        assert_eq!(
            verify(&wire, &key(), &opts()),
            Err(Refusal::SignatureInvalid),
            "an unknown field is covered too"
        );
    }

    #[test]
    fn the_wrong_key_or_a_wrong_key_id_fails() {
        let wire = signed(&envelope(NOW));
        assert_eq!(
            verify(&wire, &signing_key(2).verifying_key(), &opts()),
            Err(Refusal::SignatureInvalid)
        );
        let mut wire = signed(&envelope(NOW));
        wire["sig"]["key"] = json!(keys::key_id(&signing_key(2).verifying_key().to_bytes()));
        assert_eq!(
            verify(&wire, &key(), &opts()),
            Err(Refusal::SignatureInvalid)
        );
    }

    #[test]
    fn signing_with_another_key_than_the_envelope_names_is_refused() {
        assert_eq!(
            sign(&envelope(NOW), &signing_key(2)).unwrap_err(),
            SignError::KeyMismatch
        );
    }

    #[test]
    fn the_domain_prefix_is_part_of_the_signature() {
        let env = envelope(NOW);
        let value = env.to_value();
        let plain = canonical::canonicalize(&value).unwrap();
        let sig = signing_key(1).sign(&plain);
        let mut wire = signed(&env);
        wire["sig"]["sig"] = json!(keys::b64url(&sig.to_bytes()));
        assert_eq!(
            verify(&wire, &key(), &opts()),
            Err(Refusal::SignatureInvalid),
            "a signature without the domain does not verify"
        );
    }

    #[test]
    fn a_version_other_than_two_is_unsupported_and_a_missing_one_is_malformed() {
        let mut wire = signed(&envelope(NOW));
        wire["envelope"]["v"] = json!(3);
        assert_eq!(
            verify(&wire, &key(), &opts()),
            Err(Refusal::UnsupportedVersion)
        );
        let mut wire = signed(&envelope(NOW));
        wire["envelope"].as_object_mut().unwrap().remove("v");
        assert_eq!(verify(&wire, &key(), &opts()), Err(Refusal::Malformed));
    }

    #[test]
    fn shape_errors_are_malformed() {
        let wire = signed(&envelope(NOW));
        let mut extra = wire.clone();
        extra["more"] = json!(1);
        assert_eq!(verify(&extra, &key(), &opts()), Err(Refusal::Malformed));
        let mut no_alg = wire.clone();
        no_alg["sig"]["alg"] = json!("rsa");
        assert_eq!(verify(&no_alg, &key(), &opts()), Err(Refusal::Malformed));
        let mut bad_kind = wire.clone();
        bad_kind["envelope"]["kind"] = json!("shout");
        let bad_kind = resigned(bad_kind);
        assert_eq!(verify(&bad_kind, &key(), &opts()), Err(Refusal::Malformed));
        assert_eq!(
            verify(&json!([1, 2]), &key(), &opts()),
            Err(Refusal::Malformed)
        );
    }

    #[test]
    fn a_bad_signature_is_reported_before_a_bad_field() {
        // An unknown kind AND the wrong key: the signature comes first.
        let mut wire = signed(&envelope(NOW));
        wire["envelope"]["kind"] = json!("shout");
        let other = SigningKey::from_bytes(&[9; 32]).verifying_key();
        assert_eq!(
            verify(&wire, &other, &opts()),
            Err(Refusal::SignatureInvalid)
        );
        // The same unknown kind with the right key but a signature made before the change: still the signature.
        assert_eq!(
            verify(&wire, &key(), &opts()),
            Err(Refusal::SignatureInvalid)
        );
        // A sealed body with a bad signature: the signature.
        let mut sealed = signed(&envelope(NOW));
        sealed["envelope"]["body"] = json!({"sealed": "AAAA"});
        assert_eq!(
            verify(&sealed, &key(), &opts()),
            Err(Refusal::SignatureInvalid)
        );
        // A version other than 2 wins over everything after it.
        let mut v4 = signed(&envelope(NOW));
        v4["envelope"]["v"] = json!(4);
        v4["envelope"]["kind"] = json!("shout");
        assert_eq!(
            verify(&v4, &key(), &opts()),
            Err(Refusal::UnsupportedVersion)
        );
        for other in [json!(-1), json!(0), json!(3)] {
            let mut wire = signed(&envelope(NOW));
            wire["envelope"]["v"] = other.clone();
            assert_eq!(
                verify(&wire, &key(), &opts()),
                Err(Refusal::UnsupportedVersion),
                "{other}"
            );
        }
        for not_an_integer in [
            json!("2"),
            json!(2.5),
            json!(null),
            json!(9_007_199_254_740_993_u64),
            json!(-9_007_199_254_740_993_i64),
        ] {
            let mut wire = signed(&envelope(NOW));
            wire["envelope"]["v"] = not_an_integer.clone();
            assert_eq!(
                verify(&wire, &key(), &opts()),
                Err(Refusal::Malformed),
                "{not_an_integer}"
            );
        }
    }

    #[test]
    fn a_cert_member_is_allowed_and_not_covered_by_the_signature() {
        let mut wire = signed(&envelope(NOW));
        wire["cert"] = json!({"anything": "the caller checks"});
        assert!(verify(&wire, &key(), &opts()).is_ok());
        wire["cert"] = json!({});
        assert!(
            verify(&wire, &key(), &opts()).is_ok(),
            "its content is not read here"
        );
        for not_an_object in [json!(null), json!(1), json!("c"), json!([])] {
            wire["cert"] = not_an_object.clone();
            assert_eq!(
                verify(&wire, &key(), &opts()),
                Err(Refusal::Malformed),
                "{not_an_object}"
            );
        }
        let mut two_more = signed(&envelope(NOW));
        two_more["cert"] = json!(1);
        two_more["other"] = json!(1);
        assert_eq!(verify(&two_more, &key(), &opts()), Err(Refusal::Malformed));
        let message = SignedMessage {
            envelope: signed(&envelope(NOW))["envelope"].clone(),
            sig: serde_json::from_value(signed(&envelope(NOW))["sig"].clone()).unwrap(),
            cert: Some(json!({"k": 1})),
        };
        assert_eq!(message.to_value()["cert"], json!({"k": 1}));
        assert!(
            signed(&envelope(NOW)).get("cert").is_none(),
            "a signed message carries none until the caller adds one"
        );
    }

    #[test]
    fn a_sealed_envelope_verifies_and_opens_for_the_install_it_is_sealed_to() {
        let install = SigningKey::from_bytes(&[21; 32]);
        let id = keys::instance_id(&install.verifying_key().to_bytes());
        let mut env = envelope(1_790_000_000);
        env.to.instance = Some(id.clone());
        env.seal_body(&crate::seal::seal_key_of(&install.verifying_key()))
            .unwrap();
        assert_eq!(env.body.text, "");
        let wire = sign(&env, &signing_key(1)).unwrap().to_value();
        let got = verify(
            &wire,
            &signing_key(1).verifying_key(),
            &VerifyOptions::new(1_790_000_001),
        )
        .unwrap();
        assert_eq!(
            got.open_body(&crate::seal::secret_of(&install)),
            Ok("hello".to_string())
        );
        let other = SigningKey::from_bytes(&[22; 32]);
        assert_eq!(
            got.open_body(&crate::seal::secret_of(&other)),
            Err(Refusal::Malformed)
        );
        let mut moved = wire.clone();
        moved["envelope"]["id"] = json!("msg-0000009");
        assert_eq!(
            verify(
                &moved,
                &signing_key(1).verifying_key(),
                &VerifyOptions::new(1_790_000_001)
            ),
            Err(Refusal::SignatureInvalid),
            "a hop cannot move the ciphertext into another envelope"
        );
    }

    #[test]
    fn a_sealed_body_needs_the_install_it_is_sealed_to_named() {
        let install = SigningKey::from_bytes(&[21; 32]);
        let mut env = envelope(1_790_000_000);
        assert_eq!(
            env.seal_body(&crate::seal::seal_key_of(&install.verifying_key())),
            None,
            "no `to.instance`"
        );
        env.to.instance = Some(keys::instance_id(&install.verifying_key().to_bytes()));
        env.seal_body(&crate::seal::seal_key_of(&install.verifying_key()))
            .unwrap();
        env.to.instance = Some(keys::instance_id(
            &signing_key(5).verifying_key().to_bytes(),
        ));
        assert_eq!(
            env.validate_syntax(),
            Err(Refusal::Malformed),
            "sealed to another install than `to.instance` names"
        );
    }

    #[test]
    fn a_body_form_this_build_does_not_know_is_refused_as_such() {
        let mut wire = signed(&envelope(NOW));
        wire["envelope"]["body"] = json!({"sealed": "AAAA"});
        let wire = resigned(wire);
        assert_eq!(
            verify(&wire, &key(), &opts()),
            Err(Refusal::UnsupportedBody)
        );
    }

    #[test]
    fn time_rules() {
        let old = envelope(NOW - 2101);
        assert_eq!(verify(&signed(&old), &key(), &opts()), Err(Refusal::TooOld));
        let ahead = envelope(NOW + 301);
        assert_eq!(
            verify(&signed(&ahead), &key(), &opts()),
            Err(Refusal::TooOld)
        );
        let mut lapsed = envelope(NOW - 100);
        lapsed.expires = Some(NOW);
        assert_eq!(
            verify(&signed(&lapsed), &key(), &opts()),
            Err(Refusal::Expired),
            "exactly now is expired"
        );
        lapsed.expires = Some(NOW + 1);
        assert!(verify(&signed(&lapsed), &key(), &opts()).is_ok());
    }

    #[test]
    fn expiry_range() {
        let mut env = envelope(NOW);
        env.expires = Some(NOW + MAX_EXPIRY_SECS);
        assert!(sign(&env, &signing_key(1)).is_ok());
        env.expires = Some(NOW + MAX_EXPIRY_SECS + 1);
        assert_eq!(
            sign(&env, &signing_key(1)).unwrap_err(),
            SignError::Invalid(Refusal::Malformed)
        );
        env.expires = Some(NOW);
        assert_eq!(
            sign(&env, &signing_key(1)).unwrap_err(),
            SignError::Invalid(Refusal::Malformed),
            "not after created"
        );
    }

    #[test]
    fn reply_by_needs_a_required_reply_and_a_later_time() {
        let mut env = envelope(NOW);
        env.reply_by = Some(NOW + 60);
        assert!(
            sign(&env, &signing_key(1)).is_err(),
            "the default reply for work is optional"
        );
        env.reply = Reply::Required;
        assert!(sign(&env, &signing_key(1)).is_ok());
        env.reply_by = Some(NOW);
        assert!(sign(&env, &signing_key(1)).is_err());
    }

    #[test]
    fn attempt_and_seq_are_bounded_integers() {
        for (attempt, ok) in [(1, false), (2, true), (64, true), (65, false)] {
            let mut env = envelope(NOW);
            env.attempt = Some(attempt);
            assert_eq!(env.validate_syntax().is_ok(), ok, "attempt {attempt}");
        }
        for (seq, ok) in [
            (0, false),
            (1, true),
            (canonical::MAX_SAFE_INTEGER, true),
            (canonical::MAX_SAFE_INTEGER + 1, false),
        ] {
            let mut env = envelope(NOW);
            env.seq = Some(seq);
            assert_eq!(env.validate_syntax().is_ok(), ok, "seq {seq}");
        }
        // A value that is not a non-negative integer is not an envelope at all.
        let mut wire = signed(&envelope(NOW));
        wire["envelope"]["attempt"] = json!("two");
        assert_eq!(
            verify(&resigned(wire), &key(), &opts()).unwrap_err(),
            Refusal::Malformed
        );
        let mut wire = signed(&envelope(NOW));
        wire["envelope"]["seq"] = json!(-1);
        assert_eq!(
            verify(&resigned(wire), &key(), &opts()).unwrap_err(),
            Refusal::Malformed
        );
    }

    #[test]
    fn a_resend_changes_only_created_attempt_and_the_signature() {
        let mut first = envelope(NOW);
        first.seq = Some(7);
        first.crit = Some(vec!["seq".to_string()]);
        let mut second = first.clone();
        second.created = NOW + 30;
        second.attempt = Some(2);
        let a = verify(&signed(&first), &key(), &opts()).unwrap();
        let b = verify(&signed(&second), &key(), &VerifyOptions::new(NOW + 30)).unwrap();
        assert_eq!(a.seq, b.seq);
        assert_ne!(
            envelope_hash(&first.to_value()).unwrap(),
            envelope_hash(&second.to_value()).unwrap()
        );
        assert_eq!(
            crate::reliable::message_digest(&first.to_value()).unwrap(),
            crate::reliable::message_digest(&second.to_value()).unwrap()
        );
    }

    #[test]
    fn crit_names_must_be_understood() {
        let mut env = envelope(NOW);
        env.crit = Some(vec!["expires".to_string()]);
        assert!(sign(&env, &signing_key(1)).is_ok());
        env.crit = Some(vec!["telepathy".to_string()]);
        assert_eq!(
            sign(&env, &signing_key(1)).unwrap_err(),
            SignError::Invalid(Refusal::UnsupportedCritical)
        );
        // A received one: signed outside this build's rules, so build the JSON by hand.
        let mut value = envelope(NOW).to_value();
        value["crit"] = json!(["telepathy"]);
        let bytes = signed_bytes(&value).unwrap();
        let sig = keys::b64url(&signing_key(1).sign(&bytes).to_bytes());
        let wire = json!({"envelope": value, "sig": {"alg": "ed25519", "key": envelope(NOW).from.key, "sig": sig}});
        assert_eq!(
            verify(&wire, &key(), &opts()),
            Err(Refusal::UnsupportedCritical)
        );
    }

    #[test]
    fn a_message_can_say_its_machine_takes_receipts() {
        let mut env = envelope(NOW);
        assert_eq!(
            env.to_value().get("receipt"),
            None,
            "left out unless asked for"
        );
        env.receipt = Some(true);
        let signed = sign(&env, &signing_key(1)).unwrap();
        let wire = signed.to_value();
        assert_eq!(wire["envelope"]["receipt"], json!(true));
        assert_eq!(verify(&wire, &key(), &opts()).unwrap().receipt, Some(true));
        // It is inside the signature: changing it breaks the check.
        let mut tampered = wire.clone();
        tampered["envelope"]["receipt"] = json!(false);
        assert_eq!(
            verify(&tampered, &key(), &opts()),
            Err(Refusal::SignatureInvalid)
        );
        // It may be named in `crit`, and must be a boolean.
        env.crit = Some(vec!["receipt".to_string()]);
        assert!(sign(&env, &signing_key(1)).is_ok());
        let mut value = envelope(NOW).to_value();
        value["receipt"] = json!("yes");
        let sig = keys::b64url(
            &signing_key(1)
                .sign(&signed_bytes(&value).unwrap())
                .to_bytes(),
        );
        let wire = json!({"envelope": value, "sig": {"alg": "ed25519", "key": envelope(NOW).from.key, "sig": sig}});
        assert_eq!(verify(&wire, &key(), &opts()), Err(Refusal::Malformed));
    }

    #[test]
    fn an_unknown_field_not_in_crit_is_ignored() {
        let mut value = envelope(NOW).to_value();
        value["mood"] = json!("calm");
        let bytes = signed_bytes(&value).unwrap();
        let sig = keys::b64url(&signing_key(1).sign(&bytes).to_bytes());
        let wire = json!({"envelope": value, "sig": {"alg": "ed25519", "key": envelope(NOW).from.key, "sig": sig}});
        assert!(verify(&wire, &key(), &opts()).is_ok());
    }

    #[test]
    fn body_text_may_hold_tab_and_newline_but_no_other_control_character() {
        let mut env = envelope(NOW);
        env.body.text = "a\tb\nc".to_string();
        assert!(sign(&env, &signing_key(1)).is_ok());
        env.body.text = "a\u{1b}[31mred".to_string();
        assert!(sign(&env, &signing_key(1)).is_err());
        env.body.text = "a\rb".to_string();
        assert!(sign(&env, &signing_key(1)).is_err());
    }

    #[test]
    fn the_hash_a_receipt_names_is_the_hash_of_the_signed_bytes() {
        let value = envelope(NOW).to_value();
        assert_eq!(
            envelope_hash(&value).unwrap(),
            keys::sha256_b64url(&signed_bytes(&value).unwrap())
        );
        assert!(signed_bytes(&value).unwrap().starts_with(b"amx-jekt-v2\n{"));
    }

    #[test]
    fn parse_wire_refuses_repeated_names_floats_are_kept_for_canonicalisation_to_refuse() {
        assert_eq!(parse_wire(br#"{"a":1,"a":2}"#), Err(Refusal::Malformed));
        assert_eq!(
            parse_wire(br#"{"a":{"b":1,"b":1}}"#),
            Err(Refusal::Malformed)
        );
        assert_eq!(parse_wire(b"{} trailing"), Err(Refusal::Malformed));
        assert_eq!(
            parse_wire(&vec![b' '; MAX_WIRE_BYTES + 1]),
            Err(Refusal::Malformed)
        );
        let float = parse_wire(br#"{"n":1.5}"#).unwrap();
        assert!(canonical::canonicalize(&float).is_err());
        assert_eq!(
            parse_wire(br#"{"a":[1,"x",null,true]}"#).unwrap(),
            json!({"a": [1, "x", null, true]})
        );
    }

    #[test]
    fn defaults_follow_the_kind() {
        assert_eq!(Kind::Question.default_reply(), Reply::Required);
        assert_eq!(Kind::Work.default_reply(), Reply::Optional);
        for k in [Kind::Info, Kind::Status, Kind::Result] {
            assert_eq!(k.default_reply(), Reply::Never);
        }
        assert_eq!(Priority::normalise("urgent"), Priority::Urgent);
        assert_eq!(Priority::normalise("URGENT"), Priority::Normal);
        assert_eq!(Priority::normalise("high"), Priority::Normal);
        assert_eq!(Reply::parse_or_default(None), Reply::Optional);
        assert_eq!(Reply::parse_or_default(Some("none")), Reply::Never);
    }
}
