//! Sending and receiving (part 2 of the Jekt 2.0, sections 1 and 2): build and sign a message, carry it as text, and
//! check one that arrives before it is stored.
//!
//! A message is carried as the text `amx-jekt-v2:` and the wire object on one line (the carriage rule), so any carrier can
//! move it. The wire object is `{envelope, sig}` and, from the mailbox profile, a `cert` member beside them: the
//! certificate of the sending agent's key, checked on its own against the key of the install a person pinned.

use std::fs;

use ed25519_dalek::VerifyingKey;
use jekt_core::envelope::{
    self, Envelope, Kind, Priority, Recipient, Reply, Sender, SignedMessage, Tier, VerifyOptions,
};
use jekt_core::keys::{b64url_decode, sha256_b64url};
use jekt_core::seal::{secret_of, Sealed, ALG};
use jekt_core::{Refusal, MAX_EXPIRY_SECS};
use serde_json::Value;

use crate::error::Error;
use crate::identity::{load_agent, load_instance, valid_agent_name};
use crate::peer::list_peers;
use crate::policy::require_sealed;
use crate::random::random_bytes;
use crate::secret::create_secret;
use crate::{Home, Mailbox, MAX_MESSAGE_BYTES};
use jekt_core::cert::check_cert;

/// The text every carried v2 message begins with.
pub const CARRIAGE_PREFIX: &str = "amx-jekt-v2:";

/// What a sender says about a message; the rest (the id, the time, the signature) it makes itself.
#[derive(Clone, Debug)]
pub struct Draft {
    /// The agent that receives it, and its install when known.
    pub to_agent: String,
    pub to_instance: Option<String>,
    pub kind: Kind,
    /// `None` takes the default of the kind.
    pub reply: Option<Reply>,
    pub priority: Priority,
    pub tier: Tier,
    pub task: Option<String>,
    pub thread: Option<String>,
    pub in_reply_to: Option<String>,
    /// Seconds from now after which it must not be delivered (at most seven days).
    pub expires_in: Option<i64>,
    pub body: String,
}

impl Draft {
    /// A message of `kind` to `to_agent` with the defaults of the specification.
    pub fn new(to_agent: &str, kind: Kind, body: &str) -> Draft {
        Draft {
            to_agent: to_agent.to_string(),
            to_instance: None,
            kind,
            reply: None,
            priority: Priority::Normal,
            tier: Tier::Info,
            task: None,
            thread: None,
            in_reply_to: None,
            expires_in: None,
            body: body.to_string(),
        }
    }
}

/// A message made and signed by this install.
#[derive(Clone, Debug)]
pub struct Sent {
    pub id: String,
    pub created: i64,
    /// The wire object on one line.
    pub wire: String,
}

impl Sent {
    /// The text a carrier moves: [`CARRIAGE_PREFIX`] and the wire object.
    pub fn carriage_text(&self) -> String {
        format!("{CARRIAGE_PREFIX}{}", self.wire)
    }
}

/// Why a message could not be made.
#[derive(Debug)]
pub enum SendError {
    /// A file or key problem.
    Store(Error),
    /// The envelope breaks a bound of the specification (the code says which).
    Refused(Refusal),
    /// Signing failed (the key and the envelope disagree).
    Sign(String),
    /// The message would leave this install, no key is known to seal it to, and `require_sealed` is on.
    NoSealKey,
    /// The receiving install's seal key cannot be sealed to.
    Unsealable,
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SendError::Store(e) => write!(f, "{e}"),
            SendError::Refused(r) => write!(
                f,
                "the message breaks a bound of the protocol ({})",
                r.code()
            ),
            SendError::Sign(e) => write!(f, "could not sign: {e}"),
            SendError::NoSealKey => write!(
                f,
                "nothing was sent: the message would cross a carrier this install does not run, and no key is known to \
                 seal it to. Pin the receiving computer's card (`jekt peer add`) and name it with `--to-peer`, or allow \
                 plain messages with `jekt config require-sealed off`"
            ),
            SendError::Unsealable => write!(
                f,
                "nothing was sent: the receiving install's seal key cannot be used"
            ),
        }
    }
}

impl std::error::Error for SendError {}

impl From<Error> for SendError {
    fn from(e: Error) -> SendError {
        SendError::Store(e)
    }
}

/// Make a message from `from_agent` of this install: seal it when it leaves this install, sign it with the agent's key,
/// add the agent's certificate, and write it to `outbox/<created>-<id>.json`. `now` is the clock.
///
/// A message that leaves this install is sealed to the pinned peer `draft.to_instance` names. With no such peer it is
/// [`SendError::NoSealKey`] while [`require_sealed`] is on, and plain when it is off (part 5, section 3).
pub fn send(home: &Home, from_agent: &str, draft: &Draft, now: i64) -> Result<Sent, SendError> {
    if !valid_agent_name(from_agent) {
        return Err(Error::BadName.into());
    }
    let instance = load_instance(home)?;
    let agent = load_agent(home, from_agent)?;
    let id = format!("j{}", hex(&random_bytes::<12>()?));
    let mut envelope = Envelope::new(
        &id,
        Sender {
            agent: agent.name.clone(),
            key: agent.key_id.clone(),
            instance: instance.instance_id.clone(),
        },
        Recipient {
            agent: draft.to_agent.clone(),
            instance: draft.to_instance.clone(),
        },
        now,
        draft.kind,
        &draft.body,
    );
    if let Some(reply) = draft.reply {
        envelope.reply = reply;
    }
    envelope.priority = draft.priority;
    envelope.tier = draft.tier;
    envelope.task.clone_from(&draft.task);
    envelope.thread.clone_from(&draft.thread);
    envelope.in_reply_to.clone_from(&draft.in_reply_to);
    envelope.expires = draft
        .expires_in
        .map(|secs| now.saturating_add(secs.clamp(1, MAX_EXPIRY_SECS)));
    if !stays_here(home, draft, &instance.instance_id) {
        seal_for_peer(home, &mut envelope)?;
    }
    let mut signed = envelope::sign(&envelope, &agent.signing).map_err(|e| match e {
        envelope::SignError::Invalid(refusal) => SendError::Refused(refusal),
        other => SendError::Sign(other.to_string()),
    })?;
    signed.cert = Some(agent.cert.to_value());
    let wire = signed.to_value().to_string();
    if wire.len() > MAX_MESSAGE_BYTES - CARRIAGE_PREFIX.len() {
        return Err(Error::TooLarge.into());
    }
    let path = home.outbox_dir().join(format!("{now}-{id}.json"));
    create_secret(&path, wire.as_bytes())?;
    Ok(Sent {
        id,
        created: now,
        wire,
    })
}

/// Whether the recipient is an agent of this install, so that no carrier is involved.
fn stays_here(home: &Home, draft: &Draft, own_instance: &str) -> bool {
    match draft.to_instance.as_deref() {
        Some(instance) => instance == own_instance,
        None => {
            valid_agent_name(&draft.to_agent)
                && home
                    .agents_dir()
                    .join(format!("{}.key", draft.to_agent))
                    .is_file()
        }
    }
}

/// Seal the body to the pinned peer the envelope names, or apply `require_sealed` when there is none.
fn seal_for_peer(home: &Home, envelope: &mut Envelope) -> Result<(), SendError> {
    let peer = match &envelope.to.instance {
        Some(instance) => list_peers(home)?
            .into_iter()
            .find(|p| &p.card.instance == instance),
        None => None,
    };
    let Some(peer) = peer else {
        return match require_sealed(home)? {
            true => Err(SendError::NoSealKey),
            false => Ok(()),
        };
    };
    // The bounds are checked first, so a text outside them is refused for what it is and not as a bad key.
    envelope.validate_syntax().map_err(SendError::Refused)?;
    let key = peer.card.seal_recipient().ok_or(SendError::Unsealable)?;
    envelope.seal_body(&key).ok_or(SendError::Unsealable)
}

/// How far a received message got along the chain of section 2.2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Chain {
    /// The sender's install is pinned here (or is this install), its key certified the agent key, and the agent key
    /// signed the envelope. `by` names the install.
    PeerVerified { by: String },
    /// A pinned install is named, but its certificate is missing or does not check: nothing is proven.
    Unverified,
    /// No pinned install is named: nothing could be checked.
    SelfDeclared,
}

/// A message that was stored.
#[derive(Clone, Debug)]
pub struct Received {
    pub id: String,
    /// The sender's token in the inbox; `<id>@<sender>` names this message when another sender used the same id.
    pub sender: String,
    pub from_agent: String,
    pub from_instance: String,
    pub created: i64,
    pub chain: Chain,
}

/// The chain of a wire object (section 2.2), without the clock: it can be asked again when the message is read.
/// A certificate that checks against a pinned install, with a signature that then fails, is a refusal.
pub fn classify(home: &Home, wire: &Value) -> Result<Chain, Refusal> {
    let envelope_value = wire.get("envelope").ok_or(Refusal::Malformed)?;
    let from = envelope_value.get("from").ok_or(Refusal::Malformed)?;
    let text = |name: &str| from.get(name).and_then(Value::as_str).map(str::to_string);
    let (agent, key, instance_id) = (text("agent"), text("key"), text("instance"));
    let (Some(agent), Some(key), Some(instance_id)) = (agent, key, instance_id) else {
        return Err(Refusal::Malformed);
    };
    let Some((install_key, by)) = install_key_for(home, &instance_id) else {
        return Ok(Chain::SelfDeclared);
    };
    let Some(cert) = wire
        .get("cert")
        .and_then(|c| check_cert(c, &install_key, &agent, &key))
    else {
        return Ok(Chain::Unverified);
    };
    let public: [u8; 32] = b64url_decode(&cert.public)
        .and_then(|b| b.try_into().ok())
        .ok_or(Refusal::Malformed)?;
    let agent_key = VerifyingKey::from_bytes(&public).map_err(|_| Refusal::SignatureInvalid)?;
    // The clock is the message's own `created`: the time rules were applied when it arrived, not now.
    let created = envelope_value
        .get("created")
        .and_then(Value::as_i64)
        .ok_or(Refusal::Malformed)?;
    envelope::verify(wire, &agent_key, &VerifyOptions::new(created))?;
    Ok(Chain::PeerVerified { by })
}

/// The key of the install named `instance_id` that a person pinned here, or this install's own key, and a name for it.
fn install_key_for(home: &Home, instance_id: &str) -> Option<(VerifyingKey, String)> {
    if let Ok(own) = load_instance(home) {
        if own.instance_id == instance_id {
            return Some((own.signing.verifying_key(), "this install".to_string()));
        }
    }
    let peer = list_peers(home)
        .ok()?
        .into_iter()
        .find(|p| p.card.instance == instance_id)?;
    let public: [u8; 32] = b64url_decode(&peer.card.key)?.try_into().ok()?;
    Some((VerifyingKey::from_bytes(&public).ok()?, peer.card.name))
}

/// Check a message that arrived (the carriage text or the wire object) and store it in the inbox.
///
/// In this order: the size and the shape; the time rules; that the recipient is an agent of this install; the chain
/// (a certificate that checks followed by a bad signature is refused; a chain that cannot be checked is stored and
/// said to be `Unverified` or `SelfDeclared`); that the id was not delivered before from this sender. A refusal is
/// logged in `log/refusals.log` with its code, never with the body.
pub fn receive(home: &Home, input: &[u8], now: i64) -> Result<Received, Refusal> {
    let result = receive_checked(home, input, now);
    if let Err(refusal) = &result {
        log_refusal(home, refusal, input, now);
    }
    result
}

fn receive_checked(home: &Home, input: &[u8], now: i64) -> Result<Received, Refusal> {
    let bytes = input
        .strip_prefix(CARRIAGE_PREFIX.as_bytes())
        .unwrap_or(input);
    let bytes = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    // The wire object is on one line, right after the prefix (part 2, section 1): no space before it, and no line
    // break inside it.
    if bytes.first().is_none_or(u8::is_ascii_whitespace)
        || bytes.iter().any(|b| matches!(b, b'\n' | b'\r'))
    {
        return Err(Refusal::Malformed);
    }
    if bytes.len() > jekt_core::MAX_WIRE_BYTES {
        return Err(Refusal::Malformed);
    }
    let wire = envelope::parse_wire(bytes)?;
    let message: SignedMessage =
        serde_json::from_value(wire.clone()).map_err(|_| Refusal::Malformed)?;
    check_body_form(&message.envelope)?;
    let envelope: Envelope =
        serde_json::from_value(message.envelope.clone()).map_err(|_| Refusal::Malformed)?;
    envelope.validate_syntax()?;
    envelope.check_time(&VerifyOptions::new(now))?;
    envelope::signed_bytes(&message.envelope).map_err(|_| Refusal::Malformed)?;
    let own = load_instance(home).map_err(|_| Refusal::UnknownRecipient)?;
    let recipient_here = valid_agent_name(&envelope.to.agent)
        && home
            .agents_dir()
            .join(format!("{}.key", envelope.to.agent))
            .is_file();
    if !recipient_here
        || envelope
            .to
            .instance
            .as_deref()
            .is_some_and(|i| i != own.instance_id)
    {
        return Err(Refusal::UnknownRecipient);
    }
    check_cert_names(&wire, &envelope)?;
    let chain = classify(home, &wire)?;
    // Whether a sealed body opens is checked now and the text is dropped: what is stored is what was signed.
    if envelope.body.sealed.is_some() {
        envelope.open_body(&secret_of(&own.signing))?;
    }
    // Replay is per sender: the same id from another install or agent is another message. The inbox refuses a repeat of
    // an id from one sender while the message is in it; the mark in `receipts/seen/` is what remembers it after the
    // message has been taken out. The mark is looked at first and made last, so a crash between storing and marking
    // loses nothing: a retransmission is then refused by the inbox, and one that arrives before the store is stored.
    let sender = sender_token(&envelope.from.instance, &envelope.from.agent);
    let seen = home.receipts_dir().join("seen");
    let mark = seen.join(sha256_b64url(
        format!(
            "{}\n{}\n{}",
            envelope.from.instance, envelope.from.agent, envelope.id
        )
        .as_bytes(),
    ));
    if mark.exists() {
        return Err(Refusal::Replayed);
    }
    Mailbox::of(home)
        .deliver(envelope.created, &envelope.id, &sender, bytes)
        .map_err(|e| match e {
            Error::Duplicate => Refusal::Replayed,
            _ => Refusal::Malformed,
        })?;
    // Best effort: the message is stored, and the inbox alone refuses a repeat until it is taken out.
    if make_seen_dir(&seen).is_ok() {
        let _ = create_secret(&mark, envelope.created.to_string().as_bytes());
    }
    Ok(Received {
        id: envelope.id,
        sender,
        from_agent: envelope.from.agent,
        from_instance: envelope.from.instance,
        created: envelope.created,
        chain,
    })
}

/// A certificate that comes with a message must be the sender's own: its agent, instance and key are the ones the
/// envelope names in `from`. A certificate for someone else, or one that does not say, is a malformed message (not
/// merely an unproven one): no honest sender attaches it.
fn check_cert_names(wire: &Value, envelope: &Envelope) -> Result<(), Refusal> {
    let Some(cert) = wire.get("cert") else {
        return Ok(());
    };
    let member = |name: &str| cert.get(name).and_then(Value::as_str);
    if member("agent") == Some(envelope.from.agent.as_str())
        && member("instance") == Some(envelope.from.instance.as_str())
        && member("key") == Some(envelope.from.key.as_str())
    {
        Ok(())
    } else {
        Err(Refusal::Malformed)
    }
}

/// The token that tells one sender from another in the inbox: eight hex digits of the SHA-256 of its install id and
/// agent name.
pub fn sender_token(instance: &str, agent: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(format!("{instance}\n{agent}").as_bytes());
    digest[..4].iter().map(|b| format!("{b:02x}")).collect()
}

/// The body must be `{ "text": <string> }` or a sealed form with an `alg` this build implements (part 5): another form
/// is one this build does not implement.
fn check_body_form(envelope: &Value) -> Result<(), Refusal> {
    let body = envelope
        .get("body")
        .and_then(Value::as_object)
        .ok_or(Refusal::Malformed)?;
    let sealed_known = body
        .get("sealed")
        .and_then(Sealed::from_value)
        .is_some_and(|s| s.alg == ALG);
    if body.len() == 1 && (body.get("text").is_some_and(Value::is_string) || sealed_known) {
        Ok(())
    } else {
        Err(Refusal::UnsupportedBody)
    }
}

fn make_seen_dir(dir: &std::path::Path) -> Result<(), Refusal> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|_| Refusal::Malformed)
}

/// One line per refusal: the time, the code, and who the message said it was from, with every character that is not
/// plain text replaced so a message cannot write a line of its own into the log.
/// The most bytes `log/refusals.log` holds before it is rotated.
const MAX_LOG_BYTES: u64 = 1024 * 1024;

fn log_refusal(home: &Home, refusal: &Refusal, input: &[u8], now: i64) {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let dir = home.root().join("log");
    if fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .is_err()
    {
        return;
    }
    // A sender that keeps being refused cannot fill the disk: past the bound the log is kept as `refusals.log.1`
    // (replacing the one before) and a new one is started.
    let path = dir.join("refusals.log");
    if fs::metadata(&path).is_ok_and(|m| m.len() >= MAX_LOG_BYTES) {
        let _ = fs::rename(&path, dir.join("refusals.log.1"));
    }
    let who = sender_of(input).unwrap_or_else(|| "unknown".to_string());
    let line = format!("{now} {} from={who}\n", refusal.code());
    if let Ok(mut file) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&path)
    {
        let _ = file.write_all(line.as_bytes());
    }
}

fn sender_of(input: &[u8]) -> Option<String> {
    let bytes = input
        .strip_prefix(CARRIAGE_PREFIX.as_bytes())
        .unwrap_or(input);
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let from = value.get("envelope")?.get("from")?;
    let part = |name: &str| from.get(name).and_then(Value::as_str).unwrap_or("?");
    let clean = |s: &str| -> String {
        s.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                    c
                } else {
                    '?'
                }
            })
            .take(64)
            .collect()
    };
    Some(format!(
        "{}/{}",
        clean(part("instance")),
        clean(part("agent"))
    ))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
