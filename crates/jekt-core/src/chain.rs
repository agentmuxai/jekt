//! The provenance chain (2.2, `spec/JEKT_V2_2_PROVENANCE_CHAIN.md`): a signed link for each hop between a person's words and the
//! message in hand, and what a receiver makes of them.
//!
//! The sender's machine makes a link from its own record of the message the agent acts on ([`make_link`], [`extend`]); the
//! agent only names that message. A receiver checks the whole chain ([`check`]), computes its status and the path the marker
//! shows ([`ChainCheck::path_text`]), and decides whether a message that asks for a required action may be delivered
//! ([`required`]).

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::canonical;
use crate::error::Refusal;
use crate::keys;
use crate::quote::{self, Quote, QuoteContext, QuoteStatus};
use crate::{domain_bytes, LINK_DOMAIN};

/// The one link type this specification defines.
pub const LINK_TYPE: &str = "hop";
/// Most links in a chain.
pub const MAX_LINKS: usize = 8;
/// Most bytes of a link in canonical form.
pub const MAX_LINK_BYTES: usize = 512;
/// Most bytes of the `chain` member in canonical form: 24 KiB.
pub const MAX_CHAIN_BYTES: usize = 24 * 1024;
/// Bytes of a digest or a hash in a link.
pub const DIGEST_BYTES: usize = 16;
/// The longest path text a marker carries, and the longest name in it.
pub const MAX_PATH_CHARS: usize = 160;
pub const MAX_PATH_NAME_CHARS: usize = 32;

/// The trust values a link's `seen` may carry (the marker's `TRUST` values).
pub const SEEN_VALUES: [&str; 9] = [
    "host-verified",
    "channel-verified",
    "lan-verified",
    "wan-verified",
    "person-verified",
    "service-verified",
    "unverified",
    "self-declared",
    "network-claimed",
];
/// The values of `seen` that say the acting machine proved the message it acted on.
pub const PROVEN_SEEN: [&str; 4] = [
    "host-verified",
    "channel-verified",
    "lan-verified",
    "wan-verified",
];

/// An action an envelope may declare (section 6.1). The set is closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Release,
    Deploy,
    Spend,
    DeleteSecret,
}

impl Action {
    pub const ALL: [Action; 4] = [
        Action::Release,
        Action::Deploy,
        Action::Spend,
        Action::DeleteSecret,
    ];

    /// The word the envelope's `action` carries.
    pub fn code(self) -> &'static str {
        match self {
            Action::Release => "release",
            Action::Deploy => "deploy",
            Action::Spend => "spend",
            Action::DeleteSecret => "delete_secret",
        }
    }

    pub fn from_code(code: &str) -> Option<Action> {
        Action::ALL.into_iter().find(|a| a.code() == code)
    }
}

/// One hop (section 3.2): the machine of an agent says it received a message and sent another on the strength of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    #[serde(rename = "type")]
    pub kind: String,
    /// The agent that acted.
    pub agent: String,
    /// Its instance's public key, unpadded base64url.
    pub k: String,
    /// The agent whose message it acted on, and that message's id.
    pub from: String,
    pub on: String,
    /// The first [`DIGEST_BYTES`] bytes of the SHA-256 of that message's text, unpadded base64url.
    pub d: String,
    /// The trust value the acting machine gave that message.
    pub seen: String,
    /// The envelope that carries this link, and the agent it is for.
    pub msg: String,
    pub to: String,
    pub at: i64,
    /// The hash of the previous element: empty on the first link of an unrooted chain.
    pub prev: String,
    pub sig: String,
}

/// Why a link or chain could not be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainError {
    /// A name or value the link would carry is empty, too long or outside the specification's set.
    BadField,
    /// The chain would pass a bound (section 3.1).
    TooLong,
    /// The chain the link would extend is not well formed.
    Invalid,
}

impl ChainError {
    pub fn code(self) -> &'static str {
        match self {
            ChainError::BadField => "bad_field",
            ChainError::TooLong => "chain_too_long",
            ChainError::Invalid => "chain_invalid",
        }
    }
}

impl std::fmt::Display for ChainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ChainError::BadField => "a field of the link is empty, too long or not allowed",
            ChainError::TooLong => "the chain would be too long",
            ChainError::Invalid => "the chain is not well formed",
        })
    }
}

impl std::error::Error for ChainError {}

fn field_ok(field: &str) -> bool {
    (1..=128).contains(&field.chars().count())
        && !field.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7f)
}

fn digest_ok(value: &str, allow_empty: bool) -> bool {
    (allow_empty && value.is_empty())
        || keys::b64url_decode(value).map(|b| b.len()) == Some(DIGEST_BYTES)
}

/// The first [`DIGEST_BYTES`] bytes of the SHA-256 of `text`, unpadded base64url: what a link's `d` says about the words it acted on.
pub fn text_digest(text: &str) -> String {
    keys::b64url(&Sha256::digest(text.as_bytes())[..DIGEST_BYTES])
}

/// What a link's `prev` holds for an element: the first [`DIGEST_BYTES`] bytes of the SHA-256 of its canonical form, `sig` included.
pub fn element_hash(element: &Value) -> Option<String> {
    let bytes = canonical::canonicalize(element).ok()?;
    Some(keys::b64url(&Sha256::digest(bytes)[..DIGEST_BYTES]))
}

fn shape_ok(link: &Link) -> bool {
    link.kind == LINK_TYPE
        && [&link.agent, &link.from, &link.on, &link.msg, &link.to]
            .into_iter()
            .all(|f| field_ok(f))
        && keys::b64url_decode(&link.k).map(|b| b.len()) == Some(32)
        && keys::b64url_decode(&link.sig).map(|b| b.len()) == Some(64)
        && digest_ok(&link.d, false)
        && digest_ok(&link.prev, true)
        && SEEN_VALUES.contains(&link.seen.as_str())
        && link.at >= 0
}

fn unsigned_value(link: &Link) -> Value {
    let mut m = Map::new();
    m.insert("type".into(), Value::String(link.kind.clone()));
    m.insert("agent".into(), Value::String(link.agent.clone()));
    m.insert("k".into(), Value::String(link.k.clone()));
    m.insert("from".into(), Value::String(link.from.clone()));
    m.insert("on".into(), Value::String(link.on.clone()));
    m.insert("d".into(), Value::String(link.d.clone()));
    m.insert("seen".into(), Value::String(link.seen.clone()));
    m.insert("msg".into(), Value::String(link.msg.clone()));
    m.insert("to".into(), Value::String(link.to.clone()));
    m.insert("at".into(), Value::from(link.at));
    m.insert("prev".into(), Value::String(link.prev.clone()));
    Value::Object(m)
}

fn signed_bytes(link: &Link) -> Option<Vec<u8>> {
    Some(domain_bytes(
        LINK_DOMAIN,
        &canonical::canonicalize(&unsigned_value(link)).ok()?,
    ))
}

/// What the sending machine knows about the message its agent acts on, and the message it will send.
#[derive(Clone, Copy, Debug)]
pub struct LinkSource<'a> {
    /// The acting agent.
    pub agent: &'a str,
    /// The agent whose message is acted on, that message's id and the digest of its text ([`text_digest`], from the machine's own
    /// record: the machine keeps the digest of what it delivered, not the words).
    pub from: &'a str,
    pub on: &'a str,
    pub digest: &'a str,
    /// The trust value the machine gave that message.
    pub seen: &'a str,
    /// The id and recipient of the envelope that will carry the link.
    pub msg: &'a str,
    pub to: &'a str,
    pub at: i64,
}

/// Make and sign a link with the acting machine's instance key. `prev` is the hash of the previous element (empty on the first
/// link of an unrooted chain).
pub fn make_link(
    source: &LinkSource<'_>,
    prev: &str,
    instance_key: &SigningKey,
) -> Result<Link, ChainError> {
    if ![source.agent, source.from, source.on, source.msg, source.to]
        .into_iter()
        .all(field_ok)
        || !SEEN_VALUES.contains(&source.seen)
        || source.at < 0
        || !digest_ok(prev, true)
        || !digest_ok(source.digest, false)
    {
        return Err(ChainError::BadField);
    }
    let mut link = Link {
        kind: LINK_TYPE.to_string(),
        agent: source.agent.to_string(),
        k: keys::b64url(&instance_key.verifying_key().to_bytes()),
        from: source.from.to_string(),
        on: source.on.to_string(),
        d: source.digest.to_string(),
        seen: source.seen.to_string(),
        msg: source.msg.to_string(),
        to: source.to.to_string(),
        at: source.at,
        prev: prev.to_string(),
        sig: String::new(),
    };
    let bytes = signed_bytes(&link).ok_or(ChainError::BadField)?;
    link.sig = keys::b64url(&instance_key.sign(&bytes).to_bytes());
    Ok(link)
}

/// What the acted-on message carried, as the sending machine recorded it.
#[derive(Clone, Copy, Debug)]
pub enum Prior<'a> {
    /// Neither a quote nor a chain: the new chain has no root.
    Nothing,
    /// A plain quote of the person's words: it becomes the root.
    Quote(&'a Value),
    /// A chain: the new link goes after its last.
    Chain(&'a Value),
}

/// The `chain` member for the envelope an agent sends when it acts on a message: `prior` with one more link. Refuses a chain
/// that would pass a bound, with [`ChainError::TooLong`], and a `prior` chain that is not well formed.
pub fn extend(
    prior: Prior<'_>,
    source: &LinkSource<'_>,
    instance_key: &SigningKey,
) -> Result<Value, ChainError> {
    let (root, mut links, prev) = match prior {
        Prior::Nothing => (None, Vec::new(), String::new()),
        Prior::Quote(q) => (
            Some(q.clone()),
            Vec::new(),
            element_hash(q).ok_or(ChainError::Invalid)?,
        ),
        Prior::Chain(c) => {
            let parsed = parse(c).map_err(|r| match r {
                Refusal::ChainTooLong => ChainError::TooLong,
                _ => ChainError::Invalid,
            })?;
            let last = parsed.links.last().ok_or(ChainError::Invalid)?;
            let prev = element_hash(&last.1).ok_or(ChainError::Invalid)?;
            let root = c.get("root").cloned();
            (root, parsed.links.into_iter().map(|l| l.1).collect(), prev)
        }
    };
    if links.len() >= MAX_LINKS {
        return Err(ChainError::TooLong);
    }
    let link = make_link(source, &prev, instance_key)?;
    let value = serde_json::to_value(&link).map_err(|_| ChainError::Invalid)?;
    if canonical::canonicalize(&value)
        .map_err(|_| ChainError::Invalid)?
        .len()
        > MAX_LINK_BYTES
    {
        return Err(ChainError::TooLong);
    }
    links.push(value);
    let mut chain = Map::new();
    if let Some(root) = root {
        chain.insert("root".into(), root);
    }
    chain.insert("links".into(), Value::Array(links));
    let chain = Value::Object(chain);
    let size = canonical::canonicalize(&chain)
        .map_err(|_| ChainError::Invalid)?
        .len();
    if size > MAX_CHAIN_BYTES {
        return Err(ChainError::TooLong);
    }
    Ok(chain)
}

/// The chain with its root quote replaced by the withheld form (section 4.7): `None` when the chain has no root quote or is not well formed.
pub fn withhold(chain: &Value) -> Option<Value> {
    let parsed = parse(chain).ok()?;
    let Root::Quote(quote) = &parsed.root else {
        return None;
    };
    let mut out = chain.as_object()?.clone();
    out.insert(
        "root".into(),
        serde_json::json!({ "withheld": true, "quote_sha256": element_hash(quote)? }),
    );
    Some(Value::Object(out))
}

enum Root {
    None,
    /// The quote as received.
    Quote(Value),
    /// The hash a withheld root names.
    Withheld(String),
}

struct Parsed {
    root: Root,
    /// Each link, and the value it was parsed from (what `prev` hashes).
    links: Vec<(Link, Value)>,
}

/// Section 5.1 step 1: the shape and the bounds, in the order the specification gives.
fn parse(chain: &Value) -> Result<Parsed, Refusal> {
    let invalid = Refusal::ChainInvalid;
    let object = chain.as_object().ok_or(invalid)?;
    if object.keys().any(|k| k != "root" && k != "links") {
        return Err(invalid);
    }
    let links = object
        .get("links")
        .and_then(Value::as_array)
        .ok_or(invalid)?;
    if links.len() > MAX_LINKS {
        return Err(Refusal::ChainTooLong);
    }
    if canonical::canonicalize(chain).map_err(|_| invalid)?.len() > MAX_CHAIN_BYTES {
        return Err(Refusal::ChainTooLong);
    }
    for link in links {
        if canonical::canonicalize(link).map_err(|_| invalid)?.len() > MAX_LINK_BYTES {
            return Err(Refusal::ChainTooLong);
        }
    }
    if links.is_empty() {
        return Err(invalid);
    }
    let mut parsed = Vec::with_capacity(links.len());
    for value in links {
        let link: Link = serde_json::from_value(value.clone()).map_err(|_| invalid)?;
        if !shape_ok(&link) {
            return Err(invalid);
        }
        parsed.push((link, value.clone()));
    }
    let root = match object.get("root") {
        None => Root::None,
        Some(Value::Object(m)) if m.contains_key("withheld") => {
            let exact = m.len() == 2 && m.get("withheld") == Some(&Value::Bool(true));
            let hash = m.get("quote_sha256").and_then(Value::as_str);
            match hash {
                Some(h) if exact && digest_ok(h, false) => Root::Withheld(h.to_string()),
                _ => return Err(invalid),
            }
        }
        Some(root @ Value::Object(_)) => Root::Quote(root.clone()),
        Some(_) => return Err(invalid),
    };
    Ok(Parsed {
        root,
        links: parsed,
    })
}

/// What a chain came to when checked (section 5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainStatus {
    /// The root is attested, fresh, and every link is verified and proven.
    Verified,
    /// As [`ChainStatus::Verified`], but the root is over 24 hours old.
    Stale,
    /// The root is attested, every signature checks, and a link is claimed or unproven.
    Partial,
    /// The root is not attested: the sender's claim.
    Unattested,
    /// The root is withheld: the path without the words.
    Rootless,
    /// There is no root.
    Unrooted,
    /// A check failed.
    Broken,
}

impl ChainStatus {
    /// The word a marker's `CHAIN` field carries.
    pub fn as_str(self) -> &'static str {
        match self {
            ChainStatus::Verified => "verified",
            ChainStatus::Stale => "stale",
            ChainStatus::Partial => "partial",
            ChainStatus::Unattested => "unattested",
            ChainStatus::Rootless => "rootless",
            ChainStatus::Unrooted => "unrooted",
            ChainStatus::Broken => "broken",
        }
    }
}

/// One agent on the path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathEntry {
    pub name: String,
    /// False when its link is claimed or unproven (the marker writes `name?`).
    pub proven: bool,
}

/// What the receiver knows about the envelope that carries the chain, and the clock.
pub struct ChainContext<'a> {
    /// The envelope's `id`, `to.agent`, `from.agent` and `from.instance`.
    pub msg_id: &'a str,
    pub to_agent: &'a str,
    pub from_agent: &'a str,
    pub from_instance: &'a str,
    pub now: i64,
    pub skew_secs: i64,
    /// The key of the instance that signed the root quote, **only if** the receiver has a record tying it to the quote's person
    /// (as for [`quote::check_quote`]).
    pub root_key: Option<&'a VerifyingKey>,
    /// Whether the receiver knows an instance (a paired install, the person's own other installs, a pinned peer). The envelope's
    /// sending instance is known without this.
    pub knows_instance: &'a dyn Fn(&str) -> bool,
}

/// The result of checking a chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainCheck {
    pub status: ChainStatus,
    /// The handle of the person whose words are the root, when the root is a quote and the chain is not broken.
    pub person: Option<String>,
    /// The agents, oldest first (not the person), as the path shows them.
    pub path: Vec<PathEntry>,
    /// The status of the root quote, and its exact words, when the root is a quote and the chain is not broken.
    pub root_status: Option<QuoteStatus>,
    pub root_words: Option<String>,
}

impl ChainCheck {
    fn broken() -> ChainCheck {
        ChainCheck {
            status: ChainStatus::Broken,
            person: None,
            path: Vec::new(),
            root_status: None,
            root_words: None,
        }
    }

    /// The path text of the marker (section 5.3).
    pub fn path_text(&self) -> String {
        path_text(self.person.as_deref(), &self.path)
    }
}

/// Whether two agent ids name one agent: they are compared ignoring ASCII case (v1, "Agent id").
pub(crate) fn same_agent(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn clean_name(name: &str) -> String {
    let kept: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(MAX_PATH_NAME_CHARS)
        .collect();
    if kept.is_empty() {
        "_".to_string()
    } else {
        kept
    }
}

/// The path of section 5.3: the person's handle (if any) and the agents, each cleaned and cut, joined by `>`.
pub fn path_text(person: Option<&str>, agents: &[PathEntry]) -> String {
    let mut parts: Vec<String> = person.map(clean_name).into_iter().collect();
    for agent in agents {
        let mut name = clean_name(&agent.name);
        if !agent.proven {
            name.push('?');
        }
        parts.push(name);
    }
    let text = parts.join(">");
    if text.chars().count() > MAX_PATH_CHARS {
        let mut cut: String = text.chars().take(MAX_PATH_CHARS - 3).collect();
        cut.push_str("...");
        cut
    } else {
        text
    }
}

fn verify_link(link: &Link) -> Option<[u8; 32]> {
    let key_bytes = <[u8; 32]>::try_from(keys::b64url_decode(&link.k)?).ok()?;
    let key = VerifyingKey::from_bytes(&key_bytes).ok()?;
    let sig = <[u8; 64]>::try_from(keys::b64url_decode(&link.sig)?).ok()?;
    key.verify_strict(&signed_bytes(link)?, &Signature::from_bytes(&sig))
        .ok()?;
    Some(key_bytes)
}

/// Check a `chain` member against the envelope that carries it (section 5.1). `Err` is [`Refusal::ChainTooLong`] or
/// [`Refusal::ChainInvalid`]: the chain was not checked (shape or bounds). `Ok` carries the status, which may be
/// [`ChainStatus::Broken`].
pub fn check(chain: &Value, ctx: &ChainContext<'_>) -> Result<ChainCheck, Refusal> {
    let parsed = parse(chain)?;
    Ok(evaluate(&parsed, ctx).unwrap_or_else(ChainCheck::broken))
}

/// What the previous element says, for the next link's continuity checks.
#[derive(Default)]
struct Previous {
    hash: String,
    to: Option<String>,
    agent: Option<String>,
    msg: Option<String>,
    at: Option<i64>,
}

fn evaluate(parsed: &Parsed, ctx: &ChainContext<'_>) -> Option<ChainCheck> {
    let mut prev = Previous::default();
    let mut person = None;
    let mut root_agent = None;
    let mut root_status = None;
    let mut root_words = None;
    match &parsed.root {
        Root::None => {}
        Root::Withheld(hash) => prev.hash = hash.clone(),
        Root::Quote(value) => {
            let q: Quote = serde_json::from_value(value.clone()).ok()?;
            let qctx = QuoteContext {
                msg_id: &q.msg,
                to_agent: &q.to,
                now: ctx.now,
                skew_secs: ctx.skew_secs,
            };
            let status = quote::check_quote(value, ctx.root_key, &qctx);
            if status == QuoteStatus::Invalid {
                return None;
            }
            root_status = Some(status);
            prev = Previous {
                hash: element_hash(value)?,
                to: Some(q.to.clone()),
                agent: Some(q.agent.clone()),
                msg: Some(q.msg.clone()),
                at: Some(q.at),
            };
            person = Some(q.person.clone());
            root_agent = Some(q.agent.clone());
            root_words = Some(q.text);
        }
    }
    // The path starts with the agent the person typed to; with no root quote, with the agent the first link acted on a message from.
    let first = root_agent.unwrap_or_else(|| parsed.links[0].0.from.clone());
    let mut entries = vec![PathEntry {
        name: first,
        proven: true,
    }];
    let mut all_proven = true;
    let mut last_key = [0u8; 32];
    for (link, value) in &parsed.links {
        let continuous = link.prev == prev.hash
            && prev
                .to
                .as_ref()
                .is_none_or(|to| same_agent(to, &link.agent))
            && prev
                .agent
                .as_ref()
                .is_none_or(|a| same_agent(a, &link.from))
            && prev.msg.as_ref().is_none_or(|m| *m == link.on)
            && prev
                .at
                .is_none_or(|t| link.at >= t.saturating_sub(ctx.skew_secs))
            && link.at <= ctx.now.saturating_add(ctx.skew_secs);
        if !continuous {
            return None;
        }
        let key = verify_link(link)?;
        last_key = key;
        let instance = keys::instance_id(&key);
        let known = instance == ctx.from_instance || (ctx.knows_instance)(&instance);
        let proven = known && PROVEN_SEEN.contains(&link.seen.as_str());
        all_proven &= proven;
        entries.push(PathEntry {
            name: link.agent.clone(),
            proven,
        });
        prev = Previous {
            hash: element_hash(value)?,
            to: Some(link.to.clone()),
            agent: Some(link.agent.clone()),
            msg: Some(link.msg.clone()),
            at: Some(link.at),
        };
    }
    let (last, _) = parsed.links.last()?;
    if last.msg != ctx.msg_id
        || !same_agent(&last.to, ctx.to_agent)
        || !same_agent(&last.agent, ctx.from_agent)
        || keys::instance_id(&last_key) != ctx.from_instance
    {
        return None;
    }
    let status = match (&parsed.root, root_status) {
        (Root::Quote(_), Some(QuoteStatus::PersonAttested)) if all_proven => ChainStatus::Verified,
        (Root::Quote(_), Some(QuoteStatus::PersonAttestedStale)) if all_proven => {
            ChainStatus::Stale
        }
        (Root::Quote(_), Some(QuoteStatus::Unattested)) => ChainStatus::Unattested,
        (Root::Quote(_), _) => ChainStatus::Partial,
        (Root::Withheld(_), _) => ChainStatus::Rootless,
        (Root::None, _) => ChainStatus::Unrooted,
    };
    Some(ChainCheck {
        status,
        person,
        path: entries,
        root_status,
        root_words,
    })
}

/// What a receiver does with a message that declares `action` (section 6.3). `chain` is [`check`]'s answer (`None` when the
/// envelope has no chain) and `quote` the status of the envelope's own `quote` when it has one. `Ok` means the message may be
/// delivered; a message with no `action` always may.
pub fn required(
    action: Option<Action>,
    chain: Option<&Result<ChainCheck, Refusal>>,
    quote: Option<QuoteStatus>,
) -> Result<(), Refusal> {
    if action.is_none() || quote == Some(QuoteStatus::PersonAttested) {
        return Ok(());
    }
    match chain {
        Some(Err(refusal)) => Err(*refusal),
        Some(Ok(check)) => match check.status {
            ChainStatus::Verified => Ok(()),
            ChainStatus::Broken => Err(Refusal::ChainInvalid),
            ChainStatus::Stale => Err(Refusal::ChainStale),
            _ => Err(Refusal::ChainRequired),
        },
        None if quote == Some(QuoteStatus::PersonAttestedStale) => Err(Refusal::ChainStale),
        None => Err(Refusal::ChainRequired),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: i64 = 1_790_000_000;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn source<'a>(agent: &'a str, from: &'a str, msg: &'a str, to: &'a str) -> LinkSource<'a> {
        LinkSource {
            agent,
            from,
            on: "msg-0000001",
            digest: "AAAAAAAAAAAAAAAAAAAAAA",
            seen: "lan-verified",
            msg,
            to,
            at: NOW - 100,
        }
    }

    fn root() -> Value {
        let src = quote::QuoteSource {
            person: "mira",
            agent: "agent-a",
            at: NOW - 600,
            text: "looks good",
            nonce: &[3u8; quote::NONCE_BYTES],
            msg: "msg-0000001",
            to: "agent-b",
            now: NOW,
        };
        serde_json::to_value(quote::sign(&src, &key(3)).unwrap()).unwrap()
    }

    fn one_hop() -> Value {
        extend(
            Prior::Quote(&root()),
            &source("agent-b", "agent-a", "msg-0000002", "agent-r"),
            &key(5),
        )
        .unwrap()
    }

    fn instance() -> String {
        keys::instance_id(&key(5).verifying_key().to_bytes())
    }

    fn context<'a>(
        instance: &'a str,
        known: &'a dyn Fn(&str) -> bool,
        root_key: Option<&'a VerifyingKey>,
    ) -> ChainContext<'a> {
        ChainContext {
            msg_id: "msg-0000002",
            to_agent: "agent-r",
            from_agent: "agent-b",
            from_instance: instance,
            now: NOW,
            skew_secs: 300,
            root_key,
            knows_instance: known,
        }
    }

    #[test]
    fn an_agent_id_written_in_another_case_does_not_break_the_chain() {
        // The person's words went to "Agent-B", which acts as `agent-b`; every name after it is cased another way.
        let src = quote::QuoteSource {
            person: "mira",
            agent: "agent-a",
            at: NOW - 600,
            text: "looks good",
            nonce: &[3u8; quote::NONCE_BYTES],
            msg: "msg-0000001",
            to: "Agent-B",
            now: NOW,
        };
        let root = serde_json::to_value(quote::sign(&src, &key(3)).unwrap()).unwrap();
        let chain = extend(
            Prior::Quote(&root),
            &source("agent-b", "Agent-A", "msg-0000002", "Agent-R"),
            &key(5),
        )
        .unwrap();
        let vk = key(3).verifying_key();
        let known = |_: &str| false;
        let instance = instance();
        let mut ctx = context(&instance, &known, Some(&vk));
        ctx.from_agent = "AGENT-B";
        let got = check(&chain, &ctx).unwrap();
        assert_eq!(got.status, ChainStatus::Verified);
        // Another agent is still another agent.
        ctx.to_agent = "agent-s";
        assert_eq!(check(&chain, &ctx).unwrap().status, ChainStatus::Broken);
    }

    #[test]
    fn a_link_from_a_tied_instance_verifies() {
        let vk = key(3).verifying_key();
        let known = |_: &str| false;
        let got = check(&one_hop(), &context(&instance(), &known, Some(&vk))).unwrap();
        assert_eq!(got.status, ChainStatus::Verified);
        assert_eq!(got.path_text(), "mira>agent-a>agent-b");
        assert_eq!(got.root_words.as_deref(), Some("looks good"));
    }

    #[test]
    fn without_a_tie_for_the_root_the_chain_is_unattested() {
        let known = |_: &str| false;
        let got = check(&one_hop(), &context(&instance(), &known, None)).unwrap();
        assert_eq!(got.status, ChainStatus::Unattested);
    }

    #[test]
    fn a_changed_link_breaks_the_chain() {
        let vk = key(3).verifying_key();
        let known = |_: &str| false;
        let mut chain = one_hop();
        chain["links"][0]["seen"] = json!("wan-verified");
        let got = check(&chain, &context(&instance(), &known, Some(&vk))).unwrap();
        assert_eq!(got.status, ChainStatus::Broken);
        assert_eq!(got.path_text(), "");
    }

    #[test]
    fn a_chain_is_bounded() {
        let vk = key(3).verifying_key();
        let known = |_: &str| false;
        let mut chain = one_hop();
        let link = chain["links"][0].clone();
        chain["links"] = Value::Array(vec![link; MAX_LINKS + 1]);
        assert_eq!(
            check(&chain, &context(&instance(), &known, Some(&vk))),
            Err(Refusal::ChainTooLong)
        );
        assert_eq!(
            check(
                &json!({"links": []}),
                &context(&instance(), &known, Some(&vk))
            ),
            Err(Refusal::ChainInvalid)
        );
    }

    #[test]
    fn an_action_needs_a_verified_chain_or_a_fresh_quote() {
        let ok: Result<ChainCheck, Refusal> = Ok(ChainCheck {
            status: ChainStatus::Verified,
            person: None,
            path: vec![],
            root_status: None,
            root_words: None,
        });
        let act = Some(Action::Release);
        assert_eq!(required(None, None, None), Ok(()));
        assert_eq!(required(act, Some(&ok), None), Ok(()));
        assert_eq!(
            required(act, None, Some(QuoteStatus::PersonAttested)),
            Ok(())
        );
        assert_eq!(required(act, None, None), Err(Refusal::ChainRequired));
        assert_eq!(
            required(act, None, Some(QuoteStatus::PersonAttestedStale)),
            Err(Refusal::ChainStale)
        );
        assert_eq!(
            required(act, None, Some(QuoteStatus::Unattested)),
            Err(Refusal::ChainRequired)
        );
        assert_eq!(
            required(act, Some(&Err(Refusal::ChainTooLong)), None),
            Err(Refusal::ChainTooLong)
        );
    }

    #[test]
    fn the_four_actions_round_trip() {
        for a in Action::ALL {
            assert_eq!(Action::from_code(a.code()), Some(a));
        }
        assert_eq!(Action::from_code("launch"), None);
    }

    #[test]
    fn a_ninth_link_is_not_made() {
        let mut chain = one_hop();
        let link = chain["links"][0].clone();
        chain["links"] = Value::Array(vec![link; MAX_LINKS]);
        let err = extend(
            Prior::Chain(&chain),
            &source("agent-b", "agent-a", "msg-0000003", "agent-r"),
            &key(5),
        );
        assert_eq!(err, Err(ChainError::TooLong));
    }
}
