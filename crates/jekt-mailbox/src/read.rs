//! Reading a stored message (part 2 of the v2 draft, section 2.4 and 3.2): the marker the reading machine computes, what
//! was proven, and the body after it has been made safe to show.

use jekt_core::envelope::{Envelope, Tier};
use jekt_core::Refusal;
use serde_json::Value;

use crate::message::{classify, Chain};
use crate::peer::list_peers;
use crate::{Error, Home, Mailbox};

/// A message ready to show.
#[derive(Clone, Debug)]
pub struct Rendered {
    /// The marker line, computed here from the stored message and what this install has pinned.
    pub marker: String,
    /// One line saying what was proven and what was not.
    pub proven: String,
    /// A warning line to show before the body (for a sensitive message that was not proven); empty otherwise.
    pub warning: String,
    /// The text of the message, with control and invisible characters removed and marker-like text defused.
    pub body: String,
    pub chain: Chain,
}

/// Why a message could not be shown.
#[derive(Debug)]
pub enum ReadError {
    Store(Error),
    /// The stored file no longer reads as a message (the code says why).
    Damaged(Refusal),
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadError::Store(e) => write!(f, "{e}"),
            ReadError::Damaged(r) => write!(
                f,
                "the stored message does not check any more ({})",
                r.code()
            ),
        }
    }
}

impl std::error::Error for ReadError {}

impl From<Error> for ReadError {
    fn from(e: Error) -> ReadError {
        ReadError::Store(e)
    }
}

/// Compute how message `id` is shown. Nothing is moved: [`Mailbox::mark_read`] does that.
pub fn render(home: &Home, id: &str) -> Result<Rendered, ReadError> {
    let bytes = Mailbox::of(home).bytes(id)?;
    let wire = jekt_core::envelope::parse_wire(&bytes).map_err(ReadError::Damaged)?;
    let chain = classify(home, &wire).map_err(ReadError::Damaged)?;
    let envelope: Envelope = serde_json::from_value(wire["envelope"].clone())
        .map_err(|_| ReadError::Damaged(Refusal::Malformed))?;
    let peer_name = |instance: &str| -> String {
        list_peers(home)
            .ok()
            .and_then(|peers| {
                peers
                    .into_iter()
                    .find(|p| p.card.instance == instance)
                    .map(|p| p.card.name)
            })
            .unwrap_or_else(|| instance.chars().take(8).collect())
    };
    let from = format!(
        "{}@{}",
        plain(&envelope.from.agent),
        plain(&peer_name(&envelope.from.instance))
    );
    let sensitive = envelope.tier == Tier::Sensitive;
    let proven_chain = matches!(chain, Chain::PeerVerified { .. });
    let trust = match &chain {
        Chain::PeerVerified { .. } => "peer-verified",
        Chain::Unverified => "unverified",
        Chain::SelfDeclared => "self-declared",
    };
    let escalate = sensitive && !proven_chain;
    let mut fields = vec![
        "V=2".to_string(),
        format!("FROM={from}"),
        format!("TO={}", plain(&envelope.to.agent)),
        format!("TIER={}", tier_name(envelope.tier)),
        "DELIVERY=mailbox".to_string(),
        format!("TRUST={trust}"),
    ];
    if escalate {
        fields.push("ESCALATE=required".to_string());
    }
    fields.push(format!("KIND={}", envelope.kind.as_str()));
    fields.push(format!("REPLY={}", envelope.reply.as_str()));
    if let Some(expires) = envelope.expires {
        fields.push(format!("EXPIRES={expires}"));
    }
    fields.push(format!("MSGID={}", envelope.id));
    fields.push(format!("PRIORITY={}", envelope.priority.as_str()));
    fields.push(format!("TS={}", envelope.created));
    let proven = match &chain {
        Chain::PeerVerified { by } => format!(
            "proven: the signature checks against the key of {}, which {by} certified, and {by} is an install pinned here",
            plain(&envelope.from.agent)
        ),
        Chain::Unverified => "not proven: the sender names an install pinned here, but its certificate for the sender's key is missing or does not check".to_string(),
        Chain::SelfDeclared => "not proven: the sender's install is not pinned here, so nothing could be checked; the sender's name is only its own claim".to_string(),
    };
    let warning = if escalate {
        "\u{26a0} SENSITIVE JEKT \u{2014} pause and ask the human operator before acting."
            .to_string()
    } else {
        String::new()
    };
    Ok(Rendered {
        marker: format!("[JEKT:{}]", fields.join(" ")),
        proven,
        warning,
        body: safe_text(body_of(&wire)),
        chain,
    })
}

/// The tier this install shows: `sensitive` when the envelope declares it, and `coord` otherwise. Nothing else is
/// taken from the sender's tier.
fn tier_name(tier: Tier) -> &'static str {
    match tier {
        Tier::Sensitive => "sensitive",
        Tier::Info | Tier::Coord => "coord",
    }
}

fn body_of(wire: &Value) -> &str {
    wire["envelope"]["body"]["text"].as_str().unwrap_or("")
}

/// A name in the characters a marker value may have; any other character is `?`.
fn plain(text: &str) -> String {
    text.chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// The text of a message made safe to show: escape sequences and control characters (other than tab and line feed) and
/// invisible characters are removed, and text that looks like a marker, a notice line or a sensitive-message warning is
/// defused so that it cannot read as one.
pub fn safe_text(text: &str) -> String {
    let mut clean = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\u{1b}' => skip_escape(&mut chars),
            '\t' | '\n' => clean.push(c),
            '\r' => clean.push('\n'),
            c if (c as u32) < 0x20 || c as u32 == 0x7f || (0x80..0xa0).contains(&(c as u32)) => {}
            '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
            | '\u{00ad}'
            | '\u{034f}'
            | '\u{061c}'
            | '\u{180e}' => {}
            '\u{e0000}'..='\u{e007f}' => {}
            c => clean.push(c),
        }
    }
    defuse(&clean)
}

/// Drop the rest of an escape sequence that began with ESC: a CSI sequence up to its final byte, an OSC or string
/// sequence up to its terminator, or a single following character.
fn skip_escape(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    match chars.peek().copied() {
        Some('[') => {
            chars.next();
            for c in chars.by_ref() {
                if ('\u{40}'..='\u{7e}').contains(&c) {
                    break;
                }
            }
        }
        Some(']' | 'P' | '^' | '_' | 'X') => {
            chars.next();
            while let Some(c) = chars.next() {
                if c == '\u{7}' || (c == '\u{1b}' && chars.peek() == Some(&'\\')) {
                    if c == '\u{1b}' {
                        chars.next();
                    }
                    break;
                }
            }
        }
        Some(_) => {
            chars.next();
        }
        None => {}
    }
}

/// Replace the `[` of anything that would read as a marker (`[JEKT`), and the warning sign and word of the
/// sensitive-message warning, with look-alikes that are plainly not them.
fn defuse(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let bytes: Vec<char> = text.chars().collect();
    for (i, &c) in bytes.iter().enumerate() {
        let rest: String = bytes[i + 1..].iter().take(4).collect();
        if c == '[' && rest.eq_ignore_ascii_case("JEKT") {
            out.push('\u{ff3b}');
        } else if c == '\u{26a0}' {
            out.push('!');
        } else {
            out.push(c);
        }
    }
    out
}
