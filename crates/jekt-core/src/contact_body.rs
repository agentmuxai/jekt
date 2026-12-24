//! What the sealed body of a contact request or an answer holds (`spec/JEKT_V2_3_CONTACT_REQUESTS.md`, sections 5.1 and
//! 8.2). The body is sealed to the receiving install (part 5), so whoever carries the message reads none of it.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::contact::{hides, MAX_INTRO_CHARS, MAX_NAME_CHARS};
use crate::envelope::{valid_name, Envelope};
use crate::{keys, Refusal};

/// Most agents an answer names.
pub const MAX_ANSWER_AGENTS: usize = 16;
/// Longest transport address an answer gives, in characters.
pub const MAX_ADDRESS_CHARS: usize = 256;

/// What a request says about its sender.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Introduction {
    /// The name the sender goes by: its claim, and no more.
    pub name: String,
    pub intro: String,
    /// The X25519 key to seal the answer to, when the sender's install has one of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_key: Option<String>,
}

/// What an answer says: who the other side may write to, and where.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    /// The name the answering person goes by: a claim.
    pub name: String,
    /// The agents the other side may write to.
    pub agents: Vec<String>,
    /// Where messages for them are sent. What it means is the transport's.
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_key: Option<String>,
}

fn name_ok(name: &str) -> bool {
    (1..=MAX_NAME_CHARS).contains(&name.chars().count())
        && !name.trim().is_empty()
        && !name.chars().any(|c| c.is_control() || hides(c))
}

/// An agent's name as a person is shown it: the rule of a name for characters, and not one a machine handles itself.
pub(crate) fn shown_agent_ok(agent: &str) -> bool {
    valid_name(agent)
        && !agent.trim().is_empty()
        && !agent.trim_start().starts_with('_')
        && !agent.chars().any(|c| c.is_control() || hides(c))
}

fn seal_key_ok(key: Option<&str>) -> bool {
    key.is_none_or(|k| keys::b64url_decode(k).is_some_and(|k| k.len() == 32))
}

/// A payload of a sealed contact body.
trait Payload: Serialize + DeserializeOwned {
    fn well_formed(&self) -> bool;

    fn put(&self, envelope: &mut Envelope, recipient: &[u8; 32]) -> Option<()> {
        if !self.well_formed() {
            return None;
        }
        let before = std::mem::replace(&mut envelope.body.text, serde_json::to_string(self).ok()?);
        let sealed = envelope.seal_body(recipient);
        if sealed.is_none() {
            envelope.body.text = before;
        }
        sealed
    }

    fn take(envelope: &Envelope, secret: &[u8; 32]) -> Result<Self, Refusal> {
        if envelope.body.sealed.is_none() {
            return Err(Refusal::Malformed);
        }
        let payload: Self =
            serde_json::from_str(&envelope.open_body(secret)?).map_err(|_| Refusal::Malformed)?;
        if payload.well_formed() {
            Ok(payload)
        } else {
            Err(Refusal::Malformed)
        }
    }
}

impl Payload for Introduction {
    fn well_formed(&self) -> bool {
        name_ok(&self.name)
            && self.intro.chars().count() <= MAX_INTRO_CHARS
            && !self
                .intro
                .chars()
                .any(|c| (c.is_control() && c != '\n') || hides(c))
            && seal_key_ok(self.seal_key.as_deref())
    }
}

impl Payload for Answer {
    fn well_formed(&self) -> bool {
        name_ok(&self.name)
            && (1..=MAX_ANSWER_AGENTS).contains(&self.agents.len())
            && self.agents.iter().all(|agent| shown_agent_ok(agent))
            && (1..=MAX_ADDRESS_CHARS).contains(&self.address.chars().count())
            && !self
                .address
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || hides(c))
            && seal_key_ok(self.seal_key.as_deref())
    }
}

impl Introduction {
    /// Seal it as the body of `envelope`, to the X25519 key of the install `to.instance` names. Do this before the stamp
    /// and the proof, which cover the body. `None` (the envelope unchanged) when it breaks a rule or cannot be sealed.
    pub fn seal_into(&self, envelope: &mut Envelope, recipient: &[u8; 32]) -> Option<()> {
        self.put(envelope, recipient)
    }

    /// Open the body of a request with the X25519 secret of the install it is sealed to.
    pub fn open(envelope: &Envelope, secret: &[u8; 32]) -> Result<Introduction, Refusal> {
        Introduction::take(envelope, secret)
    }
}

impl Answer {
    /// As [`Introduction::seal_into`].
    pub fn seal_into(&self, envelope: &mut Envelope, recipient: &[u8; 32]) -> Option<()> {
        self.put(envelope, recipient)
    }

    /// As [`Introduction::open`].
    pub fn open(envelope: &Envelope, secret: &[u8; 32]) -> Result<Answer, Refusal> {
        Answer::take(envelope, secret)
    }
}
