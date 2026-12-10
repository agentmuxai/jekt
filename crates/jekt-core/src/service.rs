//! Service identities (see `spec/JEKT_V2_PART4_SERVICE_IDENTITIES.md`): a named sender that is not an agent a person works with,
//! accepted by the receiving machine's own registry. This module checks an envelope against one registry entry; where the
//! registry is kept, and who may write it, is the machine's.

use crate::envelope::{Envelope, Kind, Tier};
use crate::{keys, Refusal};
use ed25519_dalek::VerifyingKey;

/// Longest name of a service, in characters.
pub const MAX_NAME_CHARS: usize = 64;

/// Whether `name` is a service name: 1 to 64 characters of `a-z 0-9 . _ -`.
pub fn valid_name(name: &str) -> bool {
    (1..=MAX_NAME_CHARS).contains(&name.len())
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// One service in a machine's registry.
#[derive(Clone, Debug)]
pub struct Entry {
    pub name: String,
    /// The public keys the machine accepts for the service (more than one while a key changes).
    pub keys: Vec<VerifyingKey>,
    /// The kinds the service may send.
    pub kinds: Vec<Kind>,
    /// The tier given to its notices when the envelope does not declare `sensitive`: `Info` or `Coord`.
    pub max_tier: Tier,
    /// The agents it may send to; `"*"` means any.
    pub to: Vec<String>,
}

/// What a checked service envelope is admitted as.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admitted {
    pub name: String,
    /// The tier the receiver gives it.
    pub tier: Tier,
}

impl Entry {
    /// The registered key whose id is `key_id`, if any: the key to verify the envelope signature with.
    pub fn key_for(&self, key_id: &str) -> Option<&VerifyingKey> {
        self.keys
            .iter()
            .find(|k| keys::key_id(&k.to_bytes()) == key_id)
    }
}

/// Check an envelope whose signature has verified (with [`Entry::key_for`]) against the registry entry for its service
/// (part 4 section 4): its name and key, its kind and its recipient. `NotCertified` for a name or key the registry does not
/// hold, `NotPermitted` for a kind or recipient it does not allow, `Malformed` for an envelope that is not a service's.
pub fn check(envelope: &Envelope, entry: &Entry) -> Result<Admitted, Refusal> {
    let Some(name) = &envelope.service else {
        return Err(Refusal::Malformed);
    };
    if *name != entry.name || entry.key_for(&envelope.from.key).is_none() {
        return Err(Refusal::NotCertified);
    }
    if !entry.kinds.contains(&envelope.kind)
        || !entry.to.iter().any(|t| t == "*" || *t == envelope.to.agent)
    {
        return Err(Refusal::NotPermitted);
    }
    let tier = if envelope.tier == Tier::Sensitive {
        Tier::Sensitive
    } else {
        entry.max_tier
    };
    Ok(Admitted {
        name: name.clone(),
        tier,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::{self, Reply};

    fn entry() -> Entry {
        let key = envelope::test_support::signing_key(7);
        Entry {
            name: "ci".into(),
            keys: vec![key.verifying_key()],
            kinds: vec![Kind::Info, Kind::Status, Kind::Result],
            max_tier: Tier::Info,
            to: vec!["*".into()],
        }
    }

    fn from_ci() -> Envelope {
        let key = envelope::test_support::signing_key(7);
        let mut from = envelope::test_support::sender(7);
        from.agent = "ci".into();
        let mut env = envelope::test_support::envelope(1_790_000_000);
        env.from = from;
        env.from.key = keys::key_id(&key.verifying_key().to_bytes());
        env.kind = Kind::Status;
        env.reply = Reply::Never;
        env.service = Some("ci".into());
        env.crit = Some(vec!["service".into()]);
        env
    }

    #[test]
    fn a_service_envelope_from_a_registered_key_is_admitted_with_the_entrys_tier() {
        let env = from_ci();
        assert_eq!(env.validate_syntax(), Ok(()));
        assert_eq!(
            check(&env, &entry()),
            Ok(Admitted {
                name: "ci".into(),
                tier: Tier::Info
            })
        );
        let mut careful = from_ci();
        careful.tier = Tier::Sensitive;
        assert_eq!(
            check(&careful, &entry()).unwrap().tier,
            Tier::Sensitive,
            "a service may make a notice more careful"
        );
        let mut coord = entry();
        coord.max_tier = Tier::Coord;
        assert_eq!(check(&env, &coord).unwrap().tier, Tier::Coord);
    }

    #[test]
    fn a_name_or_key_the_registry_does_not_hold_is_not_certified() {
        let mut other_name = from_ci();
        other_name.service = Some("review".into());
        assert_eq!(check(&other_name, &entry()), Err(Refusal::NotCertified));
        let mut other_key = entry();
        other_key.keys = vec![envelope::test_support::signing_key(9).verifying_key()];
        assert_eq!(check(&from_ci(), &other_key), Err(Refusal::NotCertified));
        let mut rotated = entry();
        rotated
            .keys
            .push(envelope::test_support::signing_key(9).verifying_key());
        assert!(
            check(&from_ci(), &rotated).is_ok(),
            "a key being replaced keeps working beside the new one"
        );
    }

    #[test]
    fn a_kind_or_recipient_the_entry_does_not_allow_is_not_permitted() {
        let mut work = from_ci();
        work.kind = Kind::Work;
        assert_eq!(check(&work, &entry()), Err(Refusal::NotPermitted));
        let mut narrow = entry();
        narrow.to = vec!["someone-else".into()];
        assert_eq!(check(&from_ci(), &narrow), Err(Refusal::NotPermitted));
    }

    #[test]
    fn what_a_service_envelope_must_and_must_not_say() {
        let mut asks = from_ci();
        asks.reply = Reply::Optional;
        assert_eq!(
            asks.validate_syntax(),
            Err(Refusal::Malformed),
            "a service asks for nothing back"
        );
        let mut receipt = from_ci();
        receipt.receipt = Some(true);
        assert_eq!(receipt.validate_syntax(), Err(Refusal::Malformed));
        let mut quoted = from_ci();
        quoted.quote = Some(serde_json::json!({}));
        assert_eq!(quoted.validate_syntax(), Err(Refusal::Malformed));
        let mut agent = from_ci();
        agent.from.agent = "beeb".into();
        assert_eq!(
            agent.validate_syntax(),
            Err(Refusal::Malformed),
            "from.agent is the service name"
        );
        let mut name = from_ci();
        name.service = Some("CI".into());
        name.from.agent = "CI".into();
        assert_eq!(name.validate_syntax(), Err(Refusal::Malformed));
        let mut not_critical = from_ci();
        not_critical.crit = None;
        assert_eq!(
            not_critical.validate_syntax(),
            Err(Refusal::UnsupportedCritical),
            "a receiver without part 4 must refuse it"
        );
    }

    #[test]
    fn an_envelope_that_is_not_a_services_is_not_checked_as_one() {
        let mut plain = from_ci();
        plain.service = None;
        assert_eq!(check(&plain, &entry()), Err(Refusal::Malformed));
    }
}
