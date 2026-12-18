//! The reasons a receiver refuses, as the specification's conformance section (9) lists them.

/// A refusal, with the code a receipt carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Malformed,
    UnsupportedVersion,
    SignatureInvalid,
    NotCertified,
    UnsupportedCritical,
    TooOld,
    Expired,
    Replayed,
    UnknownRecipient,
    NotPermitted,
    UnsupportedBody,
    /// A receiver's dedup store is full (2.1, section 4.8): a state of the receiver, not a verdict on the message.
    Busy,
    /// A message that asks for a sensitive action carries no verified chain (2.2, section 6.3).
    ChainRequired,
    /// Its chain's root words are over 24 hours old.
    ChainStale,
    /// Its chain's shape is wrong, or a check of it failed.
    ChainInvalid,
    /// Its chain passes a bound.
    ChainTooLong,
}

impl Refusal {
    /// Every refusal, in the order of the specification's list.
    pub const ALL: [Refusal; 16] = [
        Refusal::Malformed,
        Refusal::UnsupportedVersion,
        Refusal::SignatureInvalid,
        Refusal::NotCertified,
        Refusal::UnsupportedCritical,
        Refusal::TooOld,
        Refusal::Expired,
        Refusal::Replayed,
        Refusal::UnknownRecipient,
        Refusal::NotPermitted,
        Refusal::UnsupportedBody,
        Refusal::Busy,
        Refusal::ChainRequired,
        Refusal::ChainStale,
        Refusal::ChainInvalid,
        Refusal::ChainTooLong,
    ];

    /// The code a `refused` receipt carries as its `reason`.
    pub fn code(self) -> &'static str {
        match self {
            Refusal::Malformed => "malformed",
            Refusal::UnsupportedVersion => "unsupported_version",
            Refusal::SignatureInvalid => "signature_invalid",
            Refusal::NotCertified => "not_certified",
            Refusal::UnsupportedCritical => "unsupported_critical",
            Refusal::TooOld => "too_old",
            Refusal::Expired => "expired",
            Refusal::Replayed => "replayed",
            Refusal::UnknownRecipient => "unknown_recipient",
            Refusal::NotPermitted => "not_permitted",
            Refusal::UnsupportedBody => "unsupported_body",
            Refusal::Busy => "busy",
            Refusal::ChainRequired => "chain_required",
            Refusal::ChainStale => "chain_stale",
            Refusal::ChainInvalid => "chain_invalid",
            Refusal::ChainTooLong => "chain_too_long",
        }
    }

    /// The refusal with this code, if there is one.
    pub fn from_code(code: &str) -> Option<Refusal> {
        Refusal::ALL.into_iter().find(|r| r.code() == code)
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for Refusal {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_round_trips_and_is_unique() {
        for r in Refusal::ALL {
            assert_eq!(Refusal::from_code(r.code()), Some(r));
        }
        let mut codes: Vec<_> = Refusal::ALL.iter().map(|r| r.code()).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), Refusal::ALL.len());
        assert_eq!(Refusal::from_code("nonsense"), None);
    }
}
