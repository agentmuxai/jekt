//! Receipts (part 1, 7.4): what the receiving machine says happened to a message, signed by its instance key.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::canonical::{self, CanonError};
use crate::envelope::WireSignature;
use crate::error::Refusal;
use crate::keys;
use crate::{domain_bytes, ENVELOPE_VERSION, RECEIPT_DOMAIN};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// The receiving machine took responsibility for the message.
    Accepted,
    /// The message was injected into the agent's conversation.
    Delivered,
    /// It was not accepted; `reason` says why.
    Refused,
    /// It was accepted and expired before delivery.
    Expired,
}

impl State {
    /// `delivered`, `refused` and `expired` end a message's story; `accepted` does not.
    pub fn is_terminal(self) -> bool {
        !matches!(self, State::Accepted)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub v: u64,
    /// The `id` of the message it answers.
    pub msg: String,
    /// [`crate::envelope::envelope_hash`] of that message.
    pub env: String,
    pub state: State,
    /// One of the codes of [`Refusal`], with `refused` and only then.
    pub reason: Option<String>,
    pub at: i64,
    /// The instance id of the receiving machine.
    pub by: String,
}

impl Receipt {
    /// A receipt for a message with this id and hash, as said by `by` at `at`.
    pub fn new(
        msg: &str,
        env: &str,
        state: State,
        refusal: Option<Refusal>,
        at: i64,
        by: &str,
    ) -> Receipt {
        Receipt {
            v: ENVELOPE_VERSION,
            msg: msg.to_string(),
            env: env.to_string(),
            state,
            reason: refusal.map(|r| r.code().to_string()),
            at,
            by: by.to_string(),
        }
    }

    fn well_formed(&self) -> bool {
        let reason_ok = match (self.state, &self.reason) {
            (State::Refused, Some(code)) => Refusal::from_code(code).is_some(),
            (State::Refused, None) => false,
            (_, reason) => reason.is_none(),
        };
        self.v == ENVELOPE_VERSION
            && reason_ok
            && self.at >= 0
            && keys::b64url_decode(&self.env).map(|h| h.len()) == Some(32)
            && (8..=64).contains(&self.msg.len())
    }
}

/// A receipt and the instance key's signature over it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReceipt {
    pub receipt: Receipt,
    pub sig: WireSignature,
}

impl SignedReceipt {
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).expect("a signed receipt is always serialisable")
    }
}

/// Why a receipt was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptError {
    /// Not a receipt of this version, or out of bounds.
    Malformed,
    /// The signature does not verify under the receiving instance's key.
    SignatureInvalid,
    /// It verifies but answers some other message than the one the sender sent.
    WrongMessage,
}

impl std::fmt::Display for ReceiptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ReceiptError::Malformed => "malformed receipt",
            ReceiptError::SignatureInvalid => "receipt signature invalid",
            ReceiptError::WrongMessage => "receipt answers another message",
        })
    }
}

impl std::error::Error for ReceiptError {}

fn receipt_bytes(receipt: &Receipt) -> Result<Vec<u8>, CanonError> {
    let value = serde_json::to_value(receipt).expect("a receipt is always serialisable");
    Ok(domain_bytes(
        RECEIPT_DOMAIN,
        &canonical::canonicalize(&value)?,
    ))
}

/// Sign `receipt` with the receiving machine's instance key.
pub fn sign(receipt: &Receipt, instance_key: &SigningKey) -> Result<SignedReceipt, ReceiptError> {
    if !receipt.well_formed() {
        return Err(ReceiptError::Malformed);
    }
    let signature =
        instance_key.sign(&receipt_bytes(receipt).map_err(|_| ReceiptError::Malformed)?);
    Ok(SignedReceipt {
        receipt: receipt.clone(),
        sig: WireSignature {
            alg: "ed25519".to_string(),
            key: keys::key_id(&instance_key.verifying_key().to_bytes()),
            sig: keys::b64url(&signature.to_bytes()),
        },
    })
}

/// Check a receipt a sender received for the message it sent (`sent_id` and `sent_hash`): it must be well formed, signed
/// by `instance_key` (the key of the instance the message went to) and name that message and hash. A receipt that does not
/// pass is dropped by the caller without effect.
pub fn verify(
    wire: &Value,
    instance_key: &VerifyingKey,
    sent_id: &str,
    sent_hash: &str,
) -> Result<Receipt, ReceiptError> {
    let receipt = verify_signed(wire, instance_key)?;
    if receipt.msg != sent_id || receipt.env != sent_hash {
        return Err(ReceiptError::WrongMessage);
    }
    Ok(receipt)
}

/// As [`verify`], for a message sent more than once (2.1, section 4.3): the receipt may name the hash of **any** attempt in
/// `attempt_hashes` (in the order the attempts were made). Returns the receipt and the 1-based number of the attempt it names.
pub fn verify_any_attempt(
    wire: &Value,
    instance_key: &VerifyingKey,
    sent_id: &str,
    attempt_hashes: &[String],
) -> Result<(Receipt, usize), ReceiptError> {
    let receipt = verify_signed(wire, instance_key)?;
    let named = attempt_hashes.iter().position(|h| *h == receipt.env);
    match named {
        Some(index) if receipt.msg == sent_id => Ok((receipt, index + 1)),
        _ => Err(ReceiptError::WrongMessage),
    }
}

/// The shape and the signature of a receipt, without the question of which message it answers.
fn verify_signed(wire: &Value, instance_key: &VerifyingKey) -> Result<Receipt, ReceiptError> {
    let signed: SignedReceipt =
        serde_json::from_value(wire.clone()).map_err(|_| ReceiptError::Malformed)?;
    if signed.sig.alg != "ed25519" || !signed.receipt.well_formed() {
        return Err(ReceiptError::Malformed);
    }
    if signed.sig.key != keys::key_id(&instance_key.to_bytes())
        || signed.receipt.by != keys::instance_id(&instance_key.to_bytes())
    {
        return Err(ReceiptError::SignatureInvalid);
    }
    let bytes = receipt_bytes(&signed.receipt).map_err(|_| ReceiptError::Malformed)?;
    let sig: [u8; 64] = keys::b64url_decode(&signed.sig.sig)
        .and_then(|b| b.try_into().ok())
        .ok_or(ReceiptError::SignatureInvalid)?;
    instance_key
        .verify_strict(&bytes, &Signature::from_bytes(&sig))
        .map_err(|_| ReceiptError::SignatureInvalid)?;
    Ok(signed.receipt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::{envelope_hash, test_support::envelope};
    use serde_json::json;

    fn instance_key() -> SigningKey {
        SigningKey::from_bytes(&[9u8; 32])
    }

    fn instance_id() -> String {
        keys::instance_id(&instance_key().verifying_key().to_bytes())
    }

    fn sent() -> (String, String) {
        let env = envelope(1_790_000_000);
        (env.id.clone(), envelope_hash(&env.to_value()).unwrap())
    }

    fn receipt(state: State, refusal: Option<Refusal>) -> Receipt {
        let (id, hash) = sent();
        Receipt::new(&id, &hash, state, refusal, 1_790_000_005, &instance_id())
    }

    #[test]
    fn each_state_signs_and_verifies() {
        let (id, hash) = sent();
        for (state, refusal) in [
            (State::Accepted, None),
            (State::Delivered, None),
            (State::Expired, None),
            (State::Refused, Some(Refusal::NotPermitted)),
        ] {
            let signed = sign(&receipt(state, refusal), &instance_key()).unwrap();
            let got = verify(
                &signed.to_value(),
                &instance_key().verifying_key(),
                &id,
                &hash,
            )
            .unwrap();
            assert_eq!(got.state, state);
        }
    }

    #[test]
    fn a_refusal_needs_a_known_code_and_nothing_else_has_one() {
        let mut r = receipt(State::Refused, Some(Refusal::Replayed));
        r.reason = None;
        assert_eq!(
            sign(&r, &instance_key()).unwrap_err(),
            ReceiptError::Malformed
        );
        r.reason = Some("because".to_string());
        assert_eq!(
            sign(&r, &instance_key()).unwrap_err(),
            ReceiptError::Malformed
        );
        let mut d = receipt(State::Delivered, None);
        d.reason = Some("replayed".to_string());
        assert_eq!(
            sign(&d, &instance_key()).unwrap_err(),
            ReceiptError::Malformed
        );
    }

    #[test]
    fn a_receipt_for_another_message_answers_nothing() {
        let (id, hash) = sent();
        let signed = sign(&receipt(State::Delivered, None), &instance_key())
            .unwrap()
            .to_value();
        let key = instance_key().verifying_key();
        assert_eq!(
            verify(
                &signed,
                &key,
                &id,
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            )
            .unwrap_err(),
            ReceiptError::WrongMessage
        );
        assert_eq!(
            verify(&signed, &key, "another-id-1", &hash).unwrap_err(),
            ReceiptError::WrongMessage
        );
    }

    #[test]
    fn a_receipt_signed_by_another_instance_or_altered_fails() {
        let (id, hash) = sent();
        let signed = sign(&receipt(State::Delivered, None), &instance_key()).unwrap();
        let other = SigningKey::from_bytes(&[10u8; 32]).verifying_key();
        assert_eq!(
            verify(&signed.to_value(), &other, &id, &hash).unwrap_err(),
            ReceiptError::SignatureInvalid
        );
        let mut wire = signed.to_value();
        wire["receipt"]["state"] = json!("accepted");
        assert_eq!(
            verify(&wire, &instance_key().verifying_key(), &id, &hash).unwrap_err(),
            ReceiptError::SignatureInvalid
        );
        let mut wire = signed.to_value();
        wire["receipt"]["at"] = json!(1);
        assert_eq!(
            verify(&wire, &instance_key().verifying_key(), &id, &hash).unwrap_err(),
            ReceiptError::SignatureInvalid
        );
    }

    #[test]
    fn the_domain_keeps_a_receipt_signature_from_being_an_envelope_signature() {
        let r = receipt(State::Delivered, None);
        let value = serde_json::to_value(&r).unwrap();
        let wrong = domain_bytes(
            crate::SIGN_DOMAIN,
            &canonical::canonicalize(&value).unwrap(),
        );
        let mut wire = sign(&r, &instance_key()).unwrap().to_value();
        wire["sig"]["sig"] = json!(keys::b64url(&instance_key().sign(&wrong).to_bytes()));
        let (id, hash) = sent();
        assert_eq!(
            verify(&wire, &instance_key().verifying_key(), &id, &hash).unwrap_err(),
            ReceiptError::SignatureInvalid
        );
    }

    #[test]
    fn shape_errors_are_malformed() {
        let (id, hash) = sent();
        let key = instance_key().verifying_key();
        let mut wire = sign(&receipt(State::Delivered, None), &instance_key())
            .unwrap()
            .to_value();
        wire["receipt"]["extra"] = json!(1);
        assert_eq!(
            verify(&wire, &key, &id, &hash).unwrap_err(),
            ReceiptError::Malformed
        );
        assert_eq!(
            verify(&json!({}), &key, &id, &hash).unwrap_err(),
            ReceiptError::Malformed
        );
        assert!(State::Delivered.is_terminal() && !State::Accepted.is_terminal());
    }
}
