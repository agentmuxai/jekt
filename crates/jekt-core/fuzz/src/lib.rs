//! What the fuzz targets share: the fixed keys, clock and ids that the vectors use, and the checks each target runs.

use ed25519_dalek::{SigningKey, VerifyingKey};
use jekt_core::envelope::{self, VerifyOptions};
use jekt_core::quote::{self, QuoteContext};
use jekt_core::receipt;
use serde_json::Value;

/// The clock every check runs at (the vectors' `now`).
pub const NOW: i64 = 1_790_000_000;
pub const SKEW_SECS: i64 = 300;
pub const WINDOW_SECS: i64 = 2100;
/// The id and recipient a quote is checked against, and the message a receipt must answer.
pub const MSG_ID: &str = "msg-0000001";
pub const TO_AGENT: &str = "bob";
pub const SENT_HASH: &str = "RDF5qMYynEjU2WjigrQtA9CFKE-oRM6Uekunc_cI2CQ";

fn key(seed: u8) -> VerifyingKey {
    SigningKey::from_bytes(&[seed; 32]).verifying_key()
}

/// The vectors' `agent` key: the key envelopes are verified under.
pub fn agent_key() -> VerifyingKey {
    key(1)
}

/// The vectors' `sender_instance` key: the key quotes are checked under.
pub fn sender_instance_key() -> VerifyingKey {
    key(3)
}

/// The vectors' `receiver_instance` key: the key receipts are verified under.
pub fn receiver_instance_key() -> VerifyingKey {
    key(4)
}

/// The envelope check: the hash of the signed bytes if the message is accepted, else the refusal's code.
pub fn envelope_result(wire: &Value) -> String {
    let opts = VerifyOptions {
        now: NOW,
        skew_secs: SKEW_SECS,
        window_secs: WINDOW_SECS,
    };
    match envelope::verify(wire, &agent_key(), &opts) {
        Ok(_) => match wire.get("envelope").map(envelope::envelope_hash) {
            Some(Ok(hash)) => format!("ok:{hash}"),
            _ => "ok-but-unhashable".to_string(),
        },
        Err(refusal) => refusal.code().to_string(),
    }
}

/// The receipt check: `ok`, or the code of the error.
pub fn receipt_result(wire: &Value) -> String {
    match receipt::verify(wire, &receiver_instance_key(), MSG_ID, SENT_HASH) {
        Ok(_) => "ok".to_string(),
        Err(receipt::ReceiptError::Malformed) => "malformed".to_string(),
        Err(receipt::ReceiptError::SignatureInvalid) => "signature_invalid".to_string(),
        Err(receipt::ReceiptError::WrongMessage) => "wrong_message".to_string(),
    }
}

/// The quote status, checked under the sending instance's key (`tied`) or with no key tying it to the person.
pub fn quote_result(quote_value: &Value, tied: bool) -> &'static str {
    let ctx = QuoteContext {
        msg_id: MSG_ID,
        to_agent: TO_AGENT,
        now: NOW,
        skew_secs: SKEW_SECS,
    };
    let key = sender_instance_key();
    quote::check_quote(quote_value, tied.then_some(&key), &ctx).as_str()
}
