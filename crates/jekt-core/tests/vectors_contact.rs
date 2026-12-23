//! Runs the 2.3 test vectors (`vectors/contact.json`) against this crate.

use ed25519_dalek::{SigningKey, VerifyingKey};
use jekt_core::contact;
use jekt_core::envelope::{self, VerifyOptions};
use jekt_core::keys;
use serde_json::{json, Value};

fn load() -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/contact.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap()
}

fn verifying_key(keys: &Value, name: &str) -> VerifyingKey {
    let seed = keys[name]["seed_byte"].as_u64().unwrap() as u8;
    SigningKey::from_bytes(&[seed; 32]).verifying_key()
}

#[test]
fn request_vectors() {
    let doc = load();
    let secret = keys::b64url_decode(doc["invitation"]["secret_b64url"].as_str().unwrap()).unwrap();
    let key = contact::invitation_key(&secret).unwrap();
    assert_eq!(
        keys::b64url(&key),
        doc["invitation"]["key_b64url"].as_str().unwrap()
    );
    let options = VerifyOptions::new(doc["now"].as_i64().unwrap());
    for case in doc["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let sender = verifying_key(&doc["keys"], case["verifying_key"].as_str().unwrap());
        let wire = &case["wire"];
        let got = envelope::verify(wire, &sender, &options).and_then(|env| {
            contact::check(
                &env,
                case["receiver_instance"].as_str().unwrap(),
                case["required_bits"].as_u64().unwrap() as u32,
                || contact::proves(&key, &wire["envelope"]),
            )
        });
        let got = match got {
            Ok(filed) => json!({"filed": {
                "name": filed.name,
                "intro": filed.intro,
                "invited": filed.invited,
                "stamp_bits": filed.stamp_bits,
            }}),
            Err(refusal) => json!({"refusal": refusal.code()}),
        };
        assert_eq!(got, case["expect"], "{name}");
        if name == "invited" {
            assert_eq!(
                contact::invitation_proof(&key, &wire["envelope"]).unwrap(),
                doc["invitation"]["invited_proof"].as_str().unwrap(),
            );
        }
    }
}

#[test]
fn stamp_vectors() {
    let doc = load();
    for case in doc["stamps"].as_array().unwrap() {
        let bits = contact::stamp_bits(
            case["receiver_instance"].as_str().unwrap(),
            case["from_key"].as_str().unwrap(),
            case["id"].as_str().unwrap(),
            case["created"].as_i64().unwrap(),
            case["nonce"].as_str().unwrap(),
        );
        assert_eq!(bits as u64, case["expect_bits"].as_u64().unwrap());
    }
}
