//! Runs the 2.3 test vectors (`vectors/contact.json`) against this crate.

use jekt_core::contact;
use jekt_core::envelope::VerifyOptions;
use jekt_core::keys;
use serde_json::{json, Value};

fn seal_secret(of: &Value) -> [u8; 32] {
    let hex = of["seal_secret_hex"].as_str().unwrap();
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

fn load() -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/contact.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap()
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
    let secret = seal_secret(&doc["receiver"]);
    for case in doc["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let wire = &case["wire"];
        let got = contact::verify(wire, &options).and_then(|env| {
            contact::check(
                &env,
                case["receiver_instance"].as_str().unwrap(),
                case["required_bits"].as_u64().unwrap() as u32,
                &secret,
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
fn answer_vectors() {
    let doc = load();
    let options = VerifyOptions::new(doc["now"].as_i64().unwrap());
    let secret = seal_secret(&doc["requester"]);
    for case in doc["answers"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let waited = &case["waited_for"];
        let got = contact::verify(&case["wire"], &options).and_then(|env| {
            contact::check_answer(
                &env,
                case["receiver_instance"].as_str().unwrap(),
                &secret,
                |from, request| {
                    waited["instance"].as_str() == Some(from)
                        && waited["request"].as_str() == Some(request)
                },
            )
        });
        let got = match got {
            Ok(Some(answer)) => json!({ "answer": answer }),
            Ok(None) => json!({ "dropped": true }),
            Err(refusal) => json!({ "refusal": refusal.code() }),
        };
        assert_eq!(got, case["expect"], "{name}");
    }
}

#[test]
fn contact_message_vectors() {
    let doc = load();
    let options = VerifyOptions::new(doc["now"].as_i64().unwrap());
    let secret = seal_secret(&doc["receiver"]);
    for case in doc["messages"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let pinned: [u8; 32] = keys::b64url_decode(case["pinned_instance_key"].as_str().unwrap())
            .and_then(|k| k.try_into().ok())
            .unwrap();
        let got = contact::verify_message(&case["wire"], &pinned, &options)
            .and_then(|env| env.open_body(&secret));
        let got = match got {
            Ok(text) => json!({ "text": text }),
            Err(refusal) => json!({ "refusal": refusal.code() }),
        };
        assert_eq!(got, case["expect"], "{name}");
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
