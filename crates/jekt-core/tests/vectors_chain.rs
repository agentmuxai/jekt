//! Runs the 2.2 test vectors (`vectors/chain.json`) against this crate.

use ed25519_dalek::{SigningKey, VerifyingKey};
use jekt_core::chain::{
    self, Action, ChainCheck, ChainContext, ChainError, LinkSource, PathEntry, Prior,
};
use jekt_core::quote::{self, QuoteContext, QuoteStatus};
use jekt_core::Refusal;
use serde_json::Value;

fn load() -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/chain.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap()
}

fn signing_key(keys: &Value, name: &str) -> SigningKey {
    let seed = keys[name]["seed_byte"].as_u64().unwrap() as u8;
    SigningKey::from_bytes(&[seed; 32])
}

fn status_name(s: QuoteStatus) -> &'static str {
    s.as_str()
}

#[test]
fn receiver_cases() {
    let doc = load();
    let keys = &doc["keys"];
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() > 80, "the vector file has its cases");
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let receiver = &case["receiver"];
        let env = &case["envelope"];
        let expect = &case["expect"];
        let now = receiver["now"].as_i64().unwrap();
        let skew = receiver["skew_secs"].as_i64().unwrap();
        let known: Vec<String> = receiver["known_instances"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let root_key: Option<VerifyingKey> = receiver["root_key"]
            .as_str()
            .map(|n| signing_key(keys, n).verifying_key());
        let knows = |id: &str| known.iter().any(|k| k == id);
        let msg_id = env["id"].as_str().unwrap();
        let to_agent = env["to"]["agent"].as_str().unwrap();
        let ctx = ChainContext {
            msg_id,
            to_agent,
            from_agent: env["from"]["agent"].as_str().unwrap(),
            from_instance: env["from"]["instance"].as_str().unwrap(),
            now,
            skew_secs: skew,
            root_key: root_key.as_ref(),
            knows_instance: &knows,
        };
        // The action: a name outside the set is malformed before anything else.
        let action = match env.get("action").and_then(Value::as_str) {
            None => None,
            Some(code) => match Action::from_code(code) {
                Some(a) => Some(a),
                None => {
                    assert_eq!(
                        expect["refusal"].as_str(),
                        Some("malformed"),
                        "{name}: an unknown action"
                    );
                    continue;
                }
            },
        };
        let result = env.get("chain").map(|c| chain::check(c, &ctx));
        let quote_status = env.get("quote").map(|q| {
            quote::check_quote(
                q,
                root_key.as_ref(),
                &QuoteContext {
                    msg_id,
                    to_agent,
                    now,
                    skew_secs: skew,
                },
            )
        });
        match &result {
            Some(Err(refusal)) => {
                assert_eq!(
                    expect["chain_error"].as_str(),
                    Some(refusal.code()),
                    "{name}: chain_error"
                );
                assert!(expect["status"].is_null(), "{name}");
            }
            Some(Ok(got)) => {
                assert!(expect["chain_error"].is_null(), "{name}: chain_error");
                assert_eq!(
                    expect["status"].as_str(),
                    Some(got.status.as_str()),
                    "{name}: status"
                );
                assert_eq!(
                    expect["path"].as_str().unwrap(),
                    got.path_text(),
                    "{name}: path"
                );
                assert_eq!(
                    expect["root_status"].as_str(),
                    got.root_status.map(status_name),
                    "{name}: root_status"
                );
                assert_eq!(
                    expect["words"].as_str(),
                    got.root_words.as_deref(),
                    "{name}: words"
                );
            }
            None => assert!(expect["status"].is_null(), "{name}: no chain, no status"),
        }
        let outcome = chain::required(action, result.as_ref(), quote_status);
        assert_eq!(
            expect["refusal"].as_str(),
            outcome.err().map(Refusal::code),
            "{name}: refusal"
        );
    }
}

#[test]
fn path_cases() {
    let doc = load();
    for case in doc["path_cases"].as_array().unwrap() {
        let agents: Vec<PathEntry> = case["agents"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| PathEntry {
                name: a["name"].as_str().unwrap().to_string(),
                proven: a["proven"].as_bool().unwrap(),
            })
            .collect();
        let got = chain::path_text(case["person"].as_str(), &agents);
        assert_eq!(case["expect"].as_str().unwrap(), got, "{}", case["name"]);
    }
}

/// The link source a case describes: the machine keeps the digest of the words, so it is made from the case's text here.
fn with_source<R>(s: &Value, f: impl FnOnce(&LinkSource<'_>) -> R) -> R {
    let digest = chain::text_digest(s["text"].as_str().unwrap());
    f(&LinkSource {
        agent: s["agent"].as_str().unwrap(),
        from: s["from"].as_str().unwrap(),
        on: s["on"].as_str().unwrap(),
        digest: &digest,
        seen: s["seen"].as_str().unwrap(),
        msg: s["msg"].as_str().unwrap(),
        to: s["to"].as_str().unwrap(),
        at: s["at"].as_i64().unwrap(),
    })
}

#[test]
fn sign_cases() {
    let doc = load();
    for case in doc["sign_cases"].as_array().unwrap() {
        let key = signing_key(&doc["keys"], case["signing_key"].as_str().unwrap());
        let link = with_source(&case["source"], |source| {
            chain::make_link(source, case["prev"].as_str().unwrap(), &key)
        })
        .unwrap();
        assert_eq!(
            serde_json::to_value(&link).unwrap(),
            case["expect"]["link"],
            "{}",
            case["name"]
        );
    }
}

#[test]
fn extend_cases() {
    let doc = load();
    for case in doc["extend_cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let key = signing_key(&doc["keys"], case["signing_key"].as_str().unwrap());
        let prior = &case["prior"];
        let prior = match (prior.get("quote"), prior.get("chain")) {
            (Some(q), _) => Prior::Quote(q),
            (_, Some(c)) => Prior::Chain(c),
            _ => Prior::Nothing,
        };
        let got = with_source(&case["source"], |source| chain::extend(prior, source, &key));
        let expect = &case["expect"];
        match (&got, expect.get("chain"), expect.get("error")) {
            (Ok(chain), Some(want), _) => assert_eq!(chain, want, "{name}"),
            (Err(e), _, Some(code)) => assert_eq!(code.as_str(), Some(e.code()), "{name}"),
            other => panic!("{name}: {other:?}"),
        }
    }
    assert_eq!(ChainError::BadField.code(), "bad_field");
}

#[test]
fn withhold_cases() {
    let doc = load();
    for case in doc["withhold_cases"].as_array().unwrap() {
        let got = chain::withhold(&case["chain"]);
        match case["expect"].as_object() {
            None => assert!(got.is_none(), "{}", case["name"]),
            Some(want) => {
                let got = got.unwrap();
                assert_eq!(got["root"], want["root"], "{}", case["name"]);
                assert_eq!(got["links"], want["links"], "{}", case["name"]);
            }
        }
    }
}

#[test]
fn a_check_result_can_be_cloned_and_compared() {
    let a: Result<ChainCheck, Refusal> = Err(Refusal::ChainInvalid);
    assert_eq!(a.clone(), a);
}
