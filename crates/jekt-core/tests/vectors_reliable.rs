//! Runs the 2.1 test vectors (`vectors/reliable.json`, `vectors/ordering.json`) against this crate.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{SigningKey, VerifyingKey};
use jekt_core::envelope;
use jekt_core::order::Tracker;
use jekt_core::receipt::{self, ReceiptError, State};
use jekt_core::reliable::{
    decide_copy, delay_secs, message_digest, next_attempt_at, owed, phase, receipt_effect, Answer,
    Arrival, DedupRecord, Effect, Ended, Owed, Phase, SenderEntry,
};
use serde_json::{json, Value};

fn load(name: &str) -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors")
        .join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap()
}

fn verifying_key(keys: &Value, name: &str) -> VerifyingKey {
    let seed = keys[name]["seed_byte"].as_u64().unwrap() as u8;
    SigningKey::from_bytes(&[seed; 32]).verifying_key()
}

fn state_name(state: State) -> String {
    serde_json::to_value(state)
        .unwrap()
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn schedule_and_entry_vectors() {
    let doc = load("reliable.json");
    for case in doc["schedule"].as_array().unwrap() {
        let got = delay_secs(
            case["attempts_made"].as_u64().unwrap() as u32,
            case["jitter_per_mille"].as_i64().unwrap(),
        );
        assert_eq!(got, case["expect"].as_i64().unwrap(), "{}", case["name"]);
    }
    for case in doc["entries"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let e = &case["entry"];
        let entry = SenderEntry {
            attempts: e["attempts"].as_u64().unwrap() as u32,
            max_attempts: e["max_attempts"].as_u64().unwrap() as u32,
            last_at: e["last_at"].as_i64().unwrap(),
            hop_life_secs: e["hop_life_secs"].as_i64().unwrap(),
            expires: e["expires"].as_i64().unwrap(),
            accepted: e["accepted"].as_bool().unwrap(),
            terminal: e["terminal"].as_bool().unwrap(),
        };
        let jitter = case["jitter_per_mille"].as_i64().unwrap();
        let expect = &case["expect"];
        assert_eq!(
            next_attempt_at(&entry, jitter),
            expect["next_attempt_at"].as_i64(),
            "{name}: next attempt"
        );
        let got = phase(&entry, case["now"].as_i64().unwrap(), jitter);
        assert_eq!(got.name(), expect["phase"].as_str().unwrap(), "{name}");
        if let Phase::Resending { attempts, .. } = got {
            assert_eq!(
                attempts as u64,
                expect["attempts"].as_u64().unwrap(),
                "{name}"
            );
        }
    }
}

#[test]
fn receipt_vectors() {
    let doc = load("reliable.json");
    let keys = &doc["keys"];
    for case in doc["receipts"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let hashes: Vec<String> = case["attempt_hashes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h.as_str().unwrap().to_string())
            .collect();
        let got = receipt::verify_any_attempt(
            &case["wire"],
            &verifying_key(keys, case["verifying_key"].as_str().unwrap()),
            case["sent_id"].as_str().unwrap(),
            &hashes,
        );
        let expect = &case["expect"];
        if let Some(code) = expect.get("error") {
            let got = match got.unwrap_err() {
                ReceiptError::Malformed => "malformed",
                ReceiptError::SignatureInvalid => "signature_invalid",
                ReceiptError::WrongMessage => "wrong_message",
            };
            assert_eq!(got, code.as_str().unwrap(), "{name}");
            continue;
        }
        let (receipt, attempt) = got.unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            attempt as u64,
            expect["attempt"].as_u64().unwrap(),
            "{name}"
        );
        let peer_resend = case["peer_resend"].as_bool().unwrap();
        let effect = match receipt_effect(&receipt, attempt, peer_resend) {
            Effect::Accepted => "accepted".to_string(),
            Effect::Retry => "retry".to_string(),
            Effect::End(Ended::Delivered) => "delivered".to_string(),
            Effect::End(Ended::DeliveredProbably) => "delivered_probably".to_string(),
            Effect::End(Ended::Expired) => "expired".to_string(),
            Effect::End(Ended::Refused(code)) => format!("refused:{code}"),
        };
        assert_eq!(effect, expect["effect"].as_str().unwrap(), "{name}");
    }
}

#[test]
fn receiver_vectors() {
    let doc = load("reliable.json");
    let window = doc["window_secs"].as_i64().unwrap();
    for scenario in doc["receiver"].as_array().unwrap() {
        let sname = scenario["name"].as_str().unwrap();
        let mut records: BTreeMap<String, DedupRecord> = BTreeMap::new();
        for (done, step) in scenario["steps"].as_array().unwrap().iter().enumerate() {
            let at = step["at"].as_i64().unwrap();
            let label = format!("{sname} step {done}");
            let Some(copy) = step.get("copy") else {
                run_event(step, at, &mut records, &label);
                continue;
            };
            let envelope = &copy["envelope"];
            let env = envelope::envelope_hash(envelope).unwrap();
            let digest = message_digest(envelope).unwrap();
            assert_eq!(env, copy["env"].as_str().unwrap(), "{label}: env hash");
            assert_eq!(digest, copy["digest"].as_str().unwrap(), "{label}: digest");
            let id = envelope["id"].as_str().unwrap().to_string();
            let full = scenario["store_full"].as_bool().unwrap()
                || scenario["full_after_steps"]
                    .as_u64()
                    .is_some_and(|n| done as u64 >= n);
            let arrival = Arrival {
                digest: &digest,
                env: &env,
                now: at,
                store_full: full,
            };
            let answer = decide_copy(records.get(&id), &arrival);
            let got = match &answer {
                Answer::First => json!("first"),
                Answer::Silent => json!("silent"),
                Answer::Refuse(r) => json!({"receipt": {"state": "refused", "reason": r.code()}}),
                Answer::Receipt { state, reason } => json!({"receipt": {
                    "state": state_name(*state),
                    "reason": reason.map(|r| r.code()),
                }}),
            };
            assert_eq!(got, step["expect"], "{label}");
            match answer {
                Answer::First => {
                    let state = match copy["first_state"].as_str().unwrap() {
                        "accepted" => State::Accepted,
                        _ => State::Delivered,
                    };
                    let expires = envelope["expires"].as_i64();
                    let record = DedupRecord::new(state, &digest, &env, expires, at, window);
                    records.insert(id, record);
                }
                Answer::Receipt { .. } => records.get_mut(&id).unwrap().note_answer(&env),
                _ => {}
            }
        }
        let want = scenario["records_after"].as_object().unwrap();
        assert_eq!(records.len(), want.len(), "{sname}: records");
        for (id, w) in want {
            let r = &records[id];
            assert_eq!(
                state_name(r.state),
                w["state"].as_str().unwrap(),
                "{sname}: {id}"
            );
            assert_eq!(
                r.answers as u64,
                w["answers"].as_u64().unwrap(),
                "{sname}: {id}"
            );
            assert_eq!(
                r.kept_until,
                w["kept_until"].as_i64().unwrap(),
                "{sname}: {id}"
            );
        }
    }
}

fn run_event(step: &Value, at: i64, records: &mut BTreeMap<String, DedupRecord>, label: &str) {
    match step["event"].as_str().unwrap() {
        "delivered" => {
            records.get_mut(step["id"].as_str().unwrap()).unwrap().state = State::Delivered;
        }
        "restart" => {
            let mut got = Vec::new();
            for (id, record) in records.iter_mut() {
                match owed(record, at) {
                    Some(Owed::Deliver) => {
                        record.state = State::Delivered;
                        got.push(json!({"id": id, "action": "deliver"}));
                    }
                    Some(Owed::Expire) => {
                        record.state = State::Expired;
                        got.push(json!({"id": id, "action": "expire"}));
                    }
                    None => {}
                }
            }
            assert_eq!(Value::Array(got), step["owed"], "{label}");
        }
        other => panic!("{label}: unknown event {other}"),
    }
}

#[test]
fn ordering_vectors() {
    let doc = load("ordering.json");
    for scenario in doc["scenarios"].as_array().unwrap() {
        let sname = scenario["name"].as_str().unwrap();
        let orders = scenario["orders"].as_bool().unwrap();
        let wait = scenario["wait_secs"].as_i64().unwrap();
        let mut trackers: BTreeMap<String, Tracker> = BTreeMap::new();
        let mut ids: BTreeMap<(String, u64), String> = BTreeMap::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for (n, step) in scenario["steps"].as_array().unwrap().iter().enumerate() {
            let at = step["at"].as_i64().unwrap();
            let label = format!("{sname} step {n}");
            if step.get("restart").is_some() {
                trackers.clear();
                continue;
            }
            let mut deliver: Vec<(String, Option<String>)> = Vec::new();
            let mut held = false;
            if step.get("tick").is_some() {
                for (conv, tracker) in trackers.iter_mut() {
                    for d in tracker.tick(at) {
                        let id = ids[&(conv.clone(), d.seq)].clone();
                        deliver.push((id, Some(d.order.marker())));
                    }
                }
            } else {
                let a = &step["arrive"];
                let (conv, id) = (a["conv"].as_str().unwrap(), a["id"].as_str().unwrap());
                if !seen.insert(id.to_string()) {
                    assert_eq!(step["expect"]["copy"], true, "{label}");
                    continue;
                }
                if let (true, Some(seq)) = (orders, a["seq"].as_u64()) {
                    ids.insert((conv.to_string(), seq), id.to_string());
                    let out = trackers
                        .entry(conv.to_string())
                        .or_default()
                        .arrive(seq, at, wait);
                    held = out.held;
                    for d in out.deliver {
                        let id = ids[&(conv.to_string(), d.seq)].clone();
                        deliver.push((id, Some(d.order.marker())));
                    }
                } else {
                    deliver.push((id.to_string(), None));
                }
            }
            let got: Vec<Value> = deliver
                .into_iter()
                .map(|(id, order)| json!({"id": id, "order": order}))
                .collect();
            assert_eq!(Value::Array(got), step["expect"]["deliver"], "{label}");
            if step.get("arrive").is_some() {
                assert_eq!(
                    held,
                    step["expect"]["held"].as_bool().unwrap(),
                    "{label}: held"
                );
            }
        }
    }
}
