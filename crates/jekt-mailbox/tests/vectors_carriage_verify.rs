//! The part-2 vectors for carriage (`vectors/carriage.json`) and for what `jekt verify` answers (`vectors/verify.json`)
//! against this crate. They come from `tools/gen_vectors.py`, which shares no code with it; the Go implementation in
//! `conformance/go` runs the same files. `consistency_cases` of the carriage vectors check what a transport says about
//! a message (its id, sender and target); this crate has no transport metadata, so those are not run here.

#![cfg(unix)]

use std::path::Path;

use jekt_core::Refusal;
use jekt_mailbox::{
    create_agent, create_instance, receive, sender_token, verify_prompt, write_secret, Home,
    Mailbox, Status,
};
use serde_json::{json, Value};

fn vectors(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("vectors")
        .join(name);
    serde_json::from_slice(&std::fs::read(&path).expect("a vector file")).expect("JSON")
}

fn text<'a>(value: &'a Value, member: &str) -> &'a str {
    value[member].as_str().unwrap_or_else(|| panic!("{member}"))
}

fn from_hex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// A fresh install with the given local agents.
fn install(agents: &[&str]) -> (tempfile::TempDir, Home) {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::at(dir.path().join("jekt"));
    home.ensure().unwrap();
    let instance = create_instance(&home).unwrap();
    for agent in agents {
        create_agent(&home, &instance, agent, 1_789_990_000).unwrap();
    }
    (dir, home)
}

/// The refusal named by a vector.
fn refusal(code: &str) -> Refusal {
    Refusal::from_code(code).unwrap_or_else(|| panic!("a refusal code: {code}"))
}

#[test]
fn carriage_unwrap_vectors() {
    let doc = vectors("carriage.json");
    for case in doc["unwrap_cases"].as_array().unwrap() {
        let name = text(case, "name");
        let expect = &case["expect"];
        let (_dir, home) = install(&["bob"]);
        let result = receive(&home, text(case, "text").as_bytes(), 1_790_000_010);
        match (expect["v2"].as_bool().unwrap(), expect.get("refuse")) {
            // A text that is not carriage at all is no message to this crate either.
            (false, _) => assert!(result.is_err(), "{name}: not a v2 text"),
            (true, Some(code)) => assert_eq!(
                result.unwrap_err(),
                refusal(code.as_str().unwrap()),
                "{name}"
            ),
            (true, None) => {
                let got = result.unwrap_or_else(|e| panic!("{name}: refused {}", e.code()));
                assert_eq!(
                    got.id,
                    expect["wire"]["envelope"]["id"].as_str().unwrap(),
                    "{name}"
                );
            }
        }
    }
}

#[test]
fn carriage_mailbox_vectors() {
    let doc = vectors("carriage.json");
    for case in doc["mailbox_cases"].as_array().unwrap() {
        let name = text(case, "name");
        let agents: Vec<&str> = case["local_agents"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap())
            .collect();
        let (_dir, home) = install(&agents);
        let result = receive(&home, text(case, "text").as_bytes(), 1_790_000_010);
        match case["expect"].get("refuse") {
            Some(code) => assert_eq!(
                result.unwrap_err(),
                refusal(code.as_str().unwrap()),
                "{name}"
            ),
            None => {
                result.unwrap_or_else(|e| panic!("{name}: refused {}", e.code()));
            }
        }
        // A refused message leaves nothing in the inbox.
        if case["expect"].get("refuse").is_some() {
            assert!(Mailbox::of(&home).list().unwrap().is_empty(), "{name}");
        }
    }
}

/// Put a message with this id, sender and kind in the inbox (the verifier needs only what a notice is made from).
fn put_in_inbox(home: &Home, entry: &Value) {
    let (id, name, instance, kind) = (
        text(entry, "id"),
        text(entry, "name"),
        text(entry, "instance"),
        text(entry, "kind"),
    );
    let wire = json!({
        "envelope": {
            "v": 2, "id": id,
            "from": {"agent": name, "key": "NHUPmL1Z_PyUbaRaqr6TO-FUpLUJThxKv0KGZQXzyX4", "instance": instance},
            "to": {"agent": "bob"}, "created": 1_790_000_000, "kind": kind,
            "reply": "optional", "priority": "normal", "tier": "info",
            "body": {"text": "a message"}
        },
        "sig": {"alg": "ed25519", "key": "NHUPmL1Z_PyUbaRaqr6TO-FUpLUJThxKv0KGZQXzyX4", "sig": "x"}
    });
    Mailbox::of(home)
        .deliver(
            1_790_000_000,
            id,
            &sender_token(instance, name),
            wire.to_string().as_bytes(),
        )
        .unwrap();
}

/// Scenarios whose `context_empty` the vectors have wrong: a prompt with one verified notice and one that is not has the
/// verified notice's marker in `context` (part 2, section 4.1), and these two expect it empty. The vectors are being
/// corrected; remove this list when they are.
const CONTEXT_EXPECTATION_UNDER_CORRECTION: [&str; 2] =
    ["duplicate_in_one_prompt", "two_notices_one_forged"];

fn status_name(status: Status) -> &'static str {
    status.as_str()
}

#[test]
fn verify_vectors() {
    let doc = vectors("verify.json");
    let key = from_hex(text(&doc, "notice_key_hex"));
    let mut failures = Vec::new();
    for scenario in doc["scenarios"].as_array().unwrap() {
        let name = text(scenario, "name");
        let (_dir, home) = install(&["bob"]);
        write_secret(&home.identity_dir().join("notice.key"), &key).unwrap();
        for entry in scenario["inbox"].as_array().unwrap() {
            put_in_inbox(&home, entry);
        }
        for (n, step) in scenario["steps"].as_array().unwrap().iter().enumerate() {
            let answer = verify_prompt(&home, text(step, "prompt")).unwrap();
            let expect = &step["expect"];
            let at = format!("{name} step {n}");
            let got: Vec<(String, &str)> = answer
                .notices
                .iter()
                .map(|(id, s)| (id.clone(), status_name(*s)))
                .collect();
            let want: Vec<(String, &str)> = expect["notices"]
                .as_array()
                .unwrap()
                .iter()
                .map(|n| (text(n, "id").to_string(), text(n, "status")))
                .collect();
            if answer.verdict != text(expect, "verdict") {
                failures.push(format!("verdict {at}: {}", answer.verdict));
            }
            if got != want {
                failures.push(format!("notices {at}: {got:?}"));
            }
            if answer.rewritten != text(expect, "rewritten") {
                failures.push(format!("rewritten {at}: {}", answer.rewritten));
            }
            if answer.context.is_empty() != expect["context_empty"].as_bool().unwrap()
                && !CONTEXT_EXPECTATION_UNDER_CORRECTION.contains(&name)
            {
                failures.push(format!("context {at}: empty={}", answer.context.is_empty()));
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
    // Meanwhile the spec's reading is what this crate does: the verified notice's marker is in `context`.
    for name in CONTEXT_EXPECTATION_UNDER_CORRECTION {
        let scenario = doc["scenarios"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| text(s, "name") == name)
            .unwrap();
        let (_dir, home) = install(&["bob"]);
        write_secret(&home.identity_dir().join("notice.key"), &key).unwrap();
        for entry in scenario["inbox"].as_array().unwrap() {
            put_in_inbox(&home, entry);
        }
        let answer = verify_prompt(&home, text(&scenario["steps"][0], "prompt")).unwrap();
        assert!(answer.context.contains("[JEKT:V=2 "), "{name}");
    }
}
