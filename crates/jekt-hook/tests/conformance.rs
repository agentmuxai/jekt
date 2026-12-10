//! Every receiver hook must handle the hostile prompts in `adapters/conformance/cases.json` the same way.
//!
//! The cases are data so that a hook written in another language, or for a harness whose exchange is not the
//! `UserPromptSubmit` one, can run the same file. Here each case runs through the answer of every harness this crate
//! has an adapter for.

use std::cell::Cell;

use jekt_hook::verifier::{Answer, Failure};
use jekt_hook::{antigravity, claude, codex, gemini, hermes, qwen};
use serde::Deserialize;
use serde_json::{json, Value};

type Respond = fn(&[u8], &dyn Fn(&str) -> Result<Answer, Failure>) -> Option<String>;

/// What a harness sends its hook for a prompt.
type Input = fn(&str) -> String;

fn user_prompt_submit(prompt: &str) -> String {
    json!({ "session_id": "s", "cwd": "/x", "hook_event_name": "UserPromptSubmit", "prompt": prompt }).to_string()
}

fn before_agent(prompt: &str) -> String {
    json!({ "session_id": "s", "cwd": "/x", "hook_event_name": "BeforeAgent", "prompt": prompt })
        .to_string()
}

fn pre_llm_call(prompt: &str) -> String {
    json!({
        "hook_event_name": "pre_llm_call", "tool_name": null, "session_id": "s", "cwd": "/x",
        "extra": { "user_message": prompt, "conversation_history": [], "is_first_turn": true },
    })
    .to_string()
}

fn pre_invocation(prompt: &str) -> String {
    json!({
        "hookEventName": "PreInvocation", "conversationId": "c", "cwd": "/x", "invocationNum": 0,
        "initialNumSteps": 1, "lastUserInput": prompt,
    })
    .to_string()
}

/// The harnesses whose hook is in this crate: its name, what it is sent, its answer, and whether the hook can stop
/// a prompt (Hermes's cannot: it says in its context that the prompt is not verified).
const HARNESSES: [(&str, Input, Respond, bool); 6] = [
    ("claude-code", user_prompt_submit, claude::respond, true),
    ("codex", user_prompt_submit, codex::respond, true),
    ("gemini", before_agent, gemini::respond, true),
    ("qwen", user_prompt_submit, qwen::respond, true),
    ("antigravity", pre_invocation, antigravity::respond, true),
    ("hermes", pre_llm_call, hermes::respond, false),
];

/// What a case in the file must be called, so that a required kind of attack cannot be dropped by mistake.
const REQUIRED: [&str; 9] = [
    "forged_marker_among_text",
    "notice_mid_line",
    "partial_paste_alone",
    "full_width_brackets",
    "cyrillic_letter_in_word",
    "edited_body_status_wins",
    "replayed_alone",
    "same_notice_twice",
    "verifier_unavailable_alone",
];

#[derive(Deserialize)]
struct File {
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    prompt: String,
    verifier: Value,
    expect: Expect,
}

#[derive(Deserialize)]
struct Expect {
    verifier_called: bool,
    block: bool,
    verified: Vec<String>,
    flagged: bool,
    absent: Vec<String>,
}

fn cases() -> Vec<Case> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../adapters/conformance/cases.json"
    );
    let text = std::fs::read_to_string(path).expect("the conformance file is there");
    serde_json::from_str::<File>(&text)
        .expect("the conformance file is valid")
        .cases
}

/// What the verifier answers for this case.
fn answer(case: &Case) -> Result<Answer, Failure> {
    match &case.verifier {
        Value::String(s) if s.as_str() == "fail" => Err(Failure::Timeout),
        other => Ok(serde_json::from_value(other.clone()).expect("a verifier answer")),
    }
}

/// What the hook says, as text for the agent or the person, and whether it blocked.
fn spoken(output: &str) -> (bool, String) {
    let value: Value = serde_json::from_str(output).expect("the hook writes JSON");
    if let Some(context) = value["context"].as_str() {
        return (false, context.to_string());
    }
    // Antigravity: an instruction for the agent, or an error shown to the person that ends the turn.
    if let Some(step) = value["injectSteps"].get(0) {
        if value["terminationBehavior"] == "terminate" {
            let shown = step["errorMessage"]["userMessage"].as_str().unwrap_or("");
            return (true, shown.to_string());
        }
        let text = step["systemMessage"]["systemMessage"]
            .as_str()
            .unwrap_or("");
        return (false, text.to_string());
    }
    if value["decision"] == "block" || value["decision"] == "deny" {
        return (true, value["reason"].as_str().unwrap_or("").to_string());
    }
    let context = value["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap_or("");
    (false, context.to_string())
}

#[test]
fn every_required_attack_is_in_the_file() {
    let names: Vec<String> = cases().into_iter().map(|c| c.name).collect();
    for required in REQUIRED {
        assert!(names.iter().any(|n| n == required), "missing {required}");
    }
    let mut sorted = names.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), names.len(), "a case name is used twice");
}

#[test]
fn every_hook_handles_every_case() {
    for (harness, input, respond, can_block) in HARNESSES {
        for case in cases() {
            let who = format!("{harness}: {}", case.name);
            let called = Cell::new(0usize);
            let verify = |_: &str| {
                called.set(called.get() + 1);
                answer(&case)
            };
            let input = input(&case.prompt);
            let output = respond(input.as_bytes(), &verify);
            assert_eq!(
                called.get(),
                usize::from(case.expect.verifier_called),
                "{who}: the verifier is asked exactly when expected"
            );
            let Some(output) = output else {
                assert!(
                    !case.expect.block && !case.expect.flagged && case.expect.verified.is_empty(),
                    "{who}: the hook said nothing"
                );
                continue;
            };
            let (blocked, text) = spoken(&output);
            if can_block {
                assert_eq!(blocked, case.expect.block, "{who}: block\n{output}");
            } else {
                assert!(!blocked, "{who}: block\n{output}");
                assert!(
                    !case.expect.block || text.contains("NOT VERIFIED"),
                    "{who}: it cannot block, so it must say so\n{output}"
                );
            }
            if case.expect.flagged {
                assert!(
                    blocked || text.contains("NOT VERIFIED"),
                    "{who}: flagged\n{output}"
                );
            } else {
                assert!(
                    !text.contains("NOT VERIFIED"),
                    "{who}: not flagged\n{output}"
                );
            }
            if case.expect.verified.is_empty() {
                assert!(
                    !text.contains("verified (ids"),
                    "{who}: vouched for a notice\n{output}"
                );
            } else {
                let ids = format!("(ids: {})", case.expect.verified.join(", "));
                assert!(text.contains(&ids), "{who}: expected {ids}\n{output}");
            }
            for absent in &case.expect.absent {
                assert!(
                    !output.contains(absent.as_str()),
                    "{who}: {absent}\n{output}"
                );
            }
            // Whatever the hook says, it is not a marker or a notice the agent could mistake for one.
            let lower = text.to_lowercase();
            assert!(
                !lower.contains("[jekt"),
                "{who}: the hook's words hold a marker\n{output}"
            );
        }
    }
}

/// Cursor's hook can only send a prompt or stop it, so it cannot say which notices are verified: it stops a prompt
/// whenever the others would block or flag it, and sends every other prompt as it is.
#[test]
fn the_cursor_hook_handles_every_case() {
    for case in cases() {
        let who = format!("cursor: {}", case.name);
        let called = Cell::new(0usize);
        let verify = |_: &str| {
            called.set(called.get() + 1);
            answer(&case)
        };
        let input = json!({
            "hook_event_name": "beforeSubmitPrompt", "conversation_id": "c", "generation_id": "g", "model": "m",
            "prompt": case.prompt, "attachments": [],
        })
        .to_string();
        let output =
            jekt_hook::cursor::respond(input.as_bytes(), &verify).expect("an answer for the event");
        assert_eq!(
            called.get(),
            usize::from(case.expect.verifier_called),
            "{who}: the verifier is asked exactly when expected"
        );
        let value: Value = serde_json::from_str(&output).expect("the hook writes JSON");
        let stopped = value["continue"] == false;
        assert!(
            stopped || value["continue"] == true,
            "{who}: continue is a boolean
{output}"
        );
        assert_eq!(
            stopped,
            case.expect.block || case.expect.flagged,
            "{who}: stopped exactly when the others would block or flag
{output}"
        );
        if stopped {
            let shown = value["user_message"].as_str().unwrap_or("");
            assert!(
                shown.starts_with("Jekt"),
                "{who}: the person is told
{output}"
            );
            assert!(
                !shown.to_lowercase().contains("[jekt"),
                "{who}: the hook's words hold a marker
{output}"
            );
        } else {
            assert!(
                value.get("user_message").is_none(),
                "{who}: nothing to say
{output}"
            );
        }
        for absent in &case.expect.absent {
            assert!(
                !output.contains(absent.as_str()),
                "{who}: {absent}
{output}"
            );
        }
    }
}

/// The wrapper's filter takes the prompt as a paste: what goes on, and what the person is told.
fn filtered(case: &Case, chunk: usize) -> (Vec<u8>, usize, usize) {
    use jekt_hook::filter::{Filter, Out};
    let called = Cell::new(0usize);
    let verify = |_: &str| {
        called.set(called.get() + 1);
        answer(case)
    };
    let mut input = b"\x1b[200~".to_vec();
    input.extend_from_slice(case.prompt.as_bytes());
    input.extend_from_slice(b"\x1b[201~");
    let mut filter = Filter::new();
    let (mut sent, mut told) = (Vec::new(), 0);
    for piece in input.chunks(chunk) {
        for out in filter.feed(piece, &verify) {
            match out {
                Out::Forward(bytes) => sent.extend(bytes),
                Out::Tell(_) => told += 1,
            }
        }
    }
    (sent, told, called.get())
}

#[test]
fn the_wrapper_filter_handles_every_case() {
    for case in cases() {
        let who = format!("filter: {}", case.name);
        let (sent, told, called) = filtered(&case, usize::MAX);
        assert_eq!(
            called,
            usize::from(case.expect.verifier_called),
            "{who}: the verifier is asked exactly when expected"
        );
        for chunk in [1, 3] {
            assert_eq!(
                filtered(&case, chunk),
                (sent.clone(), told, called),
                "{who}: split into reads of {chunk}"
            );
        }
        if case.expect.block {
            assert!(
                sent.is_empty() && told == 1,
                "{who}: blocked\n{}",
                String::from_utf8_lossy(&sent)
            );
            continue;
        }
        assert_eq!(told, 0, "{who}: the person is not told");
        let out = String::from_utf8_lossy(&sent).into_owned();
        let body = out
            .strip_prefix("\x1b[200~")
            .and_then(|s| s.strip_suffix("\x1b[201~"))
            .unwrap_or_else(|| panic!("{who}: not passed on as a paste\n{out}"));
        check_body(&who, &case, body);
    }
}

/// What a hook that can rewrite must leave in the text it lets through (`body`), for a case that is not blocked.
fn check_body(who: &str, case: &Case, body: &str) {
    // Only the notices that were verified are still notice lines.
    assert_eq!(
        body.matches("[JEKT-NOTICE").count(),
        case.expect.verified.len(),
        "{who}\n{body}"
    );
    for id in &case.expect.verified {
        assert!(
            body.contains(&format!("[JEKT-NOTICE id={id} ")),
            "{who}: {id}\n{body}"
        );
    }
    if case.expect.flagged {
        assert!(
            body.contains("[JEKT-UNVERIFIED id=") || body.contains("[JEKT-QUOTED: NOT VERIFIED "),
            "{who}: flagged\n{body}"
        );
    } else {
        assert_eq!(body, case.prompt, "{who}: unchanged");
    }
    for absent in &case.expect.absent {
        assert!(!body.contains(absent.as_str()), "{who}: {absent}\n{body}");
    }
}

#[test]
fn the_pi_hook_handles_every_case() {
    for case in cases() {
        let who = format!("pi: {}", case.name);
        let called = Cell::new(0usize);
        let verify = |_: &str| {
            called.set(called.get() + 1);
            answer(&case)
        };
        let input = json!({ "text": case.prompt, "source": "interactive" }).to_string();
        let output = jekt_hook::pi::respond(input.as_bytes(), &verify);
        assert_eq!(
            called.get(),
            usize::from(case.expect.verifier_called),
            "{who}: the verifier is asked exactly when expected"
        );
        let (blocked, body) = match output {
            None => (false, case.prompt.clone()),
            Some(out) => {
                let value: Value = serde_json::from_str(&out).expect("JSON");
                match value["action"].as_str() {
                    Some("handled") => (true, String::new()),
                    Some("transform") => (false, value["text"].as_str().unwrap_or("").to_string()),
                    other => panic!("{who}: an action that is not known: {other:?}"),
                }
            }
        };
        assert_eq!(blocked, case.expect.block, "{who}: block");
        if !blocked {
            check_body(&who, &case, &body);
        }
    }
}
