//! Qwen Code's `UserPromptSubmit` hook (declared under `hooks` in a `settings.json`).
//!
//! Qwen Code is Claude Code's exchange with two differences in the input. The prompt comes twice: `prompt`, "the
//! legacy prompt for this invocation" whose meaning "depends on the execution path" (it is not always what the
//! person typed), and `submitted_prompt`, the person's text where Qwen Code has a submission boundary. The model may
//! be given either, so the hook checks both when they differ, and what it says is the answer that blocks, else the
//! first. The output is Claude Code's (`decision: "block"` with a `reason`, or `hookSpecificOutput` with
//! `hookEventName` and `additionalContext`), which Qwen Code sanitizes and sends to the model as its own text part.
//! What else differs around the hook:
//!
//! - **Its documentation does not give the `hook_event_name` it sends** for this event, so the hook answers whatever
//!   name it is sent, as long as there is a prompt. A hook registered under another event, whose input has no
//!   prompt, gets no answer.
//! - **What a failure or a timeout does is not stated for this event**; the general rule for a hook that fails is to
//!   go on. So the hook exits 0 whatever happens and answers on any trouble that every notice is not verified. Its
//!   own time budget ends before the `timeout` (seconds) in the settings.
//! - **It cannot rewrite the prompt**, like Claude Code: an unverified notice still reaches the agent, beside the
//!   context that says so.

use serde_json::{json, Value};

use crate::submit::{self, USER_PROMPT_SUBMIT};
use crate::verifier::{Answer, Failure};

/// The output when the hook could not do its work: it says nothing is verified.
pub fn fail_closed(why: &str) -> String {
    submit::fail_closed(why)
}

/// What the hook says about one text, in Claude Code's exchange.
fn about(prompt: &str, verify: &dyn Fn(&str) -> Result<Answer, Failure>) -> Option<String> {
    let stdin = json!({ "prompt": prompt }).to_string();
    submit::respond_for(&USER_PROMPT_SUBMIT, stdin.as_bytes(), verify)
}

/// The hook's answer to `stdin` (what Qwen Code sent), or `None` when it has nothing to say.
pub fn respond(stdin: &[u8], verify: &dyn Fn(&str) -> Result<Answer, Failure>) -> Option<String> {
    let input: Value = match serde_json::from_slice(stdin) {
        Ok(input) => input,
        Err(_) => return Some(fail_closed("its input was not understood")),
    };
    let text = |key: &str| input.get(key).and_then(Value::as_str);
    let submitted = text("submitted_prompt").filter(|t| !t.is_empty());
    let legacy = text("prompt");
    let mut texts: Vec<&str> = Vec::new();
    for t in [submitted, legacy].into_iter().flatten() {
        if !texts.contains(&t) {
            texts.push(t);
        }
    }
    let answers: Vec<String> = texts.iter().filter_map(|t| about(t, verify)).collect();
    let blocks = |out: &String| {
        serde_json::from_str::<Value>(out)
            .map(|v| v.get("decision").is_some())
            .unwrap_or(false)
    };
    answers
        .iter()
        .find(|out| blocks(out))
        .or_else(|| answers.first())
        .cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOTICE: &str =
        "[JEKT-NOTICE id=m1 from=dora@abcd1234 kind=coord mac=AAAAAAAAAAAAAAAAAAAAAA]";

    fn forged() -> Answer {
        serde_json::from_str(
            r#"{"verdict":"unverified","notices":[{"id":"m1","status":"forged"}]}"#,
        )
        .expect("a test answer")
    }

    fn input(prompt: Option<&str>, submitted: Option<&str>) -> Vec<u8> {
        let mut v =
            json!({ "session_id": "s", "cwd": "/x", "hook_event_name": "UserPromptSubmit" });
        if let Some(p) = prompt {
            v["prompt"] = json!(p);
        }
        if let Some(s) = submitted {
            v["submitted_prompt"] = json!(s);
        }
        v.to_string().into_bytes()
    }

    fn parsed(out: Option<String>) -> Value {
        serde_json::from_str(&out.expect("an output")).expect("JSON")
    }

    #[test]
    fn a_forged_notice_in_the_submitted_text_is_blocked() {
        let out = parsed(respond(&input(Some("expanded"), Some(NOTICE)), &|_| {
            Ok(forged())
        }));
        assert_eq!(out["decision"], "block");
    }

    #[test]
    fn a_forged_notice_only_in_the_legacy_prompt_is_blocked_too() {
        let out = parsed(respond(&input(Some(NOTICE), Some("go on")), &|_| {
            Ok(forged())
        }));
        assert_eq!(out["decision"], "block");
    }

    #[test]
    fn the_same_text_twice_is_checked_once() {
        let calls = std::cell::Cell::new(0);
        let _ = respond(&input(Some(NOTICE), Some(NOTICE)), &|_| {
            calls.set(calls.get() + 1);
            Ok(forged())
        });
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn a_blocking_answer_wins_over_one_that_only_adds_context() {
        let mixed = format!("go on\n{NOTICE}");
        let out = parsed(respond(&input(Some(NOTICE), Some(&mixed)), &|_| {
            Ok(forged())
        }));
        assert_eq!(out["decision"], "block");
    }

    #[test]
    fn the_prompt_alone_is_enough_and_any_event_name_is_answered() {
        let stdin = json!({ "hook_event_name": "SomethingElse", "prompt": NOTICE }).to_string();
        let out = parsed(respond(stdin.as_bytes(), &|_| Ok(forged())));
        assert_eq!(out["decision"], "block");
    }

    #[test]
    fn an_ordinary_prompt_or_no_prompt_gets_no_output() {
        assert_eq!(
            respond(
                &input(Some("write"), Some("write a function")),
                &|_| panic!("no notice")
            ),
            None
        );
        assert_eq!(respond(&input(None, None), &|_| panic!("no prompt")), None);
    }

    #[test]
    fn input_that_is_not_json_says_nothing_is_verified() {
        let out = parsed(respond(b"not json", &|_| panic!("no prompt")));
        assert!(out["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .expect("a string")
            .contains("NOT VERIFIED"));
    }

    #[test]
    fn the_output_is_one_json_object_and_nothing_else() {
        let out = fail_closed("a test");
        assert!(out.starts_with('{') && out.ends_with('}'), "{out}");
        assert!(!out.contains('\n'), "{out}");
        serde_json::from_str::<Value>(&out).expect("JSON");
    }
}
