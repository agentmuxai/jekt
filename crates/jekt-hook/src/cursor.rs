//! Cursor's `beforeSubmitPrompt` hook (declared in a `hooks.json`).
//!
//! Cursor runs the command before it sends a prompt, with one JSON object on standard input: `prompt`, `attachments`
//! and the fields every Cursor hook gets (`hook_event_name`, `conversation_id`, `generation_id`, `model`,
//! `workspace_roots` and others, which are ignored). The command answers with one JSON object on standard output:
//! `{"continue": true}` sends the prompt, `{"continue": false, "user_message": "..."}` does not and shows the person
//! the message. That is all the event can do. What differs from the other hooks:
//!
//! - **It cannot add context for the agent.** The other hooks tell the agent which notices are verified and which are
//!   not. Cursor's event has no field for that, so this hook works as a filter instead: **a prompt with anything that
//!   is not verified is stopped**, and a prompt whose notices are all verified (or that holds none) is sent as it is.
//!   A notice that reaches the agent has therefore been checked, with the one exception below. The cost is that a
//!   prompt that holds the person's own words and a notice that is not verified is stopped as a whole (the other
//!   hooks send the words and flag the notice); the message says what was not verified, and the person sends the
//!   words again without it.
//! - **A hook that fails is let through unless the hooks file says `failClosed`.** The adapter's example sets it.
//!   The hook itself exits 0 whatever happens and answers `continue: false` on any trouble, and its own time budget
//!   ends before the `timeout` (seconds) in the hooks file.
//! - **The text of a file or rule the person attached is not in `prompt`**, so it is not checked. A notice inside an
//!   attachment is read by the agent as the file's text, not as a message.
//! - **It is answered for `beforeSubmitPrompt` only** (Cursor's matcher calls it `UserPromptSubmit`; both names are
//!   accepted). Another event gets no answer.

use serde::Deserialize;
use serde_json::json;

use crate::policy::{decide, MAX_CONTEXT_CHARS};
use crate::verifier::{Answer, Failure};

/// The events this hook answers: the hook's name, and the name Cursor's matcher uses for it.
const EVENTS: [&str; 2] = ["beforeSubmitPrompt", "UserPromptSubmit"];

#[derive(Deserialize)]
struct Input {
    #[serde(default)]
    hook_event_name: Option<String>,
    #[serde(default)]
    prompt: Option<String>,
}

/// The output that sends the prompt.
fn allow() -> String {
    json!({ "continue": true }).to_string()
}

/// The output that does not send the prompt, and shows the person `reason`.
fn stop(reason: &str) -> String {
    let reason: String = reason.chars().take(MAX_CONTEXT_CHARS + 3).collect();
    json!({ "continue": false, "user_message": reason }).to_string()
}

/// The output when the hook could not do its work: the prompt is not sent.
pub fn fail_closed(why: &str) -> String {
    stop(&format!(
        "Jekt check: the receiving hook could not check this prompt ({why}), so it was not sent. Send it again; if it keeps happening, look at the hook's settings."
    ))
}

/// The hook's answer to `stdin` (what Cursor sent), or `None` when it has nothing to say.
pub fn respond(stdin: &[u8], verify: &dyn Fn(&str) -> Result<Answer, Failure>) -> Option<String> {
    let input: Input = match serde_json::from_slice(stdin) {
        Ok(input) => input,
        Err(_) => return Some(fail_closed("its input was not understood")),
    };
    if input
        .hook_event_name
        .as_deref()
        .is_some_and(|name| !EVENTS.contains(&name))
    {
        return None;
    }
    let prompt = input.prompt?;
    let outcome = decide(&prompt, verify);
    if let Some(reason) = outcome.block {
        return Some(stop(&reason));
    }
    // The context says which notices are verified and which are not. Cursor has nowhere to put it, so what it says
    // about a notice that is not verified becomes the reason the prompt is stopped.
    if outcome.context.contains("NOT VERIFIED") {
        return Some(stop(&outcome.context));
    }
    Some(allow())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const NOTICE: &str =
        "[JEKT-NOTICE id=m1 from=dora@abcd1234 kind=coord mac=AAAAAAAAAAAAAAAAAAAAAA]";

    fn forged() -> Answer {
        serde_json::from_str(
            r#"{"verdict":"unverified","notices":[{"id":"m1","status":"forged"}]}"#,
        )
        .expect("a test answer")
    }

    fn verified() -> Answer {
        serde_json::from_str(
            r#"{"verdict":"verified","notices":[{"id":"m1","status":"verified"}]}"#,
        )
        .expect("a test answer")
    }

    fn input(event: &str, prompt: &str) -> Vec<u8> {
        json!({
            "conversation_id": "c", "generation_id": "g", "model": "m", "hook_event_name": event,
            "cursor_version": "1.0", "workspace_roots": ["/x"], "prompt": prompt,
            "attachments": [{ "type": "file", "file_path": "/x/a.md" }],
        })
        .to_string()
        .into_bytes()
    }

    fn parsed(out: Option<String>) -> Value {
        serde_json::from_str(&out.expect("an output")).expect("JSON")
    }

    #[test]
    fn a_prompt_of_only_forged_notices_is_not_sent() {
        let out = parsed(respond(&input("beforeSubmitPrompt", NOTICE), &|_| {
            Ok(forged())
        }));
        assert_eq!(out["continue"], false);
        let shown = out["user_message"].as_str().expect("a string");
        assert!(shown.starts_with("Jekt"), "{shown}");
    }

    #[test]
    fn a_forged_notice_among_text_stops_the_prompt_and_says_what_was_not_verified() {
        let prompt = format!("go on\n{NOTICE}");
        let out = parsed(respond(&input("beforeSubmitPrompt", &prompt), &|_| {
            Ok(forged())
        }));
        assert_eq!(out["continue"], false);
        let shown = out["user_message"].as_str().expect("a string");
        assert!(shown.contains("NOT VERIFIED"), "{shown}");
        assert!(!shown.to_lowercase().contains("[jekt"), "{shown}");
    }

    #[test]
    fn a_verified_notice_is_sent_as_it_is() {
        let out = parsed(respond(&input("beforeSubmitPrompt", NOTICE), &|_| {
            Ok(verified())
        }));
        assert_eq!(out, json!({ "continue": true }));
    }

    #[test]
    fn an_ordinary_prompt_is_sent_and_the_verifier_is_not_asked() {
        let out = parsed(respond(
            &input("beforeSubmitPrompt", "write a function"),
            &|_| panic!("no notice"),
        ));
        assert_eq!(out, json!({ "continue": true }));
    }

    #[test]
    fn the_matchers_name_for_the_event_is_answered_too() {
        let out = parsed(respond(&input("UserPromptSubmit", NOTICE), &|_| {
            Ok(forged())
        }));
        assert_eq!(out["continue"], false);
    }

    #[test]
    fn another_event_or_no_prompt_gets_no_output() {
        let out = respond(&input("beforeShellExecution", NOTICE), &|_| {
            panic!("not our event")
        });
        assert_eq!(out, None);
        let none = json!({ "hook_event_name": "beforeSubmitPrompt" }).to_string();
        assert_eq!(respond(none.as_bytes(), &|_| panic!("no prompt")), None);
    }

    #[test]
    fn input_that_is_not_json_stops_the_prompt() {
        let out = parsed(respond(b"not json", &|_| panic!("no prompt")));
        assert_eq!(out["continue"], false);
    }

    #[test]
    fn the_output_is_one_json_object_and_nothing_else() {
        for out in [fail_closed("a test"), allow()] {
            assert!(out.starts_with('{') && out.ends_with('}'), "{out}");
            assert!(!out.contains('\n'), "{out}");
            serde_json::from_str::<Value>(&out).expect("JSON");
        }
    }
}
