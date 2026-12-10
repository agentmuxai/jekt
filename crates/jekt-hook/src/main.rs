//! `jekt-hook <harness>`: the receiver-side hook a harness runs before it shows a prompt to the agent.
//!
//! Today: `jekt-hook cursor` (Cursor's `beforeSubmitPrompt`), `jekt-hook claude-code` (Claude Code's `UserPromptSubmit`), `jekt-hook codex` (Codex's) and `jekt-hook pi`
//! (the exchange with the Pi extension in `adapters/pi/`). It reads the harness's input on standard input and writes
//! the harness's answer on standard output. It never exits with a status that lets a prompt through because the
//! hook broke: on any trouble it exits 0 with an answer that says every notice is unverified (see `submit`). The one
//! exit that is not 0 is a mistake in how it was started.
//!
//! The verifier is `jekt verify`: `JEKT_BIN` names the command (default `jekt`), `JEKT_HOOK_TIMEOUT_MS` how long it
//! may take (default 5000). `JEKT_HOOK_BUDGET_MS` is the time the whole hook has (default 9000); keep it under the
//! hook's own timeout in the harness's settings.

use std::io::{Read, Write};
use std::process::ExitCode;

use jekt_hook::verifier::{Answer, Failure, Runner};
use jekt_hook::{antigravity, claude, codex, cursor, gemini, guard, hermes, pi, qwen};

/// The most of a harness's input that is read, unless it says otherwise.
const MAX_INPUT: u64 = 8 * 1024 * 1024;
/// Hermes sends the whole conversation with each turn, so it may send much more.
const MAX_HERMES_INPUT: u64 = 64 * 1024 * 1024;

/// A harness's answer to its input: `None` when it has nothing to say.
type Respond = fn(&[u8], &dyn Fn(&str) -> Result<Answer, Failure>) -> Option<String>;

/// One harness: how it answers a prompt, and what it says when it cannot.
struct Harness {
    respond: Respond,
    fail_closed: fn(&str) -> String,
    max_input: u64,
}

fn run(harness: &Harness) {
    let (respond, fail_closed, max_input) =
        (harness.respond, harness.fail_closed, harness.max_input);
    let work = move || {
        let mut input = Vec::new();
        match std::io::stdin().take(max_input + 1).read_to_end(&mut input) {
            Err(_) => Some(fail_closed("its input could not be read")),
            Ok(_) if input.len() as u64 > max_input => Some(fail_closed("its input was too large")),
            Ok(_) => {
                let runner = Runner::from_env();
                respond(&input, &|prompt| runner.run(prompt))
            }
        }
    };
    // The whole hook is on a clock: a harness may let a prompt through when its hook is too slow, so a stall here
    // must end in the fail-closed answer, not in silence.
    let output = guard::within(guard::budget_from_env(), work, &fail_closed);
    if let Some(text) = output {
        let mut out = std::io::stdout();
        let _ = out.write_all(text.as_bytes());
        let _ = out.write_all(b"\n");
        let _ = out.flush();
    }
}

fn main() -> ExitCode {
    let harness = match std::env::args().nth(1).as_deref() {
        Some("claude-code") => Harness {
            respond: claude::respond,
            fail_closed: claude::fail_closed,
            max_input: MAX_INPUT,
        },
        Some("codex") => Harness {
            respond: codex::respond,
            fail_closed: codex::fail_closed,
            max_input: MAX_INPUT,
        },
        Some("gemini") => Harness {
            respond: gemini::respond,
            fail_closed: gemini::fail_closed,
            max_input: MAX_INPUT,
        },
        Some("antigravity") => Harness {
            respond: antigravity::respond,
            fail_closed: antigravity::fail_closed,
            max_input: MAX_INPUT,
        },
        Some("cursor") => Harness {
            respond: cursor::respond,
            fail_closed: cursor::fail_closed,
            max_input: MAX_INPUT,
        },
        Some("qwen") => Harness {
            respond: qwen::respond,
            fail_closed: qwen::fail_closed,
            max_input: MAX_INPUT,
        },
        Some("hermes") => Harness {
            respond: hermes::respond,
            fail_closed: hermes::fail_closed,
            max_input: MAX_HERMES_INPUT,
        },
        Some("pi") => Harness {
            respond: pi::respond,
            fail_closed: pi::fail_closed,
            max_input: MAX_INPUT,
        },
        _ => {
            eprintln!(
                "usage: jekt-hook claude-code | codex | gemini | antigravity | cursor | qwen | hermes | pi   (reads the harness's hook input on standard input)"
            );
            return ExitCode::from(64);
        }
    };
    run(&harness);
    ExitCode::SUCCESS
}
