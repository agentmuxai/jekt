//! `jekt-hook <harness>`: the receiver-side hook a harness runs before it shows a prompt to the agent.
//!
//! Today: `jekt-hook claude-code`, for Claude Code's `UserPromptSubmit`. It reads the harness's input on standard
//! input and writes the harness's answer on standard output. It never exits with a status that lets a prompt through
//! because the hook broke: on any trouble it exits 0 with a context that says every notice is unverified (see
//! `claude`). The one exit that is not 0 is a mistake in how it was started.
//!
//! The verifier is `jekt verify`: `JEKT_BIN` names the command (default `jekt`), `JEKT_HOOK_TIMEOUT_MS` how long it
//! may take (default 5000). `JEKT_HOOK_BUDGET_MS` is the time the whole hook has (default 9000); keep it under the
//! hook's own timeout in the harness's settings.

use std::io::{Read, Write};
use std::process::ExitCode;

use jekt_hook::claude;
use jekt_hook::guard;
use jekt_hook::verifier::Runner;

/// The most of the harness's input that is read.
const MAX_INPUT: u64 = 8 * 1024 * 1024;

fn run_claude_code() {
    let work = || {
        let mut input = Vec::new();
        match std::io::stdin().take(MAX_INPUT + 1).read_to_end(&mut input) {
            Err(_) => Some(claude::fail_closed("its input could not be read")),
            Ok(_) if input.len() as u64 > MAX_INPUT => {
                Some(claude::fail_closed("its input was too large"))
            }
            Ok(_) => {
                let runner = Runner::from_env();
                claude::respond(&input, &|prompt| runner.run(prompt))
            }
        }
    };
    // The whole hook is on a clock: a harness lets a prompt through when its hook is too slow, so a stall here must
    // end in the fail-closed answer, not in silence.
    let output = guard::within(guard::budget_from_env(), work, &claude::fail_closed);
    if let Some(text) = output {
        let mut out = std::io::stdout();
        let _ = out.write_all(text.as_bytes());
        let _ = out.write_all(b"\n");
        let _ = out.flush();
    }
}

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("claude-code") => {
            run_claude_code();
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!(
                "usage: jekt-hook claude-code   (reads the harness's hook input on standard input)"
            );
            ExitCode::from(64)
        }
    }
}
