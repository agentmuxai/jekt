//! Claude Code's `UserPromptSubmit` hook: the exchange in [`crate::submit`].
//!
//! Claude Code lets a `UserPromptSubmit` hook add context or block, nothing else. It treats a hook that exits with a
//! status other than 0 or 2, and a hook that runs out of time, as a non-blocking failure that lets the prompt
//! through, so the hook never exits non-zero for trouble (it answers with the "not verified" context). Recent
//! versions have `"onFailure": "block"`, which is the person's choice to make in the settings file.

use crate::submit;
use crate::verifier::{Answer, Failure};

/// The output when the hook could not do its work: it says nothing is verified.
pub fn fail_closed(why: &str) -> String {
    submit::fail_closed(why)
}

/// The hook's answer to `stdin` (what Claude Code sent), or `None` when it has nothing to say.
pub fn respond(stdin: &[u8], verify: &dyn Fn(&str) -> Result<Answer, Failure>) -> Option<String> {
    submit::respond(stdin, verify)
}
