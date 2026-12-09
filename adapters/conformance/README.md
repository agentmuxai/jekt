# Conformance cases for receiver hooks

[cases.json](cases.json) is a list of hostile prompts that every Jekt receiver hook must handle the same way, whatever the harness: a typed marker, a notice in the middle of a line, a partial paste, look-alike brackets and letters, a valid signature over an edited body, a replayed message, a notice twice, a verifier that lies or cannot be run.

Each case holds the prompt, what the verifier (`jekt verify`) answers, and what the hook must do: whether it asks the verifier at all, whether it blocks, which message ids it may vouch for, whether it says something is NOT VERIFIED, and text that must never appear in what it says. The field meanings are in the file's `description`.

`crates/jekt-hook/tests/conformance.rs` runs every case through every harness adapter in the `jekt-hook` crate (`cargo test -p jekt-hook --test conformance`). A hook in another language, or one for a harness whose exchange is not Claude Code's and Codex's, reads the same file and checks the same things; it is not finished until it passes every case.

To add a case, add it to the file and, for an attack that must never be dropped, to `REQUIRED` in the test. Prompts hold look-alike and invisible characters as `\u` escapes, so the file shows what they are.
