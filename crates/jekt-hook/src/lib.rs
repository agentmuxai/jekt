//! Receiver-side hooks for Jekt v2 (see `spec/`, part 2, section 4): check the Jekt notice lines in a prompt before a
//! harness shows the prompt to the agent.
//!
//! [`scan`] finds what is, or could be read as, a notice or a marker; [`verifier`] runs `jekt verify`; [`policy`]
//! combines them into what a hook does; [`guard`] gives the whole hook a time budget; [`submit`] is the
//! prompt exchange that [`claude`] (Claude Code), [`codex`] (Codex) and [`gemini`] (Gemini CLI) share; [`hermes`] (Hermes Agent), [`qwen`] (Qwen Code), [`antigravity`] (Antigravity CLI) and [`cursor`] (Cursor, which can only allow or stop a prompt) are the same idea in their own words. A harness
//! with no hook gets the labelled, unverified form and the instruction file (part 2, section 4.3); this crate does
//! not change that.

pub mod antigravity;
pub mod claude;
pub mod codex;
pub mod cursor;
pub mod filter;
pub mod gemini;
pub mod guard;
pub mod hermes;
pub mod pi;
pub mod policy;
pub mod qwen;
pub mod scan;
pub mod submit;
pub mod verifier;
