//! Receiver-side hooks for Jekt v2 (see `spec/`, part 2, section 4): check the Jekt notice lines in a prompt before a
//! harness shows the prompt to the agent.
//!
//! [`scan`] finds what is, or could be read as, a notice or a marker; [`verifier`] runs `jekt verify`; [`policy`]
//! combines them into what a hook does; [`guard`] gives the whole hook a time budget; [`claude`] is the adapter for
//! Claude Code's `UserPromptSubmit`. A harness
//! with no hook gets the labelled, unverified form and the instruction file (part 2, section 4.3); this crate does
//! not change that.

pub mod claude;
pub mod guard;
pub mod policy;
pub mod scan;
pub mod verifier;
