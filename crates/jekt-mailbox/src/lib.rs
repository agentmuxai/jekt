//! The mailbox profile of Jekt v2 (see `spec/`, "The mailbox profile"): a directory tree under `~/.agents/jekt`
//! (or the directory `JEKT_HOME` names), secret files that only their owner can read, and an inbox of one file per
//! message that a reader never sees half written.
//!
//! What is here: [`Home`] (the tree and its modes), [`write_secret`] and [`read_secret`], and [`Mailbox`] (deliver,
//! list, find, read, mark read). What is not: keys' meaning, signatures, the chain, pairing, transports. A caller hands
//! this crate bytes and an id; it never looks inside a message.
//!
//! Unix only: the modes and the locks are Unix file semantics.

#![cfg(unix)]

mod error;
mod home;
mod mailbox;
mod secret;

pub use error::Error;
pub use home::Home;
pub use mailbox::{Mailbox, Stored};
pub use secret::{read_secret, write_secret};

/// The most bytes of one message file this crate stores: the wire bound of `jekt-core` and the `amx-jekt-v2:` prefix.
pub const MAX_MESSAGE_BYTES: usize = jekt_core::MAX_WIRE_BYTES + 16;
