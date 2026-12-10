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
mod identity;
mod mailbox;
mod message;
mod notice;
mod peer;
mod policy;
mod random;
mod read;
mod secret;
mod target;
mod tmux;
mod verify;

pub use error::Error;
pub use home::Home;
pub use identity::{
    create_agent, create_instance, load_agent, load_instance, load_notice_key, valid_agent_name,
    AgentIdentity, InstanceIdentity,
};
pub use jekt_core::cert::{check_cert, make_cert, Cert, CERT_DOMAIN};
pub use mailbox::{Mailbox, Stored};
pub use message::{
    classify, receive, send, sender_token, Chain, Draft, Received, SendError, Sent, CARRIAGE_PREFIX,
};
pub use notice::{
    make_line, notice_line, notice_mac, notice_text, parse_notice, same_mac, Notice, NoticeError,
    NoticeLine, MAX_NOTICE_CHARS, NOTICE_LABEL, UNVERIFIED_LABEL,
};
pub use peer::{list_peers, pin_peer, same_fingerprint, unpin_peer, Card, Peer};
pub use policy::{require_sealed, set_require_sealed};
pub use random::random_bytes;
pub use read::{render, safe_text, ReadError, Rendered};
pub use secret::{create_secret, read_secret, write_secret};
pub use target::{Pane, Target, TargetError};
pub use tmux::{first_pane, type_line, TypeError};
pub use verify::{verify_prompt, Answer, Status};

/// The most bytes of one message file this crate stores: the wire bound of `jekt-core` and the `amx-jekt-v2:` prefix.
pub const MAX_MESSAGE_BYTES: usize = jekt_core::MAX_WIRE_BYTES + 16;
