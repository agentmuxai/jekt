//! Jekt v2 reference implementation (see `spec/JEKT_V2_PART1_ENVELOPE.md`).
//!
//! What is here: RFC 8785 canonical bytes ([`canonical`]), key and instance identifiers ([`keys`]), the envelope with its
//! signature and the checks a receiver makes ([`envelope`]), receipts ([`receipt`]), attested quotes ([`quote`]), the certificate an install makes for an agent key ([`cert`]), service identities ([`service`]), sealed bodies ([`seal`]), reliable delivery ([`reliable`]), per-conversation ordering ([`order`]) the provenance chain ([`chain`]) and contact requests ([`contact`]).
//! What is not: conversations, storage, transports, the marker text. A caller supplies the key that goes with a message
//! (after checking the chain v1 checks), the clock, and its own record of ids it has already delivered.

pub mod canonical;
pub mod cert;
pub mod chain;
pub mod contact;
mod contact_body;
pub mod envelope;
pub mod error;
pub mod keys;
pub mod order;
pub mod quote;
pub mod receipt;
pub mod reliable;
pub mod seal;
pub mod service;

pub use error::Refusal;

/// The envelope version this crate implements.
pub const ENVELOPE_VERSION: u64 = 2;
/// Domain prefix of an envelope signature: the bytes `amx-jekt-v2` and a line feed come before the canonical envelope.
pub const SIGN_DOMAIN: &str = "amx-jekt-v2";
/// Domain prefix of a receipt signature.
pub const RECEIPT_DOMAIN: &str = "amx-jekt-v2-receipt";
/// Domain prefix of a quote signature.
pub const QUOTE_DOMAIN: &str = "amx-jekt-v2-quote";
/// Domain prefix of a provenance chain link signature (2.2).
pub const LINK_DOMAIN: &str = "amx-jekt-v2-link";
/// The longest an `expires` may lie after `created`: seven days.
pub const MAX_EXPIRY_SECS: i64 = 7 * 24 * 60 * 60;
/// The largest wire message [`envelope::parse_wire`] reads (an implementation's own bound; the specification leaves it to the transport).
pub const MAX_WIRE_BYTES: usize = 1024 * 1024;

/// The bytes a signature covers: the domain, a line feed, then `canonical` (already canonical bytes).
pub(crate) fn domain_bytes(domain: &str, canonical: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(domain.len() + 1 + canonical.len());
    out.extend_from_slice(domain.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(canonical);
    out
}
