# The Jekt specification

**Jekt 2.3** is the current specification of the protocol: Jekt 2.0, in five parts that build on each other (read them in this order), and the additions of 2.1, 2.2 and 2.3 after them.

| Part | What it specifies |
|---|---|
| [Part 1, the envelope](JEKT_V2_PART1_ENVELOPE.md) | The version marker, the signed envelope and its canonical bytes, receipts and expiry, kind and reply, attested quotes. |
| [Part 2, carriage](JEKT_V2_PART2_CARRIAGE_MAILBOX_TMUX.md) | How a message is carried as text, the mailbox profile, the tmux transport, receiver verification. |
| [Part 3, receipts](JEKT_V2_PART3_RECEIPT_CARRIAGE.md) | How a receipt travels back. |
| [Part 4, services](JEKT_V2_PART4_SERVICE_IDENTITIES.md) | Service identities: a named sender that is not an agent a person works with. |
| [Part 5, sealed bodies](JEKT_V2_PART5_SEALED_BODIES.md) | Sealing a body to the receiving install, and the `require_sealed` policy. |
| [2.1, reliable delivery and ordering](JEKT_V2_1_RELIABLE_DELIVERY_AND_ORDERING.md) | An outbox that sends a message again, one delivery however many copies arrive, and optional per-conversation ordering. |
| [2.2, a signed provenance chain](JEKT_V2_2_PROVENANCE_CHAIN.md) | A chain of signed links from a person's words to a message, and a sensitive action that needs one. |
| [2.3, contact requests](JEKT_V2_3_CONTACT_REQUESTS.md) | A signed introduction from someone the receiving person does not know, filed for the person and never given to an agent; the answer that follows an acceptance. |

**Version.** Fixes and additions that no receiver has to understand are numbered 2.1, 2.2 and so on; a change that makes a message valid under 2.0 invalid is a new major version.

**Jekt v1 is frozen.** [v1.md](v1.md) is the version 1 specification as it was, and it is never edited again. Jekt 2.0 names what it keeps from v1 and what it changes, and an implementation that talks to a v1 peer follows part 1, section 3.

Test vectors for the parts are in [../vectors/](../vectors/), and an independent implementation that runs them is in [../conformance/](../conformance/).

The specification text is CC BY 4.0 ([LICENSE-SPEC](../LICENSE-SPEC)); the code in this repository is MIT ([LICENSE](../LICENSE)).
