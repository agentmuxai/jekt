# The Jekt specification

**Jekt v2 is the current specification.** It is written as five parts that build on each other; read them in this order. Each part is a draft, and nothing in it is released.

| Part | What it specifies |
|---|---|
| [Part 1, the envelope](JEKT_V2_DRAFT_P0_P3.md) | The version marker, the signed envelope and its canonical bytes, receipts and expiry, kind and reply, attested quotes. |
| [Part 2, carriage](JEKT_V2_PART2_CARRIAGE_MAILBOX_TMUX.md) | How a message is carried as text, the mailbox profile, the tmux transport, receiver verification. |
| [Part 3, receipts](JEKT_V2_PART3_RECEIPT_CARRIAGE.md) | How a receipt travels back. |
| [Part 4, services](JEKT_V2_PART4_SERVICE_IDENTITIES.md) | Service identities: a named sender that is not an agent a person works with. |
| [Part 5, sealed bodies](JEKT_V2_PART5_SEALED_BODIES.md) | Sealing a body to the receiving install, and the `require_sealed` policy. |

**Jekt v1 is frozen.** [v1.md](v1.md) is the version 1 specification as it was, and it is never edited again. Jekt v2 names what it keeps from v1 and what it changes, and a v2 implementation that talks to a v1 peer follows part 1, section 3.

Test vectors for the parts are in [../vectors/](../vectors/), and an independent implementation that runs them is in [../conformance/](../conformance/).

The specification text is CC BY 4.0; the code in this repository is MIT.
