# Jekt v2 conformance: a second implementation, in Go

This is an independent implementation of the Jekt 2.0 ([spec/JEKT_V2_PART1_ENVELOPE.md](../../spec/JEKT_V2_PART1_ENVELOPE.md)): RFC 8785 canonical bytes for the specification's integer-only subset, envelope signing and verification, receipts, and attested quotes. It exists because the specification's release conditions ask for an implementation other than the reference crate that passes the vectors (spec section 12 and 13).

**Provenance.** It was written from the specification text and the files in [vectors/](../../vectors) only. It does not read or copy `crates/jekt-core` or `tools/gen_vectors.py`, and it uses only the Go standard library, so a disagreement with the reference crate is a spec bug or a code bug, not a shared mistake.

## Run

```text
cd conformance/go
go test ./...
```

`vectors_test.go` runs every case of `vectors/canonical.json`, `envelope.json`, `receipt.json` and `quote.json` (and `seal_test.go` those of `seal.json`), signing cases included (Ed25519 is deterministic, so the signature itself must match), and checks how the vectors' key ids and instance ids derive from the keys.

## What it covers, and what it leaves out

Covered: canonical bytes, envelope sign and verify (spec 5.2, 5.3 steps 1 to 4 and 6), receipts (7.4), quotes (8.2 to 8.4), service envelopes against a registry (part 4, sections 2 to 4; `service.go`), the sealed form of `body`, opening it and the identity card's optional `seal_key` (part 5, sections 2 and 4; `envelope.go`, `part2.go` and `seal.go`, which uses the standard library's `crypto/hpke`, so it needs Go 1.26).

Also covered, from `spec/JEKT_V2_2_PROVENANCE_CHAIN.md` and `vectors/chain.json` (`chain.go`, `chain_test.go`): the provenance chain of Jekt 2.2. A link, signed under the domain `amx-jekt-v2-link`, and the hash of an element; the shape and bounds check in the order of 5.1 step 1 (`chain_too_long`, `chain_invalid`); the root checked with the quote check above, taking `msg` and `to` from the root itself, then bound to the chain by the first link; continuity, signatures, ties and the `seen` check (5.1 steps 3 to 6); the status of 5.2; the path text of 5.3; the decision of 6.3 for a message with `action` (and the set of 6.1); and the sending side: making a link, extending a chain by one link (after a quote, a chain, an unrooted chain or nothing, refusing one at its bounds) and withholding the root. The test runs every section of the vector file, signing cases included. Where the spec leaves a point to the harness, the choice is stated in the code: the instance of the envelope's sender is always known, the clock check (a link not later than the receiver's clock by more than the skew) applies to every link, and the vectors' `root_status` is reported only when the chain is not broken.

Left to the receiver's own state, so not in the vectors: certification chains (5.3 step 2, `not_certified`), replay (`replayed`, 10.2), and whether `to` names an agent on the machine (`unknown_recipient`, `not_permitted`).

Not covered yet: contact requests (2.3, `vectors/contact.json`). This implementation does not know `contact`, so it refuses a request as `unsupported_critical`, as a receiver without that part does.

## Where the vectors and the specification meet

- The order of refusal reasons is the one in the specification's "Which reason is reported" (5.3): the wire shape, version and signature object; then the key and the signature on the JSON as received; then the body form; then the field rules (including `expires` against `created`); then the clock. `envelope.json` has a pair of vectors for each step that could be mistaken for another.
- A number that is not an integer (a fraction, an exponent, `-0`, beyond 2^53 - 1) and nesting beyond 32 levels make the canonical bytes impossible, which is `malformed` after the version and key checks (`ParseWire` keeps such a number as a value `Canonical` refuses, so those checks still run first).
- The bounds jekt-core holds a signed message to are checked too, all `malformed` (a quote is `invalid`): names 1 to 128 characters with no control character, install ids of 26 lower-case base32 characters, `thread` and `in_reply_to` shaped like ids, a task that is not empty, file entries (name 1 to 255, digest 1 to 128, size not negative), `created` not before 1970; for a quote, the same names, words that are not empty and at most 16 KiB, and `at` not before 1970. `crit` is reported last, after every other field rule, and may name any field of the table, `crit` included.
- Time limits are inclusive: a `created` exactly `window` seconds old or exactly `skew` seconds ahead is accepted, and `expires == now` is expired.
- The skew and window values come from the vector file (`skew_secs`, `window_secs`); the specification says only that v1's windows apply.
- The values `tier` may take are v1's; this implementation accepts `info`, `coord` and `sensitive`.

## Fuzz and property tests

`fuzz_test.go` has one Go fuzz target for each parser and verifier: `FuzzCanonical` (parse, canonicalise, and check the canonical bytes parse back to the same value and are stable), `FuzzVerifyEnvelope`, `FuzzVerifyReceipt` and `FuzzCheckQuote` (nothing panics, and every refusal is a code the specification defines). Plain `go test` runs each over a seed corpus made of every input in `vectors/`. To fuzz one:

```text
cd conformance/go
go test -run '^$' -fuzz '^FuzzCanonical$' -fuzztime 60s
```

## Differential fuzz

`cmd/jektdiff` is a small helper that answers, for each input on standard input, what this implementation makes of it. [crates/jekt-core/fuzz](../../crates/jekt-core/fuzz) feeds the same bytes to jekt-core and to this helper and fails on a difference in outcome.

## Part 2

`part2.go` covers the approved part-2 text (`spec/JEKT_V2_PART2_CARRIAGE_MAILBOX_TMUX.md`): the identity card and its fingerprint, the certificate, the notice line and its MAC, what `jekt verify` answers, and the carriage text. `part2_test.go` runs `vectors/fingerprint.json`, `cert.json`, `notice.json`, `verify.json` and `carriage.json`. Provenance differs from part 1: the vectors were written from the spec text, and where it is silent (the characters and lengths a notice line's fields keep, what `jekt verify` does with a bad MAC for an unknown id) from reading the jekt-mailbox crate; this implementation is written from the vectors. `crates/jekt-mailbox/tests/vectors.rs` runs the certificate, fingerprint and notice files against the crate.

`fuzz_part2_test.go` fuzzes the part-2 parsers and the verifier (`FuzzParseNotice`, `FuzzUnwrapCarriage`, `FuzzParseCard`, `FuzzCheckCert`, `FuzzVerify`), seeded from the part-2 vectors and from the shared hostile prompts in `adapters/conformance/cases.json`. A line that parses as a notice rebuilds to itself; the verifier's rewritten prompt keeps every line that is not a notice and its verdict agrees with its statuses.
