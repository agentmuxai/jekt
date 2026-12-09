# Fuzzing jekt-core

cargo-fuzz targets for the shipped Rust code, and a differential fuzz that holds it against the independent Go implementation in [conformance/go](../../../conformance/go). Needs a nightly toolchain and `cargo install cargo-fuzz`.

| Target | What it checks |
|---|---|
| `canonical` | whatever parses and canonicalises: its canonical bytes parse back to the same value and canonicalise to the same bytes |
| `verify_envelope` | the envelope check never panics; a message it accepts has an envelope that hashes |
| `verify_receipt` | the receipt check never panics |
| `check_quote` | the quote check never panics; a quote invalid with no key is invalid under one |
| `differential` | the same bytes go to jekt-core and to Go (read as canonical-JSON input, wire message, receipt and quote); any difference in the outcome fails |

## Run

Seed the corpora from the published vectors once, then fuzz a target:

```text
cd crates/jekt-core/fuzz
node seed_corpus.mjs
cargo +nightly fuzz run canonical -- -max_total_time=60 -max_len=4096
```

The differential target needs the Go helper:

```text
(cd ../../../conformance/go && go build -o /path/to/jektdiff ./cmd/jektdiff)
JEKTDIFF_BIN=/path/to/jektdiff cargo +nightly fuzz run differential -- -max_total_time=60 -max_len=4096
```

On Linux this is all. On Windows (MSVC) libFuzzer needs the AddressSanitizer runtime that ships with Visual Studio (its `Hostx64/x64` folder on `PATH`) and the dynamic C runtime: set `RUSTFLAGS="-C target-feature=-crt-static"`.

## What counts as a difference

`differential` fails when one implementation accepts what the other refuses, or when both accept and give different results (canonical bytes, envelope hash, quote status). When both refuse but give different codes, it prints a `SOFT` line once and carries on: the draft's order of checks decides which code a receiver gives, and where the two differ is reported to the spec, not fixed here.

Inputs nested deeper than 30 levels are not compared: the draft sets no depth limit (it says only that a receiver MUST bound what it parses), jekt-core stops at 32 and the Go implementation at 64.
