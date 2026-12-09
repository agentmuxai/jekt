# Fuzzing jekt-mailbox

cargo-fuzz targets for the parsers of the mailbox profile. The crate builds on Unix only, so these run on Linux or macOS. They need a nightly toolchain and `cargo install cargo-fuzz`.

| Target | What it checks |
|---|---|
| `parse_notice` | the notice parser never panics; a line it accepts is exactly the strict form (ASCII, within the bound, its text, ` mac=`, the MAC, `]`) |
| `card_parse` | the identity card parser never panics; a card it accepts round-trips through its canonical JSON and has a fingerprint of five groups of five |
| `check_cert` | the certificate check never panics; a certificate it accepts is for the agent and key asked about and checks again after a round trip |
| `receive` | `receive` never panics on any bytes; a message it stores is refused as replayed when it arrives again |
| `verify_prompt` | `jekt verify` never panics; its answer keeps the line count, lists a status per notice line, and has a context only when a notice is verified |

## Run

Seed the corpora from the published vectors once, then fuzz a target:

```text
cd crates/jekt-mailbox/fuzz
node seed_corpus.mjs
cargo +nightly fuzz run parse_notice -- -max_total_time=60 -max_len=4096
```

`receive` and `verify_prompt` make a profile directory of their own in the temporary directory, and `receive` empties its inbox every 500 runs.

`seeds/<target>/` keeps the inputs that crashed a target once (`check_cert`: a certificate whose `issued` is beyond 2^53-1 made `jekt-mailbox` panic, fixed in #48); `seed_corpus.mjs` copies them into the corpus.
