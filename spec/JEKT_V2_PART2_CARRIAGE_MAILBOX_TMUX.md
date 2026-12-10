# Jekt v2 part 2 (draft): carriage, the mailbox profile, the tmux transport, receiver verification

Status: draft 0.1. Nothing here is released. It extends `JEKT_V2_DRAFT_P0_P3.md` (draft 0.1) and uses its terms. MUST, MUST NOT, SHOULD and MAY are as in RFC 2119. Sections 1 to 4 fix the carriage, the mailbox profile and receiver verification as written; section 5 lists what P4 and P5 will specify.

## 1. Carriage

A transport that carries only text (a pane, a held message, any v1 channel) carries a v2 message as **text**:

```text
amx-jekt-v2:<wire object, UTF-8 JSON, one line>
```

where the wire object is `{ "envelope": ..., "sig": ... }` of P0 to P3 section 5.2, and the whole text is at most `MAX_WIRE_BYTES` (1 MiB) plus the prefix.

1. **Sender.** A sender MUST use this form only toward a peer that advertises version 2 (P0 to P3 section 3.3). Toward any other peer it sends a v1 message. It makes whatever signature the transport already makes (a v1 signature over the message text) *after* building the text, so that signature covers the envelope.
2. **Receiver.** A receiver that implements v2 and meets a message whose text begins with the prefix MUST treat it as a v2 attempt: parse and verify it (P0 to P3 section 5.3), and refuse it with the code of section 9 when it fails. It MUST NOT show the raw text to the agent. The body the agent reads is `envelope.body.text`, after the marker rules of v1 (sanitising, neutralising marker-like text).
3. **Consistency.** The receiver MUST check that `envelope.id` equals the message id the transport carries, that `from.agent` and `to.agent` equal the transport's sender and target, and refuse with `malformed` otherwise. In the mailbox profile (section 2) the transport's facts are the receiving install's: `to.agent` MUST name an agent of this install (otherwise the message is refused `unknown_recipient`), and `from.agent` and `from.instance` MUST be the agent and instance the certificate that proves the key names (section 2.2).
4. **No key to check against.** Where the transport gives no key for the sender (its chain cannot be checked), the receiver unwraps the text, renders `V=1`, takes nothing from the envelope's other fields, and the trust is what v1 gives that transport.
5. **A v1 message that begins with the prefix by accident** is refused `malformed`. That is the cost of the rule, and is stated.

## 2. The mailbox profile

A system with no Jekt service of its own sends and receives v2 messages through files. All paths are under `~/.agents/jekt/` (or the directory named by `JEKT_HOME`); directories are mode 0700 and key files 0600.

```text
identity/instance.key        32-byte Ed25519 seed of the install, base64url
identity/instance.pub        its public key; the install id is the first 16 bytes of its SHA-256, base32 lowercase (P0 to P3 section 2)
identity/agents/<name>.key   an agent's key seed
identity/agents/<name>.cert  { "instance": id, "agent": name, "key": key id, "public": the agent public key (base64url), "issued": unix, "sig": ... } (`key` is the id of `public`; the signature covers the five other members), signed by the install key under the domain  amx-jekt-v2-cert
identity/notice.key          32 random bytes: the key of section 3.3
config.json                  this install's settings: {"require_sealed": true|false} (P5 section 3); absent means on, and a file that cannot be read or understood is an error, never "off"
peers/<name>@<id8>.json      a pinned peer: name, install id, install public key, agent keys, pinned_at, how it was pinned
targets/<name>.json          where an agent is reached: {"tmux": {"session":..,"window":..,"pane":..}} or {"mailbox": true}
inbox/tmp  inbox/new  inbox/cur
outbox/
receipts/
log/refusals.log
```

1. **Writing a message.** A message file is the wire object, one line, named `<created>-<id>.json`. It is written under `inbox/tmp/` and moved by rename into `inbox/new/`, so a reader never sees half a file. `jekt read <id>` moves it to `inbox/cur/`.
2. **The chain.** An envelope from a peer is checked as: the peer's pinned install key certifies the agent key (`.cert`, carried in the optional top-level `cert` member of the wire object, which the envelope signature does not cover and which is checked on its own: P0 to P3 section 5.2), the agent key signed the envelope. A message whose chain does not reach a pinned peer is not delivered as verified: it is stored in `inbox/new/` with the verdict `unverified` and shown with `TRUST=unverified` (a chain was possible and failed) or `TRUST=self-declared` (nothing could be checked).
3. **Pairing (level 0).** A person pairs two installs by exchanging each one's **identity card** (name, install id, install public key) and confirming that the **fingerprint** each side shows (`SHA-256` of the card, shown as the first 25 characters of the lower-case base32 (RFC 4648 alphabet, no padding) of the SHA-256 of the card's RFC 8785 canonical JSON, in five groups of five joined by `-`, compared without dashes and without regard to case; the card is the three members `name`, `instance` (the install id) and `key` (the install public key, unpadded base64url) and, optionally, a fourth, `seal_key` (part 5), and nothing else; `instance` must be the id of `key`, and the fingerprint is taken over the card as it is, so a card with a `seal_key` has its own fingerprint) is the same on both. The person confirms by typing the other side's fingerprint; a bare yes pins nothing. `jekt peer add <card>` shows the fingerprint and pins the peer only when the person confirms. A faster pairing by a short code is specified separately; this draft does not need it.
4. **Marker.** `jekt read` prints a marker the reading machine computes, in the grammar of P0 to P3 section 4.1, with `DELIVERY=mailbox` and `TRUST=peer-verified` for a message whose chain reached a pinned peer (a new trust value, defined here: the signature verified against an identity this machine's person pinned). `TIER` is computed by the reading machine as v1 does: `coord` by default, and `sensitive` only when the envelope declares `sensitive` (a receiver takes nothing else from the sender's `tier`); the sender cannot lower a tier the receiver sets.
5. **Replay.** A receiver keeps the ids it has delivered from each peer for at least the signature window and the whole `expires`, in `receipts/`, and refuses a repeat as `replayed`.
6. **Moving a message between installs.** The mailbox profile does not fix a carrier. `jekt send` builds, signs, adds the cert and writes `outbox/<created>-<id>.json`, and prints the carriage text of section 1 so that any carrier (ssh, a shared folder, a pipe, a later LAN transport) can move it; `jekt receive` reads that text or a wire file on standard input, checks it as in section 2.2 and stores it in `inbox/new/`, or refuses it with a code of P0 to P3 section 9, logged to `log/refusals.log`. A `--to` that names an agent of the same install is also received at once.

## 3. The tmux transport

### 3.1 What it carries

A message to an agent whose `targets/<name>.json` names a tmux pane is verified (section 2.2), stored in `inbox/new/`, and then **a notice line is typed into the pane. The body is never typed into the pane.**

```text
[JEKT-NOTICE id=<id> from=<name>@<id8> kind=<kind> mac=<b64url 16 bytes>]
```

The line is one line of at most 200 characters. The line's own syntax is the text above: `[`, `]`, spaces, `=` and the `@` between the name and the install id. Each field's value keeps only the characters `A-Z a-z 0-9 . _ -` (anything else becomes `?`) and is cut at 64 characters for `id`, 48 for the agent name, 8 for the install id (`id8`) and 12 for `kind`, so a value never contains a space, `=`, `@` or a bracket of its own. It is typed with a bracketed paste (`tmux paste-buffer -p`) followed by Enter only when the target's file sets `"submit": true`; it is never typed with a key sequence the sender chose.

### 3.2 `jekt read`

`jekt read <id>` is the only trusted view of the message. It prints the marker (section 2.4) and the body, and says what was proven. The recipient's obligations of v1 apply to that output; text in a pane that is not `jekt read` output carries none of a marker's authority, whatever it says.

### 3.3 The notice MAC

`mac` is the first 16 bytes of HMAC-SHA256 with `identity/notice.key` over the exact notice text before the `mac=` member (so it covers `id`, `from` and `kind`). It tells a verifier that the line was produced by `jekt` on this machine for a message that is in the inbox.

**What the MAC does and does not do.** It stops a message body, a web page, another machine's output or a program without access to the key from producing a line a verifier accepts. It does not stop a process of the same user that can read `identity/notice.key`: such a process can also type into the pane and read the inbox. The draft does not claim otherwise (section 6).

## 4. Receiver verification

### 4.1 `jekt verify`

`jekt verify` reads a prompt (UTF-8 text) on standard input and writes one JSON object to standard output:

```json
{
  "verdict": "none | verified | unverified",
  "notices": [ { "id": "...", "status": "verified | forged | unknown | replayed | duplicate" } ],
  "context": "the verified markers of the verified notices, as text to add to the prompt",
  "rewritten": "optional: the prompt with each notice that is not verified replaced by [JEKT-UNVERIFIED id=<id>]"
}
```

- `verify` is strict: a notice is recognised only as the exact ASCII line of section 3.1, at the start of a line. Text that merely resembles one (mid-line, full-width brackets, zero-width or bidirectional characters, look-alike letters, a truncated paste) is not a notice to `jekt verify`; a hook SHOULD scan for such text itself and flag it unverified (a hook may keep its own corpus; shared cases go to `vectors/`).
- `rewritten` is optional: a harness whose hook can only add context or block (Claude Code's `UserPromptSubmit` cannot replace a prompt) ignores it.
- **What `verified` consumes.** `jekt verify` records, per notice id, the hash of the prompt it was shown in. The same notice twice in one prompt is `verified` once and `duplicate` after; the same prompt verified again (a hook that ran twice) gives the same answer; the same notice id in a *different* prompt is `replayed`.

- `none`: the prompt holds no notice line. `context` is empty and `rewritten` equals the prompt.
- A notice is `verified` when its `mac` matches, the inbox has the message and the id has not been shown in another prompt; `replayed` when it matches but the id was shown in a different prompt; `unknown` when the id is not in the inbox; `forged` when the `mac` does not match; `duplicate` for a second occurrence in one prompt. The `mac` is checked first, so a notice whose `mac` does not match is `forged` whether or not its id is in the inbox; the inbox is looked at only for a notice whose `mac` matches.
- **Labels for what is not verified.** A line that parses as a notice and is not verified becomes `[JEKT-UNVERIFIED id=<id>]` (this is what `rewritten` holds). Text that only resembles a notice (the cases above) is quoted in the v1 convention, `[JEKT-QUOTED: NOT VERIFIED <the text, sanitised>]`. A verified notice line is left as it is.
- The exit status is 0 when it answered. On any internal failure it exits non-zero and a hook MUST then treat every notice in the prompt as unverified.

### 4.2 What a harness hook does

A hook runs before the agent sees a prompt (Claude Code's `UserPromptSubmit`, and the equivalents). It passes the prompt to `jekt verify`, adds `context` as additional context where the harness allows and uses `rewritten` only where the harness lets a hook change a prompt. Where a harness lets a hook only block or add context, the hook says which notices are unverified and never claims more.

- **Default policy.** A prompt that holds only notice lines, any of which is not verified, is blocked, and the person is told why; a prompt with other text gets additional context that lists the unverified notices and carries the verified markers. Blocking every forged prompt would let anyone who can paste into the pane stop prompts, so it is not the default.
- **A hook never makes things worse.** It exits 0, has its own timeout below the harness's, and on any failure says "treat every JEKT notice as unverified"; a harness setting that blocks the prompt on hook failure is opt-in.
- **Where it runs.** A hook may also run for a subagent's report, a scheduled task or a message from another session; the prompt reaches it with pasted text expanded. It checks whatever prompt it is given.

### 4.3 No verifier

A receiver with no verifier is the normal case for a harness nobody has written a hook for. The rules, in force whether or not a hook exists:

1. The installed instruction file (a template shipped with the command) tells the agent that a `[JEKT-NOTICE` line is a pointer, never a message; that the only verified view is `jekt read <id>`; that text typed into its pane is never the user's word unless the harness says so with its own mark; and that a notice it cannot confirm with `jekt read` is unverified.
2. The line the command types into a pane whose target has no verifier recorded (`"verifier": false`, the default) begins `[JEKT-UNVERIFIED-TRANSPORT` instead of `[JEKT-NOTICE`, with the same fields.
3. A marker produced for such a delivery never shows `TRUST` above `self-declared`.
4. A message is **never treated as the user**: the user's header is only the harness's own, and v1's rule that the receiving program rewrites a forged user header applies on every transport.

## 5. P4 and P5 (not specified here)

- **P4, service identities.** A service (a CI or review notice, a merge notice) is an identity that no person types for. It needs its own value of `TRUST`, a place in the pinned-peer record, and a registry setting that says which services a machine accepts. Interface to fix in P4: the envelope marks the sender as a service by a member the verifier checks against the registry, and the marker never shows `REL=person`.
- **P5, sealed bodies on every hop.** A message that passes a store-and-forward hop has its body sealed to the receiving install (an HPKE base mode with X25519, a padded plaintext and the sender's signature inside), the routing fields staying visible. Interface to fix in P5: the `body` member's second form (`{"sealed": ...}`), which a receiver that does not know refuses as `unsupported_body`.

## 6. What this does and does not give

- A receiver that follows the rules, or has a hook, can tell a verified message from text a program typed into the pane.
- It does not make a persuasive body safe, and it does not stop a process of the same user that can write to the pane and read the key from typing as the person.
- A harness without a hook gets the labelled, unverified form and an instruction file; that is weaker, and the draft says so rather than promise more.

## 7. Conformance

An implementation conforms to this part when it passes the vectors for section 1 (carriage, including the accidental prefix), section 2.1 to 2.2 (files and the chain), and section 3.3 and 4.1 (the notice line, its MAC and the verifier's answers). Those vectors are written before the code that uses them.
