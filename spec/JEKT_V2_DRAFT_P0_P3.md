# Jekt v2 (draft): version marker, signed envelope, receipts and expiry, attested quotes

Status: draft 0.1, not yet reviewed. Nothing in this document is released or implemented. It specifies the first four parts of Jekt v2 (P0 to P3, section 11); the parts after them are named in section 12 and are not specified here.

Jekt is the way an agent sends another agent a message that says who sent it and how far the receiving machine could prove it. v1 is described at <https://docs.agentmux.ai/internals/jekt-protocol/>. This draft keeps v1's central idea and changes what surrounds it. The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. What stays, and what changes

**Stays.** A message is delivered into a conversation that is already running, wrapped in a one-line **marker** that the *receiving machine* computes. The receiving agent is told to read the marker before the body, and the values in the marker (`TRUST`, `TIER`, `ESCALATE`) are never taken from the sender. Tiers, the recipient's obligations and the marker's escaping and sanitising rules are unchanged from v1.

**Changes, in the order of this draft.**

| Part | Change |
|---|---|
| P0 | The marker carries a format version (`V=2`). `PRIORITY` is an enumerated value. `REPLY` is present on every delivery path. |
| P1 | One **envelope**: a JSON object with every field the sender chose, signed once as a whole, with canonical bytes (RFC 8785) and published test vectors. |
| P2 | **Receipts** (the sender learns what happened), a sender-chosen **expiry**, and **kind** and **reply** expectations carried in the message and enforced by the sender's machine. |
| P3 | **Attested quotes**: the exact words a person typed to an agent can be forwarded in a way the receiver can check against the machine that heard them. |

**Why these four.** They are the changes that need nothing outside a message and its two machines: no new identity system, no new key registry, no change to how people work. Parts that do need them (service identities, sealed bodies on every store-and-forward hop, a mailbox profile for systems with no running Jekt service) are listed in section 12.

## 2. Terms

- **Machine.** One installation of a Jekt implementation. It owns an **instance key** (Ed25519) and, for each local agent, an **agent key** certified by the instance key. These are the keys v1 already defines; v2 adds none.
- **Sender's machine**, **receiving machine**: the machines at the two ends. A **hop** is anything between them that stores or forwards a message (a relay, a mailbox, a queue).
- **Agent.** A named conversation on a machine that can send and receive messages.
- **Person.** The human who owns a machine and types into its agents. A person is named on a machine by a **handle**.
- **Envelope.** The JSON object of section 5. **Signed bytes.** The canonical bytes of section 5.2.

## 3. Compatibility with v1

1. **A v2 machine sends v1 to a peer that does not speak v2**, with the v1 request and signature unchanged. v2 fields do not appear in it, and the receiving agent sees a v1 marker (section 4.4).
2. **A v1 machine that receives a v2 marker** reads it as v1 does: fields it does not know are ignored, and the first fields it expects are present. `V=2` is added at the front of the marker; v1's own section on adding fields allows this.
3. **How a machine knows the peer speaks v2.** By the peer's signed advertisement (an installation says which versions it accepts in the material it already publishes for key discovery); this draft fixes only the field name, `jekt_versions`, a sorted list of integers. A machine with no advertisement is a v1 peer.
4. **No downgrade by omission.** A receiving machine that has seen a peer advertise v2 MUST NOT treat a v1 message from that peer as having v2's guarantees (it carries no signature over the whole message, no receipt and no expiry), and SHOULD say so in the marker (`V=1`, section 4.4). It MAY refuse v1 from such a peer where its person has chosen to.
5. **Receipts, expiry, kind and quotes exist only between two v2 machines.** A v2 sender whose peer is v1 says so in its own result ("sent as v1: no receipt will come").

## 4. P0: the marker, version 2

### 4.1 Grammar

```text
marker  = "[JEKT:" "V=2" SP field *( SP field ) "]"
field   = name "=" value
```

Fields appear in this order. Those in brackets are present only when they apply:

```text
V=2 FROM=<from> TO=<to> TIER=<tier> DELIVERY=<delivery> TRUST=<trust>
    [the v1 fields that apply, in their v1 order: SIG, ESCALATE, FILES and the rest]
    [KIND=<kind>] REPLY=<reply> [EXPIRES=<unix>] [QUOTE=<quote-status>]
    MSGID=<id> PRIORITY=<priority> TS=<unix>
```

`FROM`, `TO`, `TIER`, `DELIVERY`, `TRUST`, `SIG`, `ESCALATE`, `FILES`, `MSGID` and `TS` keep their v1 meaning, values and escaping. `KIND`, `EXPIRES` and `QUOTE` are defined in sections 7 and 8; they appear only for messages that came as v2 envelopes. A receiver MUST compute every field itself; it MUST NOT copy any of them from the body or from a field of the envelope the sender chose, with the single exception of the values the envelope's signature proves (`FROM`, `TO`, `KIND`, `REPLY`, `PRIORITY`, `EXPIRES`).

### 4.2 `PRIORITY`

`PRIORITY` is exactly `normal` or `urgent`. A sender's request that carries anything else is refused at the sender's machine; a receiver that meets any other value (from a v1 peer, for example) renders `normal`. The v1 rule that a message naming a task that waits on the recipient is treated as urgent remains, and is applied by the receiving machine after this normalisation.

### 4.3 `REPLY`

`REPLY` is exactly `none`, `optional` or `required`, and is **always present** in a v2 marker, on every delivery path (local, channel, LAN, hold, relay). A message that arrives with no reply expectation (every v1 message) renders `REPLY=optional`, the default, so an agent can tell "no expectation was stated" from "none wanted". A message with `REPLY=none` asks for nothing back; the receiving agent MUST NOT send an acknowledgement or a reply, and the sender's machine refuses one that names the message (section 7.3).

### 4.4 Marker for v1 messages on a v2 machine

A v1 message delivered by a v2 machine renders `V=1`, with the v1 fields only, and with `REPLY=optional` and `PRIORITY` normalised as above. `V` is the version of the **message**, not of the machine, so that the receiving agent can tell which guarantees it has.

## 5. P1: the envelope and its signature

### 5.1 Fields

An envelope is one JSON object. All fields are inside the signature. Numbers are **integers** only (no fraction, no exponent, written as `0` or `-?[1-9][0-9]*`: `-0` is refused, not written as `0`), and a JSON value nests at most 32 levels deep; times are Unix seconds. Strings are UTF-8 with no control characters other than tab and newline in `body`.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `v` | integer | yes | `2` |
| `id` | string | yes | Message id: 8 to 64 characters of `A-Z a-z 0-9 . _ -`; unique per sender |
| `from` | object | yes | `{ "agent": name, "key": agent key id, "instance": instance id }` |
| `to` | object | yes | `{ "agent": name }`, and `"instance"` (an instance id, below) when known; no other member |
| `created` | integer | yes | Time the sender's machine made it |
| `expires` | integer | no | Time after which it MUST NOT be delivered (7.1) |
| `kind` | string | yes | `work`, `info`, `question`, `result` or `status` (7.2) |
| `reply` | string | yes | `none`, `optional` or `required` |
| `reply_by` | integer | no | Time by which a reply is wanted; only with `reply: required` |
| `priority` | string | yes | `normal` or `urgent` |
| `tier` | string | yes | `info`, `coord` or `sensitive`: the tier the sender declares; as in v1, a receiver takes only `sensitive` from it |
| `task` | string | no | An opaque reference, 1 to 64 characters (Unicode scalar values, not bytes) with no control character (a task number, for example) |
| `thread` | string | no | A message id naming the first message of a conversation |
| `in_reply_to` | string | no | The `id` of the message this one answers |
| `receipt` | boolean | no | `true` when the sender's machine takes receipts for this message (7.4); left out otherwise. A receiver that does not know the field ignores it |
| `body` | object | yes | `{ "text": string }` in this draft. A later part adds a sealed form; a receiver that does not know a body form MUST refuse the message |
| `files` | array | no | The manifest entries v1 defines for attached files |
| `quote` | object | no | An attested quote (section 8) |
| `crit` | array of strings | no | Names of fields the receiver MUST understand, or refuse the message |

**Bounds.** A field outside these bounds makes the message `malformed`:

- `from.agent` and `to.agent` are 1 to 128 characters with no control character (U+0000 to U+001F and U+007F). `from.key` is the unpadded base64url of 32 bytes. An instance id (`from.instance`, `to.instance`) is the 26 characters of section 5.2.1.
- `thread` and `in_reply_to`, where present, have the form of `id`.
- `created` is 0 or more. `expires` is later than `created`, and `reply_by` is later than `created` (7.1, 7.3).
- `task`, where present, is not empty (and at most 64 characters, as above).
- Each entry of `files` has a `name` of 1 to 255 characters and a `sha256` of 1 to 128 characters, neither with a control character, and a `size` that is an integer of 0 or more.
- `crit` is an array of strings, each a field name this specification defines (naming `crit` itself is allowed); a name it does not define is `unsupported_critical`.

A receiver MUST ignore a field it does not know unless the field's name is in `crit`, and MUST refuse the message if it is. A name in `crit` is understood when it is one of the field names of this table, `crit` itself and the required fields included (naming a required field changes nothing, since a receiver already needs it). A sender MUST NOT put a name in `crit` that its own machine does not implement.

### 5.2 Canonical bytes and signature

The **signed bytes** are the ASCII string `amx-jekt-v2` followed by one line feed (0x0A), followed by the envelope serialised with the JSON Canonicalization Scheme (RFC 8785), encoded as UTF-8. The envelope does not contain its own signature: the message on the wire is

```json
{ "envelope": { ... }, "sig": { "alg": "ed25519", "key": "<agent key id>", "sig": "<base64url, no padding>" } }
```

The wire object MAY also carry a `cert` member (an object), which the envelope signature does not cover: a transport whose receiver has no other way to find the chain from the signing key to a key it trusts puts the certificate there, and the receiver checks it on its own. A receiver that has no use for it ignores its content; a wire object has no other members.

The signature is made with the sender agent's key. `sig.key` MUST equal `envelope.from.key`. Because numbers are integers and every string is UTF-8, RFC 8785's number and string rules reduce to simple, testable ones; an implementation that needs a float or a non-UTF-8 byte in an envelope has found a bug in the sender.

A **domain prefix** separates this signature from every v1 signature and from the receipts and quotes below (each has its own prefix): a signature made for one purpose is never valid for another.

### 5.2.1 Identifiers

- **Key id.** The SHA-256 digest of the 32-byte Ed25519 public key, encoded as unpadded base64url (43 characters). `from.key` and `sig.key` are key ids.
- **Instance id.** The first 16 bytes of the SHA-256 digest of the instance's 32-byte Ed25519 public key, encoded as lower-case base32 (RFC 4648 alphabet, no padding): 26 characters from `a-z` and `2-7`.
- **Base64url** in this document is always the unpadded alphabet of RFC 4648 section 5, and a decoder MUST refuse a string that is not the one canonical encoding of its bytes.
- **The verifying key.** The receiver finds the public key for `sig.key` by key id, among the agent keys whose chain it has checked (step 2 below). A test vector supplies that set as a `keys` object that maps a key id to the base64url public key; a receiver in production takes it from the chain its transport defines.

### 5.3 What the receiver checks

In this order, refusing at the first failure (section 9 lists the refusal reasons):

1. `v` is 2, the wire object has exactly the members above (`envelope`, `sig`, and optionally `cert`), and the envelope is within the size limits of the transport (this draft sets no limit of its own; a receiver MUST bound what it parses).
2. `sig.key` equals `from.key`, and that key is certified for `from.agent` by `from.instance`'s key, by the same chain v1 checks for the tier the message arrived on. A message whose chain cannot be checked is not refused for v2's sake alone: it is delivered with the `TRUST` value v1 would give it, and `V=2` describes the envelope, not the sender.
3. The signature verifies over the signed bytes.
4. `created` is at most the skew allowance ahead of the receiver's clock and at most the signature window behind it (both limits are inclusive: `created` equal to `now + skew` or to `now - window` is accepted; the limits are the transport's v1 windows, and the reference implementation and the test vectors use the loosest of them: skew 300 seconds, window 2100 seconds); `expires`, if present, is strictly later than the receiver's clock (`expires` equal to now is `expired`).
5. `id` has not been delivered before from this sender (section 10.2).
6. (checked before step 4, so a message with a malformed field answers `malformed` whatever its time) `kind`, `reply`, `priority` and `tier` are enumerated values; `expires`, if present, is later than `created` and no more than seven days after it; `reply_by` is present only with `reply: required` and is later than `created`; every name in `crit` is understood.
7. The `to` names an agent on this machine.

**Which reason is reported.** When more than one check would fail, a receiver reports the first of these, whatever the numbering above: (a) the wire object's shape, `v` (`unsupported_version` when `v` is any integer other than 2 within plus or minus 2^53 - 1, a negative one included, `malformed` when it is missing, not an integer or an integer beyond that range) and the signature object's shape: `malformed`; (b) the key and the signature, checked on the received JSON as it is, before any field is read as a type: `from.key` unreadable is `malformed`; an envelope that cannot be written in canonical bytes (a number that is not an integer, a `-0`, nesting deeper than 32 levels) is `malformed`, the canonical bytes being needed to check the signature; `sig.key` different from `from.key` or from the id of the verifying key, or a signature that does not verify, is `signature_invalid`; (c) a body form that is not `{ "text": ... }`: `unsupported_body`; (d) every field rule (enumerations, identifier and length bounds, `expires` against `created`, `crit`): `malformed` or `unsupported_critical`, and when several field rules fail at once a receiver may report any one of them (the vectors never combine two); (e) the clock: `too_old` or `expired`. So which field is wrong tells a sender nothing unless the signature was good.

Only after all of these does the receiving machine build the marker and hold or deliver the message. The agent never sees the envelope's raw fields as instructions.

### 5.4 Reference implementation and vectors

The envelope, its canonical bytes, signing and verification are implemented once, in a library crate (`jekt-core`) in this repository, and AgentMux calls it. The crate has no knowledge of conversations, panes or storage. Its test vectors (section 13) are part of this specification: another implementation conforms when it produces the same signed bytes and reaches the same verdicts.

## 6. Identity

v2 adds no key and no certificate. An agent signs with the key v1 gives it, and the receiver checks the chain v1 checks. What v2 changes is only **what the signature covers**: v1 signs five fields of the request, v2 signs the whole envelope.

## 7. P2: receipts, expiry, kind and reply

### 7.1 Expiry

`expires` is a Unix time at most seven days after `created`. A hop MUST NOT keep or forward a message after it, and the receiving machine MUST NOT deliver one after it, even if it was accepted earlier. A message with no `expires` expires when the transport says it does (v1's holding limits stay). A sender may ask for any lifetime from one second up; a receiver that cannot honour one that short still MUST NOT deliver past it.

### 7.2 Kind

| `kind` | Use | Default `reply` when the sender names none |
|---|---|---|
| `work` | An assignment or request to act | `optional` |
| `question` | A question the sender needs answered | `required` |
| `info` | Something to know | `none` |
| `status` | A progress or state report | `none` |
| `result` | The outcome of something asked for | `none` |

A sender's machine MUST set `kind`; a tool that lets an agent leave it out MUST fill it from a documented default (`info` when the agent asked for no reply, otherwise `work`).

### 7.3 Enforcement by the sender's machine

The rules below are enforced where the message is **made**, so they hold whatever the recipient is. A message that breaks one is refused to the sending agent with the reason, and nothing is sent.

1. **No answer to `reply: none`.** A message whose `in_reply_to` names a message the sender received with `reply: none` is refused, unless it is `kind: question` and its `reply` is `required` (an agent may always ask what it genuinely needs to know).
2. **No bare acknowledgement.** A message with `kind` `info`, `status` or `result` that only acknowledges (the v1 heuristic: it adds nothing beyond "ok", "thanks", "got it") is refused, as v1 does for a text with no `kind`. The heuristic is a fallback, not the rule; `kind` and `reply` are the rule.
3. **`reply_by` only where a reply is required.** It is refused with any other `reply`.
4. **Expiry range.** `expires` later than seven days after `created` is refused.

### 7.4 Receipts

The receiving machine answers a message whose envelope has `receipt: true` with a **receipt**, one JSON object signed by the machine's instance key:

```json
{ "receipt": { "v": 2, "msg": "<id>", "env": "<base64url SHA-256 of the signed bytes>", "state": "accepted", "reason": null, "at": 1790000000, "by": "<instance id>" },
  "sig": { "alg": "ed25519", "key": "<instance key id>", "sig": "<base64url>" } }
```

with the domain prefix `amx-jekt-v2-receipt` and the same canonicalisation. `state` is one of:

- `accepted`: the receiving machine took responsibility for the message (held, queued or delivered later);
- `delivered`: the message was injected into the agent's conversation;
- `refused`: it was not accepted; `reason` is one code from section 9;
- `expired`: it was accepted and expired before delivery.

A sender MUST set `receipt: true` only when its machine takes receipts and checks them as below; a receiving machine MUST NOT send a receipt for a message whose envelope does not say so, so a machine that does not take receipts never gets one. A message has at most one terminal receipt (`delivered`, `refused` or `expired`), after at most one `accepted`. A sender's machine verifies each receipt against the receiving instance's key, checks that `env` is the hash of the message it sent, and shows the latest state to the sending agent; a receipt that does not verify, or names a message the machine did not send, is dropped without effect.

A receipt's fields are bounded: `v` is 2; `msg` is 8 to 64 bytes (a message id, which is ASCII); `env` is unpadded base64url that decodes to exactly 32 bytes (a SHA-256 hash); `at` is an integer of 0 or more; `state` is one of the four above; and `reason` is a code from section 9 when `state` is `refused` and `null` otherwise. A receipt that fails any of these is malformed.

When more than one check would fail, a sender's machine reports the first of: the shape (including the bounds above), then `by` and the signature against the receiving instance's key, then that `msg` and `env` name the message it sent. A malformed receipt is therefore reported as malformed even when its signature is also wrong.

**A hop MUST pass receipts and MUST NOT answer for the receiving machine.** What a hop says on its own (for example, that it took the message) is not a receipt and MUST NOT be presented to the sending agent as `accepted` or `delivered`; the sender's result reads "taken by <hop>, not confirmed by the receiver" until a receipt arrives. A name that exists nowhere is answered `refused` with `unknown_recipient` when the receiving machine is reachable, and never as "unconfirmed".

A sender whose message expired or was refused is told once.

A receiver MAY decline to send a receipt for a sender it does not know (an unsolicited receipt is a probe, and an answer is a signal), in which case the sender sees no receipt and treats it as unconfirmed.

### 7.5 `Message` tool arguments

The sending tool an agent uses gains these optional arguments (names are fixed here so that every implementation offers the same ones): `kind`, `reply`, `reply_within` (seconds from now, becomes `reply_by`), `expires_in` (seconds from now, becomes `expires`), `task`, `thread`, `in_reply_to` and `quote_of` (section 8). The existing `urgent` argument sets `priority`. The tool's result for a send reports the message id and, as they arrive, the receipt state.

## 8. P3: attested quotes

### 8.1 Problem

When a person types into an agent, the machine writes the header that says so; no agent can write it. The machine therefore knows exactly what the person said to each agent. v1 has no way to let that fact travel: an agent that relays "the person said yes" is only a claim, and the receiving agent has no means to check it.

### 8.2 The quote

An envelope MAY carry `quote`, one object, made by the sender's machine and never by the agent:

```json
{ "type": "person_message",
  "person": "<handle>",
  "agent": "<the agent the person typed to>",
  "at": 1790000000,
  "text": "<the person's exact words>",
  "text_sha256": "<base64url>",
  "nonce": "<base64url, 16 random bytes>",
  "msg": "<id of the envelope that carries it>",
  "to": "<agent name the envelope is for>",
  "key": "<instance key id>",
  "sig": "<base64url>" }
```

`sig` is the instance key's Ed25519 signature over the ASCII string `amx-jekt-v2-quote` and one line feed, followed by the RFC 8785 canonical form of the object **without** `sig`. The quote's bounds: `person`, `agent`, `msg` and `to` are each 1 to 128 characters with no control character; `text` is not empty, at most 16 KiB (16384 bytes) and has no control character other than tab and newline; `at` is 0 or more; `nonce` is the unpadded base64url of 16 bytes. A quote outside them is invalid.

The quote is **bound to the message that carries it**: `msg` and `to` are inside the signature, so it cannot be lifted into another envelope.

### 8.3 How a sender gets one

`quote_of` names a message **the person sent to the sending agent** (by the id the sender's machine gave it in the agent's record). The sender's machine:

1. looks it up in its own record of that agent's conversation and refuses if it is not there, is not a message the person typed (a jekt from another agent, a schedule, an automatic input are not), or is older than the quoting limit (7 days);
2. copies the **exact text** from its own record: the agent supplies an id, never the words;
3. builds and signs the quote, with a fresh nonce, the person's handle, the agent's name, the time the person sent it, and the envelope's `id` and `to`.

An agent can therefore forward only what the machine heard, to the recipient it names, and cannot choose or alter the words. A process acting as the agent has no route that signs text of its own choosing; where a signing route exists, it accepts a message reference and nothing else, and is reachable only by the machine itself (an implementation states how in its own security notes; the requirement here is the outcome, and the tests of section 13 check it).

### 8.4 What the receiver does

1. Verify `sig` against the sending **instance's** key, the one `from.instance` names and the chain of section 5.3 certified; check that the instance is the one the receiver's trust record ties to `person`, where the receiver has such a record (a person it is paired with, or its own person's other machines). A quote from an instance the receiver has no tie to that person for is **not attested**.
2. Check that `text_sha256` is the hash of `text`, that `msg` equals the envelope's `id` and `to` its `to.agent`, and that `at` is not in the future beyond the skew allowance.
3. Compute the status: `person-attested` (all checks pass and the quote is at most 24 hours old), `person-attested-stale` (all pass, older), `unattested` (a check in step 1 could not be made), or `invalid` (any other check failed).
4. Render the quote **outside the sender's body**, never inside it, so a body cannot imitate it (8.5). An `invalid` quote is not rendered; the marker says `QUOTE=invalid` and the body is delivered without it. An `unattested` quote is rendered with that word, as the sender's claim.

### 8.5 The marker block

```text
[JEKT:V=2 ... QUOTE=person-attested:<handle>:<hash8> ...]
<the sender's body>
[QUOTED, typed by <handle> at <time> to <agent>, <status>]
<the exact words, with marker-like text quoted as v1 does>
[/QUOTED]
```

`<hash8>` is the first eight characters of the quote's `text_sha256`. The block is written by the receiving machine after the body. v1's sanitising applies to the quoted text, and a sender's body that contains `[QUOTED` is quoted like any other marker-like text.

### 8.6 What it does and does not mean

A quote is **evidence of what a person typed to an agent, and to whom**. It is not an instruction to the receiving agent, which still decides what a quoted "yes" covers and still follows its own person's rules. It does not prove what the person meant, that the agent understood it, or that the person's machine was not under someone else's control. It does not make an agent obey anything. What it removes is the single thing a receiving agent could not check: whether the words were said. After it ships, a statement that a person approved something, **without** an attested quote, is only the sender's claim, and agents' standing instructions SHOULD say so.

Privacy: the text leaves the conversation only for a message the agent chooses to quote, and only to the recipient it names.

## 9. Conformance: what a receiver MUST refuse

A receiving machine that claims v2 MUST refuse, with `refused` and the code in brackets (and deliver nothing):

1. a wire object of the wrong shape, or an unparseable envelope [`malformed`];
2. a `v` it does not implement, when the message is addressed through its v2 path [`unsupported_version`];
3. a signature that does not verify, or a `sig.key` that is not `from.key` [`signature_invalid`];
4. a key not certified for the named agent by the named instance, where the tier requires a chain [`not_certified`];
5. a name in `crit` it does not understand [`unsupported_critical`];
6. a `created` outside the window, or an `expires` in the past [`too_old`, `expired`];
7. an `id` it has delivered before from the same sender [`replayed`];
8. a value outside an enumeration, a `reply_by` without `reply: required`, an `expires` more than seven days after `created` [`malformed`];
9. a recipient that is not on this machine, or that its person does not let this sender reach [`unknown_recipient`, `not_permitted`];
10. a message whose body is in a form it does not implement [`unsupported_body`].

A receiving machine MUST NOT: take `TRUST`, `TIER` (beyond `sensitive`), `ESCALATE`, `QUOTE`, `SIG` or `DELIVERY` from any field the sender wrote; render an `invalid` quote's text; treat a hop's statement as a receipt; or give a v1 message from a peer known to speak v2 the marker of a v2 message.

A receiving machine SHOULD log each refusal with its code and the sender's identity, and MUST NOT put the refused body in any message to the sending agent.

## 10. Security considerations

### 10.1 Threat model

The protocol is written against five parties:

- **A hostile or compromised agent on the sender's machine.** It can write any text and call any tool it is given. It MUST NOT be able to make the machine sign words the person did not type (section 8.3), forge another agent's `from`, or change a message after it is signed.
- **A hostile hop** between two machines. It can read, delay, drop, reorder, replay and alter what it carries, and answer with its own words. The signature, the receipt rules and `id` replay refusal exist for it. A hop MUST NOT be able to produce a `delivered` receipt, and cannot read what a later part seals (section 12).
- **A hostile remote sender.** It can send well-formed, signed, correctly versioned messages with hostile content. The marker, the tier rules and the recipient's obligations are v1's answer and stay.
- **Hostile content in a body** (prompt injection). Sanitising prevents a body from forging a marker or a quote; it does not make a persuasive body harmless. The receiving agent's obligation to treat a body as another party's words, not its own person's, is unchanged.
- **A hostile peer that is not v2.** It can send v1 messages. Section 3.4 stops it from borrowing v2's guarantees.

### 10.2 Replay

A signed message is delivered once. A receiving machine keeps the ids it has delivered from each sender for at least the signature window (and for the whole of `expires` where one is set), in storage that survives a restart, and after a restart that cannot show it has kept them refuses messages created before it started, for one window. A receipt names the hash of the message it answers, so a replayed receipt answers nothing.

### 10.3 Clock

`created` and `expires` use each machine's clock. A receiver refuses a message further in the future than a small allowance, and a sender that learns of a clock difference (a receipt shows the receiving machine's time) SHOULD say so to its person once. No decision in this draft depends on the two clocks agreeing to the second.

### 10.4 Limits stated so the draft does not promise more

- The signature proves the sender's agent key made the envelope. It does not make the content true.
- A quote proves the machine heard the words; it does not prove the person is who they say they are, and it is as strong as the sending machine's own security.
- Receipts prove what the receiving machine said, not that the agent acted.
- The marker works only if the receiving agent follows the recipient's obligations. A model that ignores them is not made safe by any field here.
- A held message carries the verdict it had when it was held.
- It has not been shown that this beats a plain message plus a wrapper that adds a marker. The contribution is the receiving-side labelling and escalation rules, together with enforcement of the sender's own rules where the message is made.

## 11. Pull-request split

| # | Where | What | Size |
|---|---|---|---|
| J0 | this repository | Bootstrap: licence, README, CI, checks (done) | S |
| J1 | this repository | This specification, reviewed and merged | S |
| J2 | this repository | `jekt-core`: envelope types, RFC 8785 canonicalisation, sign and verify, receipts, quote object, and the test vectors of section 13 | M (3 to 4 days) |
| A0 | AgentMux | P0: marker `V`, enumerated `PRIORITY`, `REPLY` on every path | S (1 to 2 days) |
| A1 | AgentMux | srv calls `jekt-core`: the v2 send path and receive checks, with v1 unchanged beside it | M (3 to 4 days) |
| A2 | AgentMux | P2: receipts, `expires`, kind and reply enforced at the sender, the `Message` arguments | L (5 to 6 days) |
| A3 | AgentMux | P3: `quote_of`, the signing route, the marker block | M to L (4 to 5 days) |

Order: J1 first; J2 and A0 in parallel; then A1, A2, A3 in that order. AgentMux depends on `jekt-core` by git revision until a release exists (section 12); nothing is published to a package registry before it.

## 12. Not in this draft, and release conditions

**Later parts** (each its own specification text and pull requests): service identities for notices that no person typed (CI, review, merge) with their own trust value; sealed bodies on every store-and-forward hop, so a hop cannot read what it carries; a per-sender sequence number and key rotation; capability scopes narrower than a tier; a mailbox profile and a small `jekt` command, so a system with no Jekt service of its own can send and receive.

**Release conditions.** Nothing in this repository is published, tagged or announced until: the specification has been reviewed by someone outside its authors; a trademark search for the name has returned; every author of code moved here has been checked from version-control history; and an implementation other than AgentMux's passes the vectors. Package names are chosen at release time, scoped under `agentmuxai` where a registry's plain name belongs to an unrelated project.

**Licence.** Code in this repository is MIT. This specification text is CC BY 4.0 (to be stated in the repository when the text is merged).

## 13. Test vectors

Vectors are JSON files under `vectors/`, each a list of cases `{ "name", "description", "input", "expect" }`, and are part of this specification. The first set covers:

- **Canonical bytes:** key order, nested objects, arrays, Unicode (including characters outside the Basic Multilingual Plane and characters that need escaping), integers at the edges, and the refusal of a float or an exponent.
- **Envelope:** a valid signed envelope for each `kind`; each field altered after signing (fails); a wrong domain prefix; `sig.key` not `from.key`; an unknown field (ignored); an unknown field named in `crit` (refused); a missing required field.
- **Time:** `created` in the future and too old; `expires` in the past, exactly now, and more than seven days out.
- **Replay:** the same `id` twice; the same `id` from two different senders.
- **Receipts:** each state; a receipt for the wrong envelope hash; a receipt signed by the wrong instance; a receipt answering nothing.
- **Sender enforcement:** a reply to `reply: none` (refused), a question to `reply: none` (allowed), a bare acknowledgement, `reply_by` without `required`.
- **Quotes:** valid; text altered; hash altered; `msg` or `to` of another envelope (lifted); a quote signed by an instance the receiver has no tie to (unattested); an old quote (stale); the same text quoted twice with different nonces; marker-like text inside the quoted words.
- **Marker:** a v2 marker for each path, a `V=1` marker for a v1 message, injection attempts in `FROM`, `TASK`, body and quote.

Each vector is produced by the reference crate and checked by a second, independent implementation written for the purpose (in a different language) before the draft is called stable.

## 14. Changes from v1

Added: `V` in the marker; enumerated `PRIORITY`; `REPLY` on every path; the envelope and one signature over it; canonical bytes; `kind`, `reply_by`, `thread`, `in_reply_to`, `task` as signed fields; `expires`; receipts; sender-side enforcement of reply and kind; attested quotes and their marker block; `jekt_versions` advertisement. Unchanged: tiers, trust values, the recipient's obligations, escaping and sanitising, the five v1 signature schemes (still used for v1 messages).

## 15. Open points for review

1. **Where a machine advertises the versions it speaks** (section 3.3). This draft fixes the name and type, `jekt_versions`; where it travels (the key-discovery material a machine already publishes, or a document fetched from the machine) is left to the first implementation and recorded here when settled. **Decision for the reference implementation:** the advertisement rides the key-discovery material a machine already publishes, as a signed field; the first AgentMux build that sends v2 records it here.
2. **Quoting limits** (section 8). Seven days to quote, twenty-four hours to be fresh: both are starting values; the stale marker gives the receiver the age either way. **Decision:** keep seven days and twenty-four hours; both are constants of the reference crate (`MAX_QUOTE_AGE_SECS`, `FRESH_SECS`).
3. **Receipts to unknown senders** (section 7.4). Declining to answer protects against probing but leaves a legitimate new sender with silence; whether a machine should answer a sender its person has not yet met with a fixed "not permitted" is open. **Decision:** decline. A machine sends no receipt to a sender its person has no record of; the sender sees the message as unconfirmed, not refused.
4. **`kind` defaults** (section 7.2). Whether a tool should default an untyped send to `work` or `info` depends on how agents use the tool in practice; the vectors do not depend on the choice. **Decision:** as written in 7.2: `info` when the agent asked for no reply, otherwise `work`.
5. **Maximum envelope size.** Left to the transport here; a number should be fixed before the first non-AgentMux implementation. **Decision:** the reference crate reads at most 1 MiB (`MAX_WIRE_BYTES`); a transport may set a lower limit.
