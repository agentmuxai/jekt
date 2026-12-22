# Jekt 2.2: a signed provenance chain

Status: Jekt 2.2. It adds to Jekt 2.0 ([part 1](JEKT_V2_PART1_ENVELOPE.md), section 8, attested quotes) and uses its terms. Nothing here makes a 2.0 or 2.1 message invalid: a receiver that does not know the new fields ignores them, except where a sender asks it not to (section 7). MUST, MUST NOT, SHOULD and MAY are as in RFC 2119.

## 1. The problem, and what this gives

An attested quote (part 1, section 8) lets an agent show that a person typed some words to **it**, and a receiver can check that. It reaches one hop. A request often goes further: a person tells agent A "looks good, go", A asks B, B asks C to do the thing. C sees a message from B. Whether the person said anything, and what, is B's claim about A's claim.

A **provenance chain** carries, with a message, a signed link for each hop between the person's words and the message in hand. A receiver can check the whole chain and see **exactly how far** the request is from the person's own words: the words, each agent that passed them on, the message each acted on, and whether any hop's machine saw the message it acted on as unproven.

**What it makes machine-checkable.** That a chain of messages from the person's words to this message exists, that each link was made by the machine of the agent it names (never by the agent), that no link was lifted from another message, and that every hop was proven to the machine that made it, or which one was not.

**What it does not.** It does not show that the person meant the words to cover the request. A quote of "looks good" is evidence the person said it, and the receiving agent still decides what it covers (part 1, section 8.6). A chain makes that decision better informed (the words and the path are in front of it); it does not make it for the agent.

**Where it is required.** Optional on every message. Required, and enforced by the machines at both ends, for the **sensitive actions** of section 6: a message that asks for one carries a chain whose root is a fresh attested quote, or it is not sent and, if it arrives, is refused.

## 2. Terms

Those of part 1, section 2, and:

- **Root.** The attested quote of part 1, section 8 that the chain starts from: words a person typed to an agent.
- **Link.** One signed statement by the machine of a hop: "my agent B received this message from A and is now sending this one to C."
- **Hop.** An agent that received a message and sends another on the strength of it.
- **Chain.** A root (or none) and the links after it, oldest first.
- **Acting on.** A hop acts on a message it received and was delivered, named by the message's id.

## 3. The chain, on the wire

### 3.1 The envelope member

An envelope MAY carry `chain` (part 1, section 5.1; an optional member, inside the signature):

```json
{ "root": { "...a quote object of part 1, section 8.2..." },
  "links": [ { "...link 1..." }, { "...link 2..." } ] }
```

- `root` is present when the chain reaches a person's words, absent for an **unrooted** chain (section 4.6). It is a quote exactly as part 1, section 8.2 defines it, bound to the **first** message that carried it (its `msg` and `to` name that message and its recipient).
- `links` has 1 to 8 entries, oldest first. A message that came **directly** from the agent the person typed to carries a plain `quote` (part 1) and no `chain`: a chain of no links is never written.
- The root is **not** carried in the envelope's `quote` member: the 2.0 check (part 1, section 8.4 step 2) requires `quote.msg` to be the envelope's own id, which the root's is not, and a 2.0 receiver would mark it `invalid`. A receiver that does not know `chain` ignores the whole member and delivers the message as any other.

**Bounds.** The chain is at most 8 links, each link at most 512 bytes in canonical form (a typical link is 300 to 400), and the whole `chain` member at most 24 KiB. A chain outside them is `chain_too_long`.

### 3.2 A link

```json
{ "type": "hop",
  "agent": "<the agent that acted>",
  "k": "<its instance public key, base64url>",
  "from": "<the agent whose message it acted on>",
  "on": "<id of that message>",
  "d": "<first 16 bytes of the SHA-256 of that message's text, base64url>",
  "seen": "<the trust value the acting machine gave that message>",
  "msg": "<id of the envelope that carries this link>",
  "to": "<the agent this envelope is for>",
  "at": 1790000000,
  "prev": "<first 16 bytes of the SHA-256 of the previous element, base64url>",
  "sig": "<base64url>" }
```

- `agent` is the acting agent's name; `k` is the 32-byte Ed25519 public key of the **instance** (the machine) it runs on, unpadded base64url, and the instance id is derived from it as part 1, section 5.2.1 says. `sig` is that instance key's signature over the ASCII string `amx-jekt-v2-link` and one line feed, followed by the RFC 8785 canonical form of the link **without** `sig`.
- `from` and `on` name the message acted on: its sender and its id. `d` is a **digest** of that message's text, 16 bytes of its SHA-256, so the link says which words were acted on without carrying them. The text itself is never in a link.
- `seen` is exactly the value the acting machine put in the marker's `TRUST` for the message it acted on (`host-verified`, `channel-verified`, `lan-verified`, `wan-verified`, `person-verified`, `service-verified`, `unverified`, `self-declared` or `network-claimed`), and, when the message carried its own chain, the status the machine computed for it (`CHAIN`, section 5.1) is **not** repeated: the chain's own links carry the earlier verdicts.
- `msg` and `to` bind the link to the envelope that carries it, as a quote's `msg` and `to` do, so a link cannot be lifted into another envelope.
- `prev` is the first 16 bytes of the SHA-256 of the canonical form (with `sig`) of the element before this one: the previous link, or the root quote for the first link. For an unrooted chain's first link, `prev` is the empty string. `prev` makes the chain a chain: a link cannot be replaced or removed without the next one failing.
- `at` is the time the acting machine made the link, in Unix seconds.

Every string is bounded as the quote's are (1 to 128 characters, no control character); `k` and `sig` are unpadded base64url of 32 and 64 bytes; `d` and `prev` are unpadded base64url of 16 bytes (22 characters), except that `prev` MAY be the empty string, which section 5.1 step 3 allows only on the first link of an unrooted chain; `at` is an integer of 0 or more; `seen` is one of the nine values above; `type` is `hop`. A link has no member other than those listed.

### 3.3 Size

A link is small on purpose: the person's words are carried once, in the root; every other link is a signature, two 16-byte digests, a key and a handful of short names. A hop that cannot fit (the chain is already at 8 links or 24 KiB) does not truncate: its machine refuses the send with `chain_too_long`, and the agent's way on is to ask the person.

## 4. How a link is made

### 4.1 The agent supplies a reference, the machine does the rest

A sending tool offers an argument `act_on` (part 1, section 7.5's list gains it): **the id of a message that was delivered to this agent**. The agent never supplies a link, a digest, a name or a trust value. The sending machine:

1. looks `act_on` up in its own record of messages it delivered to that agent (a bounded record: the 64 most recent per agent for seven days, the same bounds as the record of person input, part 1, section 8.3), and **refuses the send** if it is not there, is older than seven days, or is a message the machine did not deliver to this agent;
2. reads from that record, never from the agent: the sender's name, the message's id, the digest of its text, the trust value the machine computed for it, and the chain (or quote) it carried and the status the machine gave it;
3. builds the link, with `prev` the hash of the last element of that chain (the quote's own hash when the message carried a plain `quote`);
4. signs it with the instance key, and puts `chain` into the envelope it is about to sign.

A message with both a `quote_of` (part 1, section 8.3) and an `act_on` carries a `quote` of the person's words to this agent **and** a chain; the two are independent and the receiver checks each.

### 4.2 What an agent cannot do

Because the machine makes the link from its own record, an agent cannot: act on a message it was never delivered; claim a better trust value than the machine gave; point a link at another message; give a link a root of its choosing; or reorder or drop links in a chain it received. A process acting as the agent has no route that signs a link of its own choosing (the requirement of part 1, section 8.3's last paragraph, here for links).

### 4.3 What the acting machine records

For each message it delivers to an agent, a machine that implements this part keeps: its id, the sender's name, the digest of its text, the `TRUST` value it computed, the chain or quote it carried and the status it gave that, and the time. The record holds nothing the marker did not already show the agent plus the digest, and is bounded as section 4.1 says.

### 4.4 Root without a chain, and chain without a root

A message from the agent the person typed to carries a `quote` (part 1) and no `chain`. When that agent's message is acted on by the next hop, that hop's link has `prev` equal to the hash of the **quote** object, and its envelope carries `chain` with `root` the quote, as section 3.1 says. A chain whose first link acts on a message that carried no quote and no chain has no root and no `prev` for its first link: it is **unrooted** (section 4.6).

### 4.5 Sealed bodies

A link carries no body and is not sealed (part 5 seals the body, not routing information). The digest and the names in links are visible to a hop that carries the message; the person's words in the root are not hidden by sealing either unless the sender chooses to send the root in the redacted form of section 4.7.

### 4.6 An unrooted chain

A chain of links with no root is a valid chain of agents with no person at the start (a service started the work, or the first message was one of an agent's own). It is shown as such (`CHAIN=unrooted`, section 5.1), and it is **never enough** for a required action (section 6). It is useful to show a receiver how many agents a request passed through.

### 4.7 Withholding the words

A sender whose policy is not to forward the person's words to this receiver MAY replace the root with `{ "withheld": true, "quote_sha256": "<first 16 bytes of the SHA-256 of the root quote's canonical form with sig>" }`. The chain's links still verify (`prev` of the first link is that same hash), and the receiver sees the path but not the words and does not treat the root as attested: `CHAIN=rootless` (section 5.1). A required action (section 6) is never satisfied by a withheld root.

## 5. What the receiver does

### 5.1 Checks, in order

A receiver that implements this part, meeting an envelope with `chain`:

1. **Shape and bounds** (section 3). In this order: the member is an object with no member other than `root` and `links`; `links` is an array; more than 8 links, a `chain` member over 24 KiB in canonical form, or a link over 512 bytes in canonical form is `chain_too_long`; anything else wrong with the shape (no links, a link with a missing, unknown or ill-formed member, a `root` that is not an object, or that has a `withheld` member and is not exactly the withheld form of section 4.7) is `chain_invalid`. A `root` that is an object with no `withheld` member is a quote; if it is not a sound one, step 2 makes the chain `broken`. The message is delivered without the chain (as for an invalid quote), unless the message asks for a required action (section 6), when it is refused with that code.
2. **Root.** If `root` is a quote, check it as part 1, section 8.4 does, **except** that `msg` and `to` are those of the first message that carried it (the root's own, not this envelope's) and that its binding to this envelope is the chain (step 3). Compute its status: `person-attested`, `person-attested-stale`, `unattested` or `invalid`. An `invalid` root makes the chain `broken`.
3. **Continuity and binding.** For each link, in order, the previous element being the previous link or, for the first link, the root:
   - `agent` is the previous element's `to`, and `from` is the previous element's acting agent (the previous link's `agent`, or the root quote's `agent`);
   - `on` is the previous element's `msg`;
   - wherever these rules compare two agent ids, they are compared ignoring ASCII case, as agent ids are everywhere in the protocol;
   - `prev` is the hash of the previous element (section 3.2), and for the first link of an unrooted chain is the empty string (an empty `prev` anywhere else, or a hash on the first link of an unrooted chain, is a failure);
   - `at` is not earlier than the previous element's time (a link's `at`, or the root quote's `at`) by more than the skew of part 1, section 5.3 step 4, and not later than the receiver's clock by more than that skew (this one for every link, whatever the root);
   - for the **last** link, `msg` is this envelope's `id`, `to` is its `to.agent`, `agent` is its `from.agent`, and the instance `k` names is its `from.instance`.

   For a withheld root (section 4.7) only `prev` of the first link is checked against it; for an unrooted chain the checks that name the previous element are skipped for the first link. A failure is `broken`.
4. **Signatures.** Each link's `sig` verifies under `k`. A failure is `broken`.
5. **Ties.** For each link, the receiver decides whether it **knows** the instance `k` names: it is the immediate sender's instance (the transport proved it, part 1, section 5.3 step 2), or one the receiver's trust record ties to a person or fleet it trusts (a paired install, the person's own other installs, a pinned peer). A link whose instance it knows is `verified`; one it does not is `claimed` (its signature is valid under the key it carries, and nothing ties that key to anyone). A link is **never `verified` on its own word** for an instance it does not know.
6. **Seen.** A link whose `seen` is not one of `host-verified`, `channel-verified`, `lan-verified` or `wan-verified` records that the acting machine **could not prove** the message it acted on (or that it came from another person's agent or a service). That link is `unproven`.

### 5.2 The status

The receiver computes one `CHAIN` value, the first that applies:

| Value | When |
|---|---|
| `broken` | a check of 5.1 steps 2 to 4 failed |
| `verified` | the root is `person-attested`, every link is `verified`, and no link is `unproven` |
| `stale` | as `verified`, but the root is `person-attested-stale` |
| `partial` | the root is attested (fresh or stale), every signature checks, and at least one link is `claimed` or `unproven` |
| `unattested` | the root is `unattested`, every signature checks |
| `rootless` | the root is withheld (section 4.7) |
| `unrooted` | there is no root |

`CHAIN=verified` is the only value that says: this request is the person's own words, passed on by these agents, each proven to the machine that made its link. Every other value says how far short it falls.

### 5.3 The marker

The receiver adds one field to the marker, after `QUOTE` and before `SEQ` or `MSGID` (the order of part 1, section 4.1 is changed only by this):

```text
... [QUOTE=<quote-status>] [CHAIN=<status>:<path>] ... MSGID=<id> ...
```

`<path>` is the agents, oldest first, joined by `>`, each as `name` or `name?` when its link is `claimed` or `unproven` (the question mark says "not proven to this machine"). It starts with the person's handle when the root is a quote, then the agent the person typed to (the root's `agent`), then the `agent` of each link: `CHAIN=verified:person-1>agent-a>agent-b`, `CHAIN=partial:person-1>agent-a>agent-b?`. A chain with no root quote (`unrooted`, `rootless`) starts with the first link's `from` and has no handle. A `broken` chain has an empty path. Each name keeps only the characters `A-Za-z0-9._-` (a name left empty is written `_`) and is cut at 32 characters before any `?` is added, and a path longer than 160 characters is cut to its first 157 and ends with `...` (the status, not the path, is what an agent relies on).

The marker is **computed by the receiving machine** (part 1, section 4.1): no member of the chain is copied into it other than as above, and a body or field that writes `CHAIN=verified` changes nothing.

The receiving machine renders the **root words outside the body**, as a quote is rendered (part 1, section 8.5), when the chain's status is not `broken` and the root is not withheld, as a `[QUOTED ... via <path>]` block. The words are the exact text of the root; the receiving agent reads what the person said, not what any agent said they said.

## 6. Required for sensitive actions

### 6.1 The declared action

An envelope MAY carry `action`, one of an enumerated set (part 1, section 5.1; an optional member inside the signature):

| `action` | The message asks for |
|---|---|
| `release` | publishing a release of software |
| `deploy` | a deployment to a production system |
| `spend` | spending money or creating a paid resource |
| `delete_secret` | deleting a stored secret, key or credential |

A deployment adds names to this set only through a later version of this part. A name outside the set is `malformed`.

### 6.2 The sender's machine refuses to make one without a chain

A message with `action` MUST carry a chain with a root (section 3.1) whose root quote the sender's machine made or inherited from a quote it holds, whose `person-attested` status (as the sender's own machine computed it for what it received) is fresh, and whose **last link names this message** (section 5.1 step 3). The sending machine refuses to send one that does not, to the sending agent, with the reason, and sends nothing. A message directly from the agent the person typed to is a plain `quote` (section 3.1) and also satisfies this: **the person's own words, a fresh attested quote bound to this message, are enough**.

The sender MUST put `chain` in `crit` (part 1, section 5.1) when it sets `action`, so a receiver that does not know chains (2.0, 2.1) refuses the message `unsupported_critical` instead of delivering a "go" it cannot check.

### 6.3 The receiver's machine refuses one without a verified chain

A receiving machine that implements this part, and a message with `action`, delivers it only when its `quote` is `person-attested` and bound to this message (the direct case) or its `CHAIN` is `verified`. Otherwise, the first of these that applies:

1. a chain that is too long (section 5.1 step 1): `chain_too_long`;
2. a chain whose shape is wrong, or whose `CHAIN` is `broken`: `chain_invalid`;
3. a `CHAIN` of `stale`, or a quote that is `person-attested-stale` and no chain: `chain_stale` (the person's words are over 24 hours old: ask again);
4. anything else (no chain and no usable quote, `partial`, `unattested`, `rootless`, `unrooted`): `chain_required`.

Nothing is delivered with a refusal.

A receiving machine's person MAY **narrow** the set of actions it enforces (to fewer) but not add an unnamed one; by default all four are enforced. A receiver MAY also refuse chains of more than a number of links it chooses (below 8), with `chain_too_long`.

### 6.4 What is still the receiving agent's

A chain with `verified` does not tell the agent what the words cover. It sees them, with the path, and decides, under its person's own rules, whether "looks good" about a spec covers a release. A message that has no `action` but asks for something sensitive is not covered by section 6.3, and the receiving agent's own rule is to treat the absence of `CHAIN=verified` as it treats the absence of an attested quote: the sender's claim. The jekt rules of the agent (part 1, section 8.6) are extended in one sentence: a statement that a person approved something is evidence only with `QUOTE=person-attested` or `CHAIN=verified`, and not otherwise.

## 7. Compatibility

- **A 2.0 or 2.1 receiver.** Ignores `chain` and `action` as unknown fields (part 1, section 5.1), delivers the message with `V=2` and no `CHAIN`, and checks nothing about it. A sender that requires a chain puts `chain` in `crit` (section 6.2), and then the receiver refuses.
- **A 2.2 receiver and an older sender.** A message with no `chain` and no `action` is as in 2.0. A message with `action` and no chain is refused `chain_required`.
- **v1 peers.** No chain, no action, as no quote (part 1, section 3.5). A sender whose machine wants a required action carried to a v1 peer refuses to send.
- **Advertisement.** A machine says it implements this part by `jekt_features` containing `chain` ([2.1](JEKT_V2_1_RELIABLE_DELIVERY_AND_ORDERING.md), section 3, the same list).

## 8. Security considerations

The attack analysis of the reference implementation is kept private; this section states what the part relies on.

1. **The links are the machines'.** An agent supplies a message id and nothing else (section 4.1), and a link is signed by the instance key the agent cannot reach. A compromised agent can still act on a real message it was delivered, and send it on with an `action` its words do not support: the chain shows the real words and the real path, and the receiver's agent sees that they do not cover the request. This is the same limit as for a quote.
2. **A compromised machine** makes false links, and `seen` values, under its own key. Such a link is `verified` at a receiver only if that receiver knows the instance (section 5.1 step 5); a receiver that knows a compromised instance is already exposed to everything it signs.
3. **Binding.** `msg` and `to` bind a link to its envelope, `prev` to its place in the chain; the root is bound to its first envelope by part 1, section 8.2, and to the chain by the first link's `on` and `prev`.
4. **Freshness.** The root's status carries part 1's 24-hour freshness; a required action needs a fresh root (section 6.3).
5. **Replay.** A chain is part of a signed envelope, replayed no more than the envelope is (part 1, section 10.2, and [2.1](JEKT_V2_1_RELIABLE_DELIVERY_AND_ORDERING.md) for resends). A link cannot be lifted into another envelope, and a root cannot be lifted into another chain without a first link that names it.
6. **Size.** The 8-link and 24 KiB bounds, and refusal over truncation, keep a chain from growing a message without limit and keep a receiver's verification work bounded (at most 9 signature checks).
7. **Privacy.** Links carry digests, not text. The person's words reach every receiver down the chain unless the sender withholds them (section 4.7); the person's own agent chooses what to forward and the machine does not forward words an agent did not choose to quote. The names of agents on the path are visible to every receiver of the chain.
8. **What this does not give.** No proof that a person meant a request, that an agent understood the words, that a machine is not compromised, or that an agent that is shown the chain will read it. It makes the claim "the person said this, and these agents passed it on" checkable, and shows where it is not.

## 9. Conformance and test vectors

Vectors (`vectors/chain.json`, generated by `tools/gen_vectors.py` and run by the reference crate and the Go implementation) supply a receiver's clock and trust record and one envelope, and expect the status, the path and, for a required action, the refusal.

1. *Direct.* A plain quote bound to the message, with and without `action`: delivered; `action` satisfied.
2. *One hop.* Person to A to B: root, one link: `verified:person>a>b`.
3. *Three hops.* Four agents: `verified`, path in order; and the same with the second link's key unknown to the receiver: `partial` with `?` on that agent.
4. *Unproven hop.* A link whose `seen` is `network-claimed`: `partial`, the agent marked.
5. *Stale root.* A root over 24 hours old: `stale`; with `action`: `chain_stale`.
6. *Broken.* Each of: a link's field altered; a link removed; two links swapped; `prev` wrong; a link of another chain; a link lifted from another envelope (`msg` or `to` wrong); `sig` altered; a root with its text altered.
7. *Bounds.* 8 links accepted, 9 refused `chain_too_long`; a link over 512 bytes; a 24 KiB chain and one byte over.
8. *Unrooted.* Links with no root: `unrooted`, and with `action`: `chain_required`.
9. *Withheld.* A withheld root: `rootless`, links still verify; with `action`: `chain_required`.
10. *Required.* Each of the four `action` values with no chain: `chain_required`; with a fresh direct quote: delivered; a name outside the set: `malformed`.
11. *`crit`.* `chain` and `action` are fields a 2.2 receiver understands, so naming them in `crit` is accepted (`vectors/envelope.json`); that a receiver that does not know them refuses, and that one ignores them when they are not in `crit`, is the rule for any unknown field (part 1, section 5.1), already covered by the vectors for it.
12. *Path text.* The path of section 5.3 for names with characters outside the set, an empty name, a name over 32 characters, a `?` mark, and a path over 160 characters.
13. *Sending.* Making a link from a record (`sign_cases`: the source, the signed bytes, the link), extending a chain by one link, and the refusal to extend one that is at the bounds.

A reference marker (section 5.3) and a body that writes `CHAIN=verified` are the marker's rules, tested by the implementation's own golden marker cases, not by these vectors.

## 10. Changes from 2.1

Added: the `chain` member and the link; `action` and its four values; the marker field `CHAIN`; `act_on` in the sending tool; the refusal codes `chain_required`, `chain_stale`, `chain_invalid`, `chain_too_long`; the `jekt_features` entry `chain`. Unchanged: the envelope, the quote, receipts, resending and ordering, and everything else in parts 1 to 5 and 2.1.

## 11. Settled points

1. **Instance keys sign links.** The machine knows what it delivered; the agent does not. This is what keeps an agent from putting words in a person's mouth across hops.
2. **A link carries digests, the root carries words.** Privacy per hop; the person's words travel once.
3. **The size budget.** A link is at most 512 bytes and typically 300 to 400, because it holds a 64-byte signature, a 32-byte key and two 16-byte digests before any name; a chain is at most 8 links and 24 KiB.
4. **Four actions, and only four.** `release`, `deploy`, `spend`, `delete_secret`. The set is closed so that two machines agree on what is enforced; more are added by a later version.
5. **Required means refused at both ends.** The sender's machine will not make the message; the receiver's machine will not deliver it; a receiver that cannot check refuses by `crit`.
