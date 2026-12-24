# Jekt 2.3: contact requests

This part adds to Jekt 2.0 ([part 1](JEKT_V2_PART1_ENVELOPE.md)) and 2.1 ([reliable delivery](JEKT_V2_1_RELIABLE_DELIVERY_AND_ORDERING.md)), and uses their terms. Nothing here makes a 2.0, 2.1 or 2.2 message invalid, and a receiver that does not implement it refuses a contact request as `unsupported_critical`. MUST, MUST NOT, SHOULD and MAY are as in RFC 2119. Numbers in brackets are recommended starting values.

## 1. The problem, and what this gives

Jekt reaches an agent from the machine itself, the same person's other machines, another person's machine after a pairing (two people, at the same time, with a code) and a service the receiving person registered. None of these lets someone the receiving person has never met say "I would like to talk to you" without one of them having been set up first.

An open door is not the answer. What arrives at an agent is read by a language model, and a message from a stranger is the easiest way to steer one. So the way in is a **contact request**: a signed introduction that a receiver **files for its person and never gives to an agent**. The person looks at it and decides, and only then can messages from that sender arrive. An **answer** then tells each side where to write and whom.

It does not say who the sender is. A signature shows that the holder of a key sent the request and that nobody changed it. It does not make anything the request says true.

## 2. Terms

- **Request.** One signed message that asks to become a contact.
- **Secure Lobby.** Where a receiver files requests its person has not decided. What is in it is data for the person (section 7).
- **Contact.** A key a person accepted, with a scope. A message from a contact arrives as another person's agent (section 8).
- **Answer.** The signed message that follows an acceptance, and says which agents the other side may write to and where (section 8.2).
- **Invitation.** A secret the receiving person made in advance for someone they expect (section 4).
- **Offer.** A document a person MAY publish saying how to send them a request (section 3).
- **Stamp.** A small proof of work a request carries (section 5.3).

## 3. The offer

A receiver MAY publish an offer at an address it chooses. This part does not fix how it is found.

```json
{ "v": 1,
  "key": "<the receiving instance's public key, base64url, 32 bytes>",
  "instance": "<the id of that instance>",
  "seal_key": "<optional: an X25519 public key, base64url, 32 bytes>",
  "name": "<the name the receiver's person goes by, 1 to 64 characters>",
  "accepts": { "contact": true, "stamp_bits": 20 },
  "to": "<where a request is sent: a transport address>" }
```

`instance` MUST be the id of `key` (part 1, section 5.2.1). A sender seals its request (section 5.1) to `seal_key` when the offer has one, and otherwise to the key part 5 section 2 makes from `key`.

`stamp_bits` is the stamp the receiver asks of a request that proves no invitation; 0 means none. Nothing signs an offer in a way that makes the name true: it is how a sender learns where to send, and no more.

## 4. Invitations

An invitation lets a person hear from someone they expect before a message exists. It is a **secret** of at least 16 bytes (128 bits) from a cryptographically secure source. A person never chooses it. The person gives it to the sender by a route they pick (a message, a link), written as unpadded base64url, **with the `key`, `instance`, `to` and, if it has one, `seal_key` of section 3**: a sender needs them to seal its request and to know who answers. This part does not fix the form they are written in together.

From the secret both sides make one key:

```
key = HMAC-SHA256(secret, "jekt-contact-invite-key-v1")
```

The receiver keeps `key`, not the secret, with what the person chose: a label for themselves, the agents the sender may reach, the ceiling (`info` or `coord`) and when it expires. None of that is sent.

A receiver MUST:

- keep `key` as it keeps its other secrets, never in plain text, and never put the secret or `key` in a log, a marker or anything an agent can read;
- use an invitation **once**: finding the invitation a request proves and marking it used are one atomic step, taken when the request is filed;
- refuse to use an invitation after it expires or after the person revokes it.

The secret is never sent. A request shows a **proof** made with `key` (section 5.4).

A request that proves an invitation is filed as **invited**. It waits for the person like any other: **no request becomes a contact without the person seeing who asks.**

## 5. The request on the wire

### 5.1 The envelope

A request is an envelope of part 1 with one more member, `contact`, which the sender MUST name in `crit`:

```json
{ "type": "request",
  "instance_key": "<base64url, 32 bytes>",
  "stamp": { "bits": 20, "nonce": "<base64url>" },
  "invite": "<a proof, section 5.4>" }
```

`stamp` and `invite` are optional. `contact` has no other member (an answer's differs, section 8.2).

The receiver has never seen the sender's keys, so the request brings them. `instance_key` is the public key of the sending instance, and `from.instance` MUST be its instance id (part 1, section 5.2.1). Beside the envelope the message MUST carry `cert`, the certificate (part 2, section 2) that instance made for `from.agent` and `from.key`.

The envelope that carries it MUST have:

- `to.agent` equal to `_contact`, and `to.instance` set to the receiving machine's instance id. A name beginning with `_` is for the receiving machine to handle; an agent SHOULD NOT be given one;
- a `body` sealed to the receiving machine (part 5, section 2, with the key section 3 names);
- `kind` `info`, `reply` `none`, `priority` `normal`, `tier` `info`;
- none of `reply_by`, `task`, `thread`, `in_reply_to`, `service`, `files`, `quote`, `seq`, `chain` or `action`.

`expires` follows part 1, and `receipt` and `attempt` follow part 1 and 2.1.

**The introduction.** The text that is sealed is the UTF-8 JSON object

```json
{ "name": "<the name the sender goes by>",
  "intro": "<plain text>",
  "seal_key": "<optional: an X25519 public key the sender is answered at>" }
```

with no other member. `from.agent` of a request, an answer or a contact's message is shown to a person, so it keeps the rule of `name` for characters and does not begin with `_`.

`name` is 1 to 64 characters and not only white space. `intro` is at most 500 characters. Neither has a control character (a newline in `intro` excepted) or a character that hides or reorders text: U+00AD, U+061C, U+180E, U+200B, U+200E, U+200F, U+2028 to U+202E, U+2060 to U+2064, U+2066 to U+206F, U+FEFF, U+FFF9 to U+FFFB and U+E0000 to U+E007F. The joiners U+200C and U+200D are allowed. `seal_key` is 32 bytes of unpadded base64url.

So whoever carries a request reads neither the name nor the introduction. A request with a plain body is `malformed`. A sender's machine MUST send a request only when its person asks it to, and MUST NOT let an agent send one. An agent MAY prepare a draft that its person reads and sends.

A message with a `contact` member whose envelope or introduction breaks any rule of this section is `malformed`. A receiver does not require `name` to match `from.agent`: both are the sender's claim.

A message to `_contact` with no `contact` member is a message to a name that is no agent.

### 5.2 What a receiver gives back

When the request says `receipt: true`, a receiver that takes it answers with an `accepted` receipt (part 1, section 7.4). For a request, `accepted` means **received, and filed or dropped by policy; nothing more**. A receiver MUST give the same receipt whether it filed the request, dropped it because a limit was reached, or dropped it because the key is blocked.

**`accepted` is the last receipt of a request.** A request is never given to an agent, so a receiver sends no `delivered` or `expired` receipt for it, and a sender MUST NOT wait for one. This is an exception to 2.1, section 4.4, rule 5.

An answer (section 8.2) is receipted the same way: `accepted`, last, and the same whether it was used or dropped.

A receiver that does not take requests answers `unknown_recipient`. A request that is malformed or does not verify is refused as part 1 says.

### 5.3 The stamp

A stamp is a number of leading zero bits, `bits` (1 to 32), in the SHA-256 of:

```
"jekt-contact-stamp-v1" 0x00 <to.instance> 0x00 <from.key> 0x00 <id> 0x00 <hour> 0x00 <nonce>
```

`hour` is `created` divided by 3600, rounded down, in decimal. `nonce` is 1 to 64 characters of the base64url alphabet. The sender's key is part of the input, so a stamp made for one key is worth nothing to another.

A receiver MAY ask for a stamp [20 bits] of a request that proves no invitation. It counts the zero bits itself; what `bits` claims is not evidence. A missing or insufficient stamp is `not_permitted`. A receiver MAY ask for more while its Secure Lobby is filling.

### 5.4 The proof of an invitation

A sender that holds an invitation's secret puts a proof in `contact.invite`. It is made last, over everything else in the envelope:

```
digest = SHA-256( canonical bytes (part 1, section 5.2) of the envelope without contact.invite )
input  = LP("jekt-contact-invite-v1") LP(to.instance) LP(from.key) LP(id) LP(digest)
invite = base64url( HMAC-SHA256(key, input) )
```

`LP(x)` is the length of `x` in bytes as four bytes, most significant first, followed by `x`. Strings are their UTF-8 bytes and `digest` is its 32 bytes. So a proof holds for one request from one sender key to one receiver, and copied to any other it proves nothing.

A receiver computes the proof over the envelope **as received**, with each live invitation's `key`, and MUST compare in constant time. It MUST limit the failed proofs it looks at from one sender instance [5 an hour]; past the limit it treats a proof as wrong. **A wrong, used, expired or revoked proof has the same effect and the same answer**: the request is treated as one with no proof.

## 6. What the receiver checks

In this order, stopping at the first failure:

1. The size of the whole message, against a bound the receiver sets [8 KiB], before it is parsed further.
2. The keys and the signature: `from.instance` is the id of `contact.instance_key`, `cert` was made by that key for `from.agent` and `from.key` (`not_certified` otherwise), and the signature verifies under the certified key (part 1, section 5.3). This shows that the keys belong together, and **does not make the instance trusted**: a request from an unknown instance is normal.
3. The field rules of the envelope (section 5.1), the clock, and the replay check. A copy of a message already taken is answered as 5.2 says and checked no further.
4. That `to.instance` is this machine (`unknown_recipient` otherwise).
5. For a request: a proof of a live invitation, or else the stamp the receiver asks for. For an answer: that it is one this machine waits for (section 8.2); otherwise it is dropped here.
6. The body opens (part 5, section 4) and what it holds keeps its rules (`malformed` otherwise, and no invitation is used).
7. The limits of section 9.

Only then is a request filed.

## 7. The Secure Lobby

A receiver files a request as a record with the sender's instance key, instance id and agent key id, `name`, `intro`, the sender's `seal_key` if it gave one, the time, whether it proved an invitation (and which), and the stamp's bits. The record is **inert data**.

A receiver MUST NOT give any field of a record, or the fact of one beyond a count, to an agent in any form (a marker, a tool answer, a prompt, a summary). It MUST NOT let an agent accept, reject or promote a request. It MUST show `name` and `intro` only as quoted text, to its person, and MUST NOT follow a link in them.

A receiver SHOULD show its person the instance key's fingerprint (so that it can be compared by another route), the instance, the claimed name, the introduction, whether it came with an invitation and how many requests the instance has sent. A claimed name that is already a contact's or an agent's SHOULD be shown with a warning that it is only a claim.

## 8. Acceptance, the answer, and messages from a contact

### 8.1 Acceptance

Only the receiver's person accepts a request. When they do, the receiver:

1. pins the sender's instance key to the name the person chose. A later request or message under that name from another instance key is refused. The name is never that of one of the receiver's agents or of another contact: the receiver makes it different, for example with the start of the instance id;
2. records the contact's **scope**, the agents the contact may reach [one agent], and its **ceiling**, `info` or `coord`, never `sensitive`;
3. records an expiry if the person set one [one year], after which the contact is gone;
4. sends the sender an answer.

### 8.2 The answer

An answer is an envelope as section 5.1 describes, sent to the requester's machine (`to.instance` is the request's `from.instance`), with `cert`, whose `contact` member is

```json
{ "type": "answer",
  "request": "<the id of the request>",
  "instance_key": "<the answering instance's public key>" }
```

and nothing else. Its body is sealed to the `seal_key` the other side gave, or else to the key part 5 section 2 makes from its instance key, and holds

```json
{ "name": "<the name the answering person goes by>",
  "agents": ["<an agent the other side may write to>"],
  "address": "<where messages for them are sent: a transport address>",
  "seal_key": "<optional>" }
```

with no other member. `name` and `seal_key` keep the rules of section 5.1. `agents` has 1 to 16 agent names (part 1, section 5.1), each shown to a person: none has a character section 5.1 excludes from a name, and none begins with `_`. `address` is 1 to 256 characters, none of them white space, a control character or one section 5.1 excludes; what it means is the transport's.

**Who waits for an answer.** A machine that sent a request keeps it outstanding, with the instance it was sent to, for at least 14 days, unless it closes it first. It takes an answer whose `request` is that id only from that instance: the instance it learned with the invitation or the offer, never one the answer names for itself. It then records the other side as a contact as in 8.1, under the name, scope and ceiling its person chose when they sent the request [the agent the request was sent from, `info`], pins it, and **sends its own answer**, once, with the same `request`.

**When a request closes.** Taking an answer closes it: a later answer with that `request` only updates a contact that still exists, and never makes one. It closes too when the person cancels it, and when they revoke or block the contact it made. A closed request does not open again, so someone revoked cannot come back with a second answer.

An answer can arrive before the receipt of the request it answers.

A machine that accepted a request takes the answer to it from the pinned instance of that contact, records the `agents`, `address` and `seal_key`, and sends nothing back. A later answer from the same instance with the same `request` and a later `created` replaces those three, and changes nothing the receiving person chose.

**Where it sends.** An `address` is the other side's text, and this machine will open it. A machine sends only to an address of a form its transport defines. It never sends to a loopback, link-local or private-network address, or to a local file or pipe, and never follows a redirect to one. An address a later answer brings keeps the same rules.

Any other answer is dropped, with the receipt of section 5.2. An answer is sent only because a person accepted a request or sent one; an agent MUST NOT be able to cause or to read one.

### 8.3 Messages from a contact

From then on a contact's message is an ordinary envelope to one of the `agents`, at the `address`. It MUST have a body sealed to the receiving machine (part 5) and MUST carry `cert` made by the pinned instance key. From a live contact, a receiver refuses one with a plain body as `not_permitted`, and one whose certificate does not hold as `not_certified`. **Someone who is not a live contact**, never one or no longer (revoked, blocked or expired), is answered as a stranger is, `unknown_recipient`, whatever the message holds: a former contact cannot probe what became of them.

The receiver MUST deliver it **as another person's agent**: the marker carries `TRUST=person-verified` and `PERSON=<handle>:<id>` (the receiver's own name for the contact), the tier is never above the contact's ceiling, `ESCALATE` follows the receiver's usual rule, and nothing in the marker says or implies the receiving person's words. A message from a contact to an agent outside its scope is `not_permitted`.

A contact's message is never an instruction from the receiving person.

### 8.4 Ending it

The person MUST be able to revoke a contact in one step. Revoking removes the pin and the scope; a later request from the key is a new request. The person MAY also block a key.

## 9. Limits

A receiver MUST bound what a sender it does not know can make it store and do:

- requests waiting, in total [200]; per sender instance [5]; new sender instances in an hour [20];
- a request waits at most 14 days;
- failed proofs, per sender instance (section 5.4);
- requests this machine has outstanding [20]; an answer nothing waits for is not stored;
- per contact: messages an hour [30], and per contact and agent [10].

When the Secure Lobby is full, the oldest request that proved no invitation is dropped first. A request that proved an invitation is not dropped to make room for one that did not.

A receiver SHOULD tell its person, once, when a limit is reached.

## 10. Security considerations

- **A key is not a name.** The Secure Lobby shows a fingerprint and the claim; acceptance pins the key.
- **What a carrier sees.** The routing fields, the sender's instance key and certificate, and the size of what is sealed in 256-byte steps. Not the name, the introduction, the agents, or a contact's words. Sealing hides them; who wrote them is what the signature shows.
- **What was stored on the way.** Sealing is to a long-lived key, so whoever later gets that key can read what was kept of a message in transit.
- **Who is answering.** A request is sealed to, and an answer taken from, the key the sender was given. That key is as trustworthy as the way it reached the sender: an invitation a person handed over is better than an address anyone can rewrite.
- **Prompt injection.** A stranger's text is in front of no model until a person has decided (section 7). After acceptance the contact is another person's agent: the ceiling, the scope and the usual scrutiny limit the harm and do not remove the risk.
- **Flooding.** A sender can make as many keys as it likes, so the limits are the receiver's and cover the whole Secure Lobby, not only one key; the stamp gives sending many a cost.
- **Probing.** A receiver does not tell a sender whether a name or key is a contact, blocked or known.
- **Invitations.** The secret is never sent, a proof holds for one request only, and an invitation is used once.
- **A hostile contact.** An accepted contact can send hostile messages. The ceiling, the scope and revocation are what is left.

## 11. Conformance and vectors

A receiving machine that claims this part MUST meet every MUST above. [`vectors/contact.json`](../vectors/contact.json) covers: a request and the introduction it opens to; one with a plain body, sealed to another key, or holding an introduction that breaks a rule; an answer that is waited for and one that is not, and what a request takes after it has closed; a contact's message, sealed and plain, and a former contact's; a request with no certificate, with one of another install or another key, with the wrong instance key and altered after signing; a stamp met, missing, one bit short and made for another key; a proof that holds, one of no live invitation with and without a stamp, and one copied to another message, key, receiver or altered request; a request for another machine; and each form rule of section 5.1.

The reference implementation is `jekt-core`'s `contact` module.
