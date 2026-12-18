# Jekt 2.1: reliable delivery and per-conversation ordering

Status: Jekt 2.1. It adds to Jekt 2.0 ([part 1](JEKT_V2_PART1_ENVELOPE.md), [part 3](JEKT_V2_PART3_RECEIPT_CARRIAGE.md)) and uses their terms. Nothing here makes a 2.0 message invalid, so this is 2.1, not 3: a 2.0 receiver and a 2.1 sender work together, and the cases are stated in section 6. MUST, MUST NOT, SHOULD and MAY are as in RFC 2119.

## 1. What this adds, and what it promises

Jekt 2.0 tells a sender what became of a message (receipts) and refuses a message it has seen (replay), but a message or a receipt that is lost on the way is simply lost: the sender sees "unconfirmed" and no more. Two additions:

1. **Reliable delivery.** A sending machine keeps a message in an **outbox** and sends it again, with the same message id, until the receiving machine answers with a final receipt or the message's own `expires` passes. A receiving machine delivers a message **at most once**, however many copies arrive, and answers every copy.
2. **Ordering.** An optional sequence number per conversation lets a receiving machine deliver messages in the order they were sent, or tell the agent they were not.

**What is promised, and what is not.**

- A message that is sent is either **delivered once**, **refused**, **expired**, or reported to the sending agent as **gave up** (section 4.7). The sending agent is never left with "unconfirmed" and no end.
- Between two 2.1 machines a message is delivered **at most once**, even if the sender sends it five times. This is at-least-once sending plus at-most-once delivery, not a guarantee that a message is delivered: a receiver that is off until `expires`, or a path that never carries it, ends in `expired` or `gave up`.
- Ordering is **per conversation** (section 5.1), **best effort within a bounded wait**, and it says so when it did not hold. There is no total order across conversations, senders or receivers.
- `delivered` is still not "read" (part 3, section 4). Nothing here makes an agent act on a message.

## 2. Terms

Those of part 1, section 2, and:

- **Attempt.** One sending of an envelope. The first attempt is attempt 1; each resend is the next number. All attempts of a message have the same `id`.
- **Outbox.** The sending machine's record of messages it has sent and is still answerable for, in storage that survives a restart.
- **Dedup record.** The receiving machine's record of a message `id` it has taken, the state it reached and the receipt it sent (section 4.4).
- **Conversation.** The stream a sequence number belongs to: one sending agent, one receiving agent and, when the envelope names one, a `thread` (section 5.1).

## 3. Envelope additions

Two optional members of the envelope (part 1, section 5.1), both inside the signature. Neither is required; a receiver that does not know them ignores them, as part 1, section 5.1 says of every unknown field.

| Field | Type | Meaning |
|---|---|---|
| `attempt` | integer | 2 or more on a resend; left out on the first attempt. The attempt's number, a hint for the receiver and for the log: it is **not** a trust input and no decision of a receiver depends on it being right |
| `seq` | integer | 1 or more. The message's number in its conversation (section 5) |

**Bounds.** `attempt` is an integer from 2 to 64. `seq` is an integer from 1 to 2^53 - 1. A value outside them makes the message `malformed` (part 1, section 9). A sender MAY name `seq` in `crit` (part 1, section 5.1) when the message is only worth delivering to a receiver that orders; a 2.0 receiver then refuses it `unsupported_critical`, which is the sender's wish.

**What changes between attempts.** Each attempt is a fresh envelope: the same `id`, `from`, `to`, `kind`, `reply`, `priority`, `tier`, `task`, `thread`, `in_reply_to`, `expires`, `seq`, `body`, `files` and `quote`; a new `created`; `attempt` set; and a new signature. `created` is made new so each attempt is inside the receiver's signature window (part 1, section 5.3 step 4), which a resend after a long wait would otherwise be outside of. A receiver MUST NOT read a changed field other than `created`, `attempt` and the signature as anything but a different message under the same id (section 4.4, rule 3).

**Quotes on a resend.** A quote is bound to the envelope that carries it (`msg` and `to`, part 1, section 8.2), not to an attempt, and is carried unchanged; its own time limits apply to its checking, not to the resend.

**Advertisement.** A machine says what it does in the key-discovery material it already publishes (part 1, section 3.3), as entries of the list `jekt_features`: `resend` (it takes and answers duplicate copies as section 4.4 says) and `seq` (it orders as section 5.3 says). A machine that advertises neither is a 2.0 machine for this part.

## 4. Reliable delivery

### 4.1 The sender's outbox

A sending machine that sends a message to a **v2 peer** (part 1, section 3.3) with `receipt: true` (part 1, section 7.4) puts it in the outbox. Each entry holds the message as sent (the signed envelope, or its sealed form, part 5: a sealed body stays sealed in the outbox), the hash of the signed bytes of **every attempt made** (a receipt names one of them), the attempt count, the time of the next attempt, and the receipt state so far.

1. A message with no `expires` that goes to the outbox is given one: the sender's `created` plus its **outbox lifetime** (a setting; the reference implementation uses 24 hours). The lifetime never exceeds the seven days of part 1, section 7.1.
2. The outbox survives a restart. A sender that cannot keep it (no storage) MUST NOT claim section 4 for a message, and says "sent once, no resend" in its result.
3. An entry is removed when a terminal receipt for any of its attempts is verified (part 1, section 7.4), when `expires` passes, or when the sender's person or agent cancels it. It is kept in a short record afterwards (section 4.7) so that the state can be asked for.
4. A message to a v1 peer is **not** put in the outbox, and a machine MUST NOT resend one (section 6.1).

### 4.2 When an attempt is made

The first attempt is made when the message is sent. A later attempt is made only while all of these hold:

1. no terminal receipt has been verified;
2. the receiver has not answered `accepted` (section 4.3);
3. `expires` is later than now plus the shortest time the message could still be delivered in (the sender need not resend a message with seconds left);
4. fewer than **24 attempts** have been made;
5. the **attempt interval** has passed: the time since the previous attempt is at least the delay below, and at least the **hop life** of the path the previous attempt took, where a hop that stores a message states how long it keeps one (section 4.6).

**Delay.** The delay before attempt n + 1 is the n-th of 5 seconds, 15 seconds, 1 minute, 5 minutes, 15 minutes and then 30 minutes for every later attempt, each made up to 20 per cent longer by a random amount so two senders do not resend in step. A sender MAY resend sooner after it learns the path has changed (the receiving machine was seen again on the network, a connection came back), but not sooner than 5 seconds after the previous attempt and not more than once in that time.

### 4.3 What the sender does with a receipt

Part 3, section 2 applies. In addition:

1. A receipt is accepted when its `env` is the hash of **any** attempt of the message (part 3, section 2, step 2 reads "the hash it recorded"; here the machine recorded one per attempt).
2. `accepted` ends the resending. The receiver has taken responsibility for the message (part 1, section 7.4) and MUST then deliver it or answer `expired` (section 4.4, rule 5). The sender goes on waiting for the terminal receipt until `expires`, and shows the state `accepted`.
3. `delivered`, `refused` and `expired` are terminal and end the entry. A `refused` whose reason is `replayed`, for an attempt after the first, from a peer that does not advertise `resend`, is a special case (section 6.2); from a peer that does, `replayed` means a different message under the same `id` (section 4.4, rule 3) and is a plain refusal. `busy` is the one refusal that does not end the entry (section 7).
4. A receipt that does not verify, or that names a message or an `env` the machine did not send, is dropped, as part 1, section 7.4 says; the attempts continue.

### 4.4 The receiver: one delivery, every copy answered

A receiving machine that advertises `resend` keeps a **dedup record** for each message it takes, keyed by the sender and the `id` (part 1, section 10.2 already requires the ids to be kept). The record holds the state (`accepted`, `delivered`, `refused` or `expired`), the receipt last sent, the hash of the first attempt, `from.agent` and `from.key`, and the message's `expires`.

1. **Kept until.** A record lives until `expires` plus the signature window, or, for a message with no `expires`, for the signature window (part 1, section 10.2), and in storage that survives a restart. After a restart that cannot show it kept the records, the receiver refuses messages created before it started, for one window (part 1, section 10.2), and answers none of them as a duplicate.
2. **A copy of a message it has a record of.** The receiver does not deliver it again. It does not answer `replayed`. It answers with a receipt for **this attempt's** `env` (a new receipt, signed now, so a hostile copy cannot elicit a recorded blob): the recorded terminal state if there is one; `accepted` if the message is still held or being delivered. It answers each attempt at most once (the answer to the first copy of an attempt counts, so a second copy of the same attempt gets nothing), and a message at most 24 times, the first copy's included; past that it answers nothing.
3. **A copy that is not a copy.** The same `id` from the same sender with any field other than `created`, `attempt` and the signature different (`from.agent`, `from.key`, `to`, `expires`, `kind`, `seq`, `body`, `files` and every other) is not an attempt of the first message. The receiver refuses it as `replayed` and records nothing new.
4. **A copy before the first.** A copy is a first copy until a record exists; the first one to be checked and accepted wins, and a concurrent copy waits for its record (the reservation and the check are one step, as part 1, section 10.2 requires of a replay check).
5. **A message taken is delivered or ended.** A receiver records a message as `accepted` only when it holds the message in storage that survives a restart (a message kept for an agent that is not running), and as `delivered` when it has handed it to the agent. A receiver that has recorded a message as `accepted` MUST deliver it, or end it as `expired` at its `expires` and send the `expired` receipt, even across a restart: it delivers on restart (once), and a copy that arrives in the meantime is answered `accepted`. A message that is neither held nor delivered yet (it is being checked, or it waits for its turn in an order wait, section 5.3) has no record, so a crash leaves nothing owed: the sender's resend is then a first copy.
6. **Receipts.** Everything in part 1, section 7.4 and part 3, section 3 stays: a receipt only for a message whose envelope says `receipt: true`, at most one `accepted` and one terminal state per message, a machine MAY decline a sender it does not know. Section 4.4 rule 2 is the one place a receiver sends a state it already sent.

### 4.5 Resends and the checks of part 1

A resend goes through every check of part 1, section 5.3 as a first message does, except step 5 (`id` not delivered before), which is replaced by section 4.4 for a receiver that advertises `resend`. A resend of a message that is past its `expires` is refused `expired`, as for any message, and a receiver MUST NOT deliver a message after its `expires` whatever its record says (part 1, section 7.1).

### 4.6 Paths

The rule is the same on every path; what differs is who may keep a copy and for how long.

- **Direct (a peer reached at its address, or the mailbox profile of part 2).** The attempt schedule of section 4.2 applies as written. The mailbox profile's `outbox/` directory is the outbox of section 4.1, and a carrier that moves files resends by moving the file again; `jekt receive` on an `id` it has takes the case of section 4.4.
- **A hop that stores (a relay, a queue, a held-message store).** The hop MUST pass receipts and MUST NOT answer for the receiver (part 1, section 7.4), and a hop's "taken" is not `accepted`. A hop states how long it keeps a message (its **hop life**), and the sender does not make another attempt through it before that time has passed, so a message does not sit twice in one queue. A hop MAY drop a copy of an `id` it already holds. A hop's life shorter than the message's `expires` is the usual case, and it is what the outbox is for: the message outlives the hop, the sender sends it again.
- **A receiver that holds for an agent that is not running.** The receiver's hold is its own business (a message is kept for up to a time of its own, 24 hours in the reference implementation) and ends at `expires` at the latest; while held the receiver answers `accepted`, which ends the sender's resending (section 4.3). The sender then waits for the terminal receipt. A hold that is shorter than `expires` ends in `expired`, sent as a receipt.
- **The same machine.** A message between two agents of one machine, or two instances of one install, is handed over in one step by that machine: it is delivered or refused at once, and has no outbox.
- **Peers that are not v2.** Section 6.1.

### 4.7 What the sending agent sees

The tool's result and the state it reports (part 1, section 7.5; the `receipt` action of an implementation) gain these, in the order a message passes through them:

| State | Meaning | Final |
|---|---|---|
| `sent` | the first attempt was made, no receipt yet | no |
| `resending` | attempt n of at most 24; the time of the next one | no |
| `accepted` | the receiver took responsibility (section 4.3) | no |
| `delivered` | the receiver injected it into the agent's conversation | yes |
| `refused` | with the reason code | yes |
| `expired` | with who said so (the receiver by receipt, or the sender at `expires`) | yes |
| `gave up` | the sender made 24 attempts, or `expires` came, and the machine learned nothing: **the outcome is unknown** and the message may have been delivered | yes |

**One note, once, at the end.** A message that ends `refused`, `expired` or `gave up` is told to the sending agent **once** (part 1, section 7.4 already says "told once" for the first two), as a note it reads on its next turn and not a turn of its own. `gave up` says plainly that the receiver may have it and what the agent can do: ask the receiver, or send a new message with a new `id` if it is sure. `delivered` and `accepted` say nothing unless the agent asks, as in part 1. A `resending` message says nothing until its end.

**Cancelling.** An implementation SHOULD let the sending agent cancel a message that is not final; the outbox entry is removed and no further attempt is made. A cancelled message may still be delivered (a copy was already on the way), and the machine says so.

### 4.8 What an attempt costs, and why that is bounded

At most 24 attempts a message, at least 5 seconds between two, and after the sixth at most one every 30 minutes: an outbox entry of seven days makes at most 24 sends. A receiver answers each copy once and a message at most 24 times (section 4.4, rule 2). A sender MUST NOT keep more than a bounded number of entries (the reference implementation: 10,000) and refuses a new message to the agent when it is full, saying so, rather than dropping an entry. A receiver bounds its dedup store the same way and, when full, answers a new `id` it would have to record with `refused` and the reason `busy` (a new code of this part, section 7), never by forgetting a record whose `expires` has not come.

## 5. Ordering

### 5.1 The sequence number

`seq` (section 3) numbers the messages of one **conversation**: the messages from one sending agent (`from.agent`, on one `from.instance`) to one receiving agent (`to.agent`) that carry the same `thread`, with messages that carry no `thread` forming one conversation of their own. Numbers start at 1 and increase by 1 for each new message of the conversation; a resend of a message has the number of the message. A sender that puts `seq` on one message of a conversation puts it on every message of it, and keeps its counter in storage that survives a restart, so a number is never reused. A sender that lost its counter MUST begin a new conversation by naming a new `thread`, and MUST NOT go on with numbers that may repeat.

`seq` carries no meaning about a person or content; it is routing information (section 7.4 says what it shows a hop).

### 5.2 A message with no `seq`

A message with no `seq` is delivered as soon as it is accepted, in whatever order it arrived, as in 2.0, and does not move the expected number of any conversation. A receiver that does not advertise `seq` ignores the field.

### 5.3 What a receiver that orders does

A receiver that advertises `seq` keeps, for each conversation it has seen a `seq` in, the **next number it expects** (the highest it has delivered or passed, plus 1), for as long as the conversation was active within the last hour; after an hour of nothing, or after a restart, it forgets the conversation and the next `seq` it sees is taken as the first (it waits for nothing before it).

When a message with `seq` n is accepted and the next number expected is e:

1. **n = e, or no number is expected yet.** Deliver it, and expect n + 1. If messages with numbers above n are waiting (rule 2), the following ones are delivered in turn as far as they are consecutive. `ORDER=in-order`.
2. **n > e (a gap).** Hold the message for at most the **order wait** and deliver it when the missing numbers e to n - 1 have been delivered, or when the wait ends, whichever comes first. The order wait is a setting of the receiver, 10 seconds by default and at most 60. When the wait ends the message is delivered with `ORDER=after-gap:<k>`, `k` the count of numbers still missing, and the expected number becomes n + 1; a missing message that arrives after that is delivered by rule 3.
3. **n < e (late).** The message the number belongs to was passed, or this is a copy of one delivered: a copy is answered by section 4.4 and not delivered; a message that is not a copy (it was missing when the wait ended) is delivered at once with `ORDER=late` and does not move the expected number.
4. **A message that waits.** A message that waits for its turn is delivered when the wait ends, or answered `expired` when its `expires` comes first, even if the gap is never filled; a receiver MUST NOT deliver it after its `expires`. A receiver that keeps a waiting message only in memory, for at most the order wait, has no record of it (section 4.4, rule 5) and sends no `accepted`: if the message is lost with the wait, the sender's schedule sends it again. A receiver that keeps it in storage that survives a restart records it as `accepted` as rule 5 of section 4.4 says, and the receipt of section 4.3 rule 2 applies.
5. **A message that the sender never made.** A number that is skipped because the message was cancelled, or refused by the sender's own machine, leaves a gap that the order wait of the next message covers. A sender SHOULD NOT cancel a message whose number it has used where it can avoid it.

The wait is per conversation and bounded, so one lost message delays the messages after it by at most the order wait, and never by more.

### 5.4 The marker

A receiver that delivers a message with `seq` adds two fields to the marker, in this place after `REPLY` (the grammar of part 1, section 4.1 is changed only by this):

```text
... REPLY=<reply> [EXPIRES=<unix>] [QUOTE=<quote-status>] [SEQ=<n> ORDER=<order>] MSGID=<id> ...
```

`SEQ` is the number and `ORDER` is exactly `in-order`, `late` or `after-gap:<k>`. Both are computed by the receiver from its own record; neither is taken from any field the sender wrote other than the signed `seq`. A message with no `seq` has neither field. The receiving agent's obligation is the same as for any field of the marker: read it before the body. An agent that sees `after-gap` or `late` knows messages may have been missed or may arrive out of order, and decides what that means for what it was told.

## 6. Compatibility with 2.0 and v1

### 6.1 A v1 peer

No outbox, no resend, and no `attempt` or `seq` (a v1 message has neither). A v1 peer gives no receipt and has no id-based replay refusal that a resend could meet; a resend would be delivered twice. The sender's result says "sent as v1: no receipt will come, and it will not be resent".

### 6.2 A 2.0 receiver

A 2.0 receiver does not advertise `resend`, so a 2.1 sender sends its first attempt and **does not resend** unless it has a reason to believe the first was lost, which it can only know from a missing receipt after the schedule of section 4.2. For a message to a 2.0 receiver, a sender MAY use the schedule, accepting the following (a 2.0 receiver is correct and needs no change):

- A copy of an `id` it has delivered is refused `replayed`, with a receipt (part 1, section 7.4). The sender reads a `refused` receipt with reason `replayed` for **an attempt after the first** as "an earlier copy was taken": the message is shown as `delivered (probably)`, with the reason, and the entry ends. The receipt is signed by the receiving instance, so a hop cannot make it up, and it says only what is true: this machine has seen that `id`.
- A copy of an `id` it has not seen (the first never arrived) is delivered normally and answered `delivered`.
- A 2.0 receiver ignores `attempt` and `seq`. It delivers in the order messages come, and without `ORDER` in the marker.

A sender that does not want this uses the default for an unadvertised peer: one attempt, and the state `sent` until a receipt, or `gave up` at `expires`.

### 6.3 A 2.1 receiver and a 2.0 sender

A 2.0 sender sends one attempt of a message, with no `attempt` or `seq`. The receiver treats it as any message and, if the same `id` comes again from the same sender, answers it by section 4.4 (the copy is a copy, and gets a receipt, not `replayed`).

### 6.4 The unchanged

Everything not named here is as in 2.0: the envelope, the signature, `created` and its window, receipts and their carriage, the `receipt` flag, quotes, kind and reply, sealed bodies, the marker, the mailbox profile. The replay rule of part 1, section 10.2 stands for a 2.0 receiver; section 4.4 is the 2.1 receiver's way of meeting it for a message it has answered.

## 7. New refusal code, and the conformance of this part

The code `busy` (a receiver's dedup store is full, section 4.8) is added to part 1, section 9's list of reasons a receiver reports in a `refused` receipt. A sender that gets it keeps the entry and tries again by section 4.2 (it is the one refusal after which the message is not ended): `busy` is a state of the receiver, not a verdict on the message. All other codes end the entry.

A machine conforms to this part when it passes the vectors of section 9 for the side it implements, and when it advertises exactly the features it implements.

## 8. Security considerations

### 8.1 A hostile hop

A hop can drop, delay, reorder and copy what it carries. Resending turns "drop" into "delay" within the message's `expires` and the attempt bounds. A hop that copies an attempt gets nothing from it: the copy is a copy (section 4.4) and elicits a receipt addressed to the proven sender over its own transport, not to the hop. A hop cannot produce a receipt (part 1, section 7.4), so it cannot end an outbox entry or make a message look delivered. It can make the sender give up, by dropping every attempt or every receipt, and the sender then says `gave up` and that the outcome is unknown.

### 8.2 Resend as an amplifier

A receiver that answers every copy could be used to flood the sender with receipts. The answers go to the sender the signature proves, at most once per attempt and 24 per message (section 4.4), and an attacker who can only copy attempts adds nothing to what the sender itself would send. A sender bounds its own attempts (section 4.8).

### 8.3 Replay and re-signing

An attempt is a fresh envelope, so a resend is not a replay of the signature; the replay protection is the `id` record (section 4.4), kept for the whole `expires` and not just the signature window. A sender that re-signs MUST NOT change a field other than `created`, `attempt` and the signature; a receiver that sees any other difference refuses the message `replayed` (section 4.4, rule 3), so a compromised path cannot use the resend to substitute a body under an `id` the receiver took.

### 8.4 Ordering shows a count

`seq` is outside any sealed body (part 5: the routing fields are visible to a hop), so a hop sees how many messages a conversation has had and when. It learns nothing of their content. A sender that cannot accept that leaves `seq` out.

### 8.5 Outbox contents

The outbox holds messages until they end, up to seven days. It is stored with the protection the machine gives its other message store, a sealed body stays sealed in it, and an entry is removed when it ends (section 4.1); a quote kept in it is the signed quote and no more.

### 8.6 What this does not give

No exactly-once delivery across a receiver that loses its dedup records (section 4.4, rule 1 bounds the damage to one window). No ordering across conversations. No delivery to an agent that is never run. No guarantee that a v1 or a 2.0 peer behaves as a 2.1 one (section 6).

## 9. Test vectors

Vectors are JSON files under `vectors/`: `reliable.json` and `ordering.json` for this part, and new cases in `envelope.json` for the two fields of section 3. They are generated by `tools/gen_vectors.py` and run by the reference crate and by the Go implementation. The decisions of this part are functions of state and a clock, so a case supplies the state and the arrivals and `expect` lists what is decided; the signature checks stay in `envelope.json` and `receipt.json`.

**Reliable delivery** (`reliable.json`)

1. *Schedule.* The delay after each attempt, with and without chance, and the cap on chance (`schedule`).
2. *Outbox entries.* Whether and when the next attempt is due, and what the sending agent is shown (`sent`, `resending`, `accepted`, `expired`, `gave up`), for: a first attempt, a hop life longer and shorter than the delay, `accepted` ending the resending, 24 attempts, a message with seconds left, a peer that is sent once (`entries`).
3. *Receipts of a message sent three times.* A receipt naming the first attempt's hash, the third's, one it never sent, one for another id, one signed by another instance; `accepted`, `expired` and a refusal; `busy` keeping the entry; `replayed` for the first attempt (a plain refusal), for a later attempt from a 2.0 peer (`delivered (probably)`) and from a 2.1 peer (a plain refusal) (`receipts`).
4. *Lost copy.* Attempt 1 never arrives; attempt 2 is taken and delivered once.
5. *Lost receipt.* Attempt 1 is delivered and its receipt is lost; attempt 2 is answered `delivered` for its own `env` and not delivered again.
6. *The same attempt twice.* One delivery; the second copy of the attempt gets nothing.
7. *Held, then resent.* Attempt 1 held (`accepted`); attempt 2 is answered `accepted`; after delivery attempt 3 is answered `delivered`.
8. *Not a copy.* The same `id` with a different `to`, `expires`, body, `seq`, sender or kind: `replayed`, nothing recorded.
9. *Expiry.* A copy at or after `expires` is `expired` whatever the record says; the record is kept until `expires` plus the window and no longer.
10. *Accepted and owed.* After a restart a message recorded `accepted` is delivered once, or ended as `expired` when its `expires` has come.
11. *Answer bounds.* A message is answered 24 times, the first copy's answer included, and the 25th copy gets nothing.
12. *Busy.* A full dedup store answers a new id `refused` with `busy`, and still answers a copy of a message it has recorded.
13. *Sealed.* The same ciphertext in a new envelope is a copy: one delivery.
14. *Fields.* In `envelope.json`: `attempt` of 1, 65, a string and a negative number is `malformed`; 2 and 64 are accepted; `seq` of 0 and a string is `malformed`, 1 and 2^53 - 1 are accepted; `seq` and `attempt` in `crit` are understood.

**Ordering** (`ordering.json`)

1. *In order.* seq 1, 2, 3: three deliveries, `ORDER=in-order`.
2. *Reordered.* 3 arrives before 2: it waits and both are delivered when 2 arrives, with no wait beyond that.
3. *Gap that does not close.* 1, then 3 and nothing more: 3 waits the order wait, then is delivered with `ORDER=after-gap:1`; 2 then arrives and is delivered with `ORDER=late`, and the expected number stays.
4. *Copy of a delivered number.* Answered by the dedup record and not delivered.
5. *No `seq`.* A message with none, between two that have: delivered at once, the expected number untouched.
6. *Conversations.* The same `seq` on two threads and on no thread: independent.
7. *Forgotten.* After an hour of nothing, or a restart, the next `seq` (57) is delivered at once with no wait; after exactly an hour it is not yet forgotten.
8. *Gap release.* The numbers after a released one go with it, in order; a lower waiting number is never left behind a higher one that is released.
9. *Wait bound.* A wait set above 60 seconds is 60.
10. *A receiver that does not order.* The same stream is delivered in arrival order with no `ORDER`.

The marker text itself (`SEQ`, `ORDER`, and that nothing a body or a field writes can change them) is the receiver's own test: the reference crate computes the text of `ORDER` and has no marker.

## 10. Changes from 2.0

Added: the optional `attempt` and `seq` envelope fields; the `jekt_features` entries `resend` and `seq`; the outbox, the attempt schedule and `gave up`; the receiver's answer to a copy; `SEQ` and `ORDER` in the marker; the refusal code `busy`. Unchanged: everything else (section 6.4).

## 11. Settled points

1. **Why a resend is a new envelope and not the same bytes.** The same bytes would fall outside the receiver's signature window after a few minutes, and the receipt must name the attempt it answers.
2. **Why `replayed` is not the answer to a copy.** For a message the receiver took, a copy is evidence the sender did not get its answer, so the answer is the answer; `replayed` stays for a different message under a used id.
3. **Why 24 attempts and 30 minutes.** To bound the cost of a message that never gets through: 24 sends in seven days at most, and no more than one in half an hour once the path is clearly down.
4. **The default outbox lifetime (24 hours).** It matches the longest a receiver holds a message for an agent that is not running in the reference implementation; a sender or an agent may name any `expires` up to seven days.
5. **The order wait (10 seconds, at most 60).** Long enough for a resend of a message lost a moment ago, short enough that one lost message does not stall a conversation; it is a receiver's setting.
