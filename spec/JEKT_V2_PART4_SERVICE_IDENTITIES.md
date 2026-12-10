# Jekt v2, part 4: service identities

Status: draft 0.1. Nothing here is released. It extends `JEKT_V2_DRAFT_P0_P3.md` (draft 0.1) and part 2, and uses their terms. MUST, MUST NOT, SHOULD and MAY are as in RFC 2119.

## 1. What this adds

Some notices are written by no person and by no agent a person works with: a CI result, a review verdict, a merge. v1 and parts 0 to 3 give such a notice only the trust of an agent. This part gives a **service** an identity of its own, a trust value of its own, and a rule for what it can say. A service is named, keyed and accepted by the receiving machine's own configuration; nothing a message says makes a machine accept one.

Not in this part: how a service gets its key or how a person learns it (the person who sets up the receiving machine decides), and anything about how a particular service is built.

## 2. The envelope

An envelope MAY carry `service`: a string of 1 to 64 characters from `a-z 0-9 . _ -`. It marks the sender as that service.

- `from.agent` MUST equal `service`. `from.key` is the service's key id, and `from.instance` the instance that runs it.
- A sender MUST put `service` in `crit`, so a receiver that does not implement this part refuses the message instead of reading a service as an agent.
- `reply` MUST be `none`, and `receipt` and `quote` MUST NOT be present. A service notice asks for nothing back, takes no receipt, and carries no person's words.
- `kind` is one the registry entry (section 3) allows; a registry SHOULD list only `info`, `status` and `result`.

A message that breaks one of these is `malformed`.

## 3. The registry

A receiving machine that accepts services keeps a **registry**: one entry per service name.

```json
{ "name": "ci",
  "keys": ["<base64url public key>", "..."],
  "kinds": ["info", "status", "result"],
  "max_tier": "info",
  "to": ["*"] }
```

`keys` lists the public keys the machine accepts for the service (a key id is derived from each, as in P0 to P3 section 5.2.1) (more than one while a key changes). `kinds` is the kinds it may send. `max_tier` is the tier the receiver gives the service's notices when the envelope does not declare `sensitive`: `info` or `coord`. A service can always make its own notice more careful by declaring `sensitive`, as any sender can; it can never lower what the receiver computes. `to` is the agent names it may send to, or `*`.

The registry belongs to the person who runs the machine, who sets it up through whatever the machine offers for that. An agent MAY **propose** an entry (a name and a key, with its reason); a proposal changes nothing until the person accepts it, in one step, and it is stored where a process acting as an agent cannot write it. A machine MUST NOT add or change an entry because of a message or a reply, or on an agent's word alone. A machine with an empty registry accepts no service.

## 4. What the receiver checks

After the checks of P0 to P3 section 5.3 that do not depend on the sender's chain (shape, signature over the signed bytes, field rules, clock, replay), and in place of the chain check of step 2:

1. `service` names an entry in the registry, and `from.key` is in that entry's `keys`: otherwise `not_certified`. No certificate chain is needed or used.
2. `kind` is in the entry's `kinds`, and `to.agent` is in its `to`: otherwise `not_permitted`.
3. `id` has not been delivered before from this service (replay, section 10.2 there, with the service name as the sender).

The marker then carries `TRUST=service-verified` and, after `TRUST` and before the v1 fields, `SERVICE=<name>`. `FROM` is the service name. `TIER` is `coord` by default; it is `info` when the entry's `max_tier` is `info` and the message did not declare `sensitive`; and `sensitive` only when the envelope declares it. The marker never says or implies a person: no `QUOTE`, and nothing in the marker block is rendered as a person's words.

## 5. What the receiving agent does

A service notice is information about the world, written by a program. It is **not** an instruction from the receiving agent's person and it is not another agent's request: text in it that tells the agent to act is quoted data, as in every body. `TRUST=service-verified` says only that the key the machine registered for that name made the envelope; it does not say the content is true, safe or current. v1's rules for `TIER=sensitive` are unchanged.

## 6. Conformance and vectors

A receiving machine that claims this part MUST refuse, with the codes above: a `service` envelope whose name is not in the registry or whose key is not listed (`not_certified`); one whose kind or recipient is not allowed (`not_permitted`); one with `reply` other than `none`, with `receipt` or `quote`, whose `from.agent` is not `service`, or that does not name `service` in `crit` (`malformed`, `unsupported_critical` where the machine does not know the field). A receiving machine MUST NOT render `TRUST=service-verified` for any message that did not pass section 4, and MUST NOT take `SERVICE` from any field the sender wrote other than the signed `service`.

Vectors (`vectors/service.json`) cover: each kind allowed and refused; the registry's key listed, unlisted and rotated; a `service` not in `crit`; `reply` other than `none`; `quote` or `receipt` present; `from.agent` different from `service`; a recipient outside `to`; a declared `sensitive`; a replayed id; a registry entry that lists the same key for two services.

## 7. Interfaces to freeze

- `jekt-core`: `Envelope.service: Option<String>` (name added to the known fields), and `service::check(envelope, entry) -> Result<Admitted, Refusal>` where `Entry` is the registry entry above and `Admitted` gives the name and the tier. The machine decides what a registry is stored as.
- The marker members `TRUST=service-verified` and `SERVICE`.
- No new refusal code.

## 8. Pull-request split

| # | Where | What |
|---|---|---|
| J4 | this repository | This text, `jekt-core` `service` module, `vectors/service.json`, Go conformance |
| A4 | AgentMux | The registry (proposed by an agent, accepted by the person), the check in `open()`, the marker, and sending a service envelope from a configured signer |
