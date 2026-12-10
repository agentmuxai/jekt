# Jekt v2, part 5: sealed bodies on every store-and-forward hop

Status: draft 0.1. Nothing here is released. It extends `JEKT_V2_DRAFT_P0_P3.md` (draft 0.1) and part 2, and uses their terms. MUST, MUST NOT, SHOULD and MAY are as in RFC 2119.

## 1. What this adds

A message that does not go straight from the sending machine to the receiving one passes a **hop**: a relay, a machine that holds it for later, a shared folder, a mail carrier. The signature (P0 to P3 section 5) stops a hop from changing a message; it does not stop a hop from reading it. This part lets the sender **seal the body to the receiving install**, so a hop sees the routing fields and a ciphertext, and nothing else.

What stays readable to a hop: the envelope's routing and policy fields (`id`, `from`, `to`, `created`, `expires`, `kind`, `reply`, `priority`, `tier`, and the rest of section 5.1 of P0 to P3), and the size of the body to the padding bucket below. What is hidden: the body's text.

Not in this part: files (they are carried as the manifest of section 5.1 says), anything about a hop's own storage, and forward secrecy beyond what a fresh key per message gives (section 5).

## 2. The sealed form of `body`

`body` has a second form, `{ "sealed": { "alg": string, "to": string, "enc": string, "ct": string } }`:

- `alg` is exactly `hpke-x25519-chacha20poly1305-v1`: HPKE (RFC 9180) in base mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305.
- `to` is the id of the install the body is sealed to (P0 to P3 section 5.2.1), and equals `to.instance`, which MUST be present when `body` is sealed.
- `enc` is the unpadded base64url of the 32-byte encapsulated key; `ct` is the unpadded base64url of the ciphertext.

The envelope signature covers `body` as it is, ciphertext included, so a hop can neither change the ciphertext nor move it into another envelope without breaking the signature.

**The recipient key.** The key a body is sealed to is, in this order: the card's optional `seal_key` (an X25519 public key, the unpadded base64url of 32 bytes) when the install's identity card (part 2 section 2) has one; otherwise the X25519 public key that is the Montgomery form of the install's Ed25519 public key, whose private half is derived from the install's Ed25519 seed the standard way (RFC 8032 section 5.1.5, clamped, as used for X25519). An install that has no separate seal key creates and publishes nothing new. The card is the three members of part 2 and, **optionally**, a fourth, `seal_key`; the fingerprint is taken over the card as it is, so a card with a `seal_key` has its own fingerprint, and a card with no `seal_key` is exactly the card part 2 describes. A receiver MUST accept a card with or without it.

**What is sealed.** The plaintext is the UTF-8 JSON object `{ "text": string }` (the same object the plain form carries as `body`), followed by spaces to the next multiple of 256 bytes. The text is held to the bounds of a plain body's (no control character other than tab and line feed): a sender MUST NOT seal text outside them, and a receiver refuses an opened text outside them as `malformed`. HPKE `info` is the ASCII string `amx-jekt-v2-seal`. The additional authenticated data is the RFC 8785 canonical form of `{ "created": ..., "from_key": ..., "id": ..., "to_agent": ..., "to_instance": ... }` taken from the envelope, so the ciphertext opens only for the envelope it was made for.

## 3. What the sender does

A sender seals the body when the route has a hop it does not run and it knows the receiving install's key (from a pinned peer, or the card of that install). It MUST NOT seal to a key it has not pinned or been given by that install. A direct delivery between two installs that already authenticate each other MAY use either form.

**Sender policy `require_sealed`.** A machine has a policy, per route, that says whether a message that would cross a hop may go plain. With `require_sealed` on, a message that would cross a hop and cannot be sealed (the sender knows no key for the receiving install, or `to.instance` is not known) is **refused at the sender's machine** with a sentence the sending agent sees, and nothing is sent: it is never sent plain instead. With it off, such a message goes in the plain form. A machine whose existing route already seals v1 messages MUST turn the policy on for that route, so v2 is never weaker than v1 there. The standalone command offers it as a setting that defaults to on for any route with a carrier it does not run.

## 4. What the receiver does

After the checks of P0 to P3 section 5.3 (the signature is checked over the sealed form as received), in the place where the body is read:

1. `body` has the sealed form with a known `alg`: otherwise `unsupported_body`. A receiver that does not implement this part answers `unsupported_body` for any sealed body, as P0 to P3 section 5.1 requires.
2. `to` equals the receiver's own install id and `to.instance` agrees: otherwise `unknown_recipient`.
3. The body opens with the receiver's key and the additional data above, and the plaintext is the object of section 2 after removing trailing spaces: otherwise `malformed`.

The opened text is read as the body of the message. Everything after it (the marker, `TRUST`, quotes, receipts) is as for a plain body; nothing in the marker says whether the body was sealed. A receipt names the hash of the signed bytes, which are the sealed form.

A machine that holds a message for later keeps what the sender signed (the sealed form) and opens it when it delivers; it MUST NOT hold the opened text beside a verdict of its own that a later reader would trust.

## 5. Limits

A sealed body protects the text from a hop. It does not hide who sent a message, to whom, when, or how long it is within a 256-byte bucket. It does not protect the text from the receiving machine, from a compromised install key (the private half is derived from it, so a key that leaks opens every past body sealed to it), or from a hop that is also the receiving machine. A fresh HPKE key is made for each message, so one message's key does not open another; there is no ratchet. Rotating the install key rotates the seal key derived from it; an install with a separate `seal_key` rotates that on its own, which changes its card and so its fingerprint, and a peer must pin the new card. A body sealed to a key that has been rotated away no longer opens.

## 6. Vectors and interfaces to freeze

`vectors/seal.json` covers: a body sealed and opened; the padding bucket for lengths around 255, 256 and 257 bytes; a ciphertext, `enc`, `to` or the additional data changed (each refused); an envelope field changed after sealing (the signature fails first); a sealed body with an unknown `alg` (`unsupported_body`); a body sealed to another install (`unknown_recipient`); a plaintext that is not the object of section 2 (`malformed`).

The sender policy is tested in each implementation (it is a machine setting, not a vector): with `require_sealed` on and no key known, the message is refused before anything is sent and is not sent plain; with it off, it goes plain. A card with `seal_key`, and one without, are both parsed, and the key sealed to is the card's when it has one.

Interfaces: the `body.sealed` object and its members; the optional `seal_key` card member (which amends the "exactly the three members" sentence of part 2 section 2.3, in the J5 pull request); the `alg` string; the key derivation; the plaintext, padding, `info` and additional-data bytes; and in `jekt-core` `seal::seal(plaintext, envelope_fields, recipient_public) -> Sealed` and `seal::open(sealed, envelope_fields, recipient_seed) -> Result<String, Refusal>`. No new refusal code.

## 7. Pull-request split

| # | Where | What |
|---|---|---|
| J5 | this repository | This text, `jekt-core` `seal` module, `vectors/seal.json`, Go conformance |
| A5 | AgentMux | The relay route and the hold seal and open (replacing v1's own sealing for v2 messages), with `require_sealed` on for both and a refusal the sender sees; the check in `open()`; the standalone command's carrier and its `require_sealed` setting |
