// Copyright 2026, AgentMux Corp.
// SPDX-License-Identifier: MIT

package jektgo

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha512"
	"encoding/json"
	"math/big"
)

// SealAlg is the only `alg` of a sealed body (part 5, section 2): HPKE (RFC 9180) in base mode with
// DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305.
const SealAlg = "hpke-x25519-chacha20poly1305-v1"

// SealBucket is the multiple of bytes the sealed plaintext is padded to with spaces.
const SealBucket = 256

// sealInfo is the HPKE `info` of a sealed body.
var sealInfo = []byte("amx-jekt-v2-seal")

// Sealed is the object `body.sealed` holds.
type Sealed struct {
	Alg, To, Enc, Ct string
}

// SealBinding is the part of an envelope a sealed body is bound to: it is the additional authenticated data, in canonical form.
type SealBinding struct {
	Created    int64
	FromKey    string
	ID         string
	ToAgent    string
	ToInstance string
}

// aad returns the RFC 8785 canonical form of the five envelope fields.
func (b SealBinding) aad() ([]byte, error) {
	raw, err := json.Marshal(map[string]any{
		"created":     b.Created,
		"from_key":    b.FromKey,
		"id":          b.ID,
		"to_agent":    b.ToAgent,
		"to_instance": b.ToInstance,
	})
	if err != nil {
		return nil, err
	}
	return CanonicalJSON(raw)
}

// SealSecretFromSeed is the X25519 secret of an install whose Ed25519 seed is seed: the first 32 bytes of the SHA-512 of the
// seed, clamped (RFC 8032, section 5.1.5), as X25519 uses it (part 5, section 2).
func SealSecretFromSeed(seed []byte) []byte {
	h := sha512.Sum512(seed)
	secret := h[:32:32]
	secret[0] &= 248
	secret[31] &= 127
	secret[31] |= 64
	return secret
}

var curve25519Prime = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))

// SealKeyOfInstance is the X25519 public key a body is sealed to when the install's card has no seal_key: the Montgomery form
// of its Ed25519 public key, u = (1 + y) / (1 - y) mod 2^255 - 19. It is nil for a key that is not a valid point's encoding.
func SealKeyOfInstance(pub ed25519.PublicKey) []byte {
	if len(pub) != ed25519.PublicKeySize {
		return nil
	}
	enc := make([]byte, len(pub))
	copy(enc, pub)
	enc[31] &= 0x7f // the top bit is the sign of x
	for i, j := 0, len(enc)-1; i < j; i, j = i+1, j-1 {
		enc[i], enc[j] = enc[j], enc[i]
	}
	y := new(big.Int).SetBytes(enc)
	num := new(big.Int).Add(big.NewInt(1), y)
	den := new(big.Int).Sub(big.NewInt(1), y)
	den.Mod(den, curve25519Prime)
	if den.Sign() == 0 {
		return nil
	}
	u := num.Mul(num, den.ModInverse(den, curve25519Prime))
	u.Mod(u, curve25519Prime)
	be := u.FillBytes(make([]byte, 32))
	for i, j := 0, 31; i < j; i, j = i+1, j-1 {
		be[i], be[j] = be[j], be[i]
	}
	return be
}

// OpenSealed opens a sealed body with the X25519 secret of the install it is sealed to (part 5, section 4) and returns its
// text. The refusals are `unsupported_body` (an alg this part does not define), `unknown_recipient` (the body is for another
// install than the envelope's to.instance) and `malformed` (it does not open, or its plaintext is not the object of section 2).
func OpenSealed(s Sealed, b SealBinding, secret []byte) (string, error) {
	if s.Alg != SealAlg {
		return "", fail("unsupported_body")
	}
	if s.To != b.ToInstance {
		return "", fail("unknown_recipient")
	}
	enc, err := b64.DecodeString(s.Enc)
	if err != nil {
		return "", fail("malformed")
	}
	ct, err := b64.DecodeString(s.Ct)
	if err != nil {
		return "", fail("malformed")
	}
	aad, err := b.aad()
	if err != nil {
		return "", fail("malformed")
	}
	priv, err := ecdh.X25519().NewPrivateKey(secret)
	if err != nil {
		return "", fail("malformed")
	}
	key, err := hpke.NewDHKEMPrivateKey(priv)
	if err != nil {
		return "", fail("malformed")
	}
	recipient, err := hpke.NewRecipient(enc, key, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), sealInfo)
	if err != nil {
		return "", fail("malformed")
	}
	plain, err := recipient.Open(aad, ct)
	if err != nil {
		return "", fail("malformed")
	}
	v, err := ParseJSON(bytes.TrimRight(plain, " "))
	if err != nil {
		return "", fail("malformed")
	}
	obj, ok := asObject(v)
	if !ok || !exactMembers(obj, "text") {
		return "", fail("malformed")
	}
	text, ok := str(obj, "text")
	if !ok || !noControl(text) {
		return "", fail("malformed")
	}
	return text, nil
}
