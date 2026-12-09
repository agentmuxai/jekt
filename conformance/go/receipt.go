// Copyright 2026, AgentMux Corp.
// SPDX-License-Identifier: MIT

package jektgo

import (
	"crypto/ed25519"
	"crypto/sha256"
)

var receiptStates = map[string]bool{"accepted": true, "delivered": true, "refused": true, "expired": true}

// VerifyReceipt checks a receipt wire message (spec 7.4) the way a sender's
// machine does: the shape, the signature under the receiving instance's key,
// that `by` names that instance, and that the receipt answers the message the
// sender sent (sentID, sentHash). Errors carry malformed, signature_invalid or
// wrong_message.
func VerifyReceipt(wire []byte, pub ed25519.PublicKey, instanceID, sentID, sentHash string) error {
	w, err := ParseJSON(wire)
	if err != nil {
		return fail("malformed")
	}
	wo, ok := asObject(w)
	if !ok || !exactMembers(wo, "receipt", "sig") {
		return fail("malformed")
	}
	r, ok := asObject(wo.M["receipt"])
	if !ok || !exactMembers(r, "v", "msg", "env", "state", "reason", "at", "by") {
		return fail("malformed")
	}
	sg, ok := asObject(wo.M["sig"])
	if !ok || !exactMembers(sg, "alg", "key", "sig") {
		return fail("malformed")
	}
	if v, ok := integer(r, "v"); !ok || v != 2 {
		return fail("malformed")
	}
	msg, ok1 := str(r, "msg")
	env, ok2 := str(r, "env")
	state, ok3 := str(r, "state")
	by, ok4 := str(r, "by")
	at, ok5 := integer(r, "at")
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !receiptStates[state] {
		return fail("malformed")
	}
	// The bounds jekt-core holds a receipt to: a time from 1970, a 32-byte hash, an id of 8 to 64 characters.
	if h, err := b64.DecodeString(env); at < 0 || err != nil || len(h) != sha256.Size || len(msg) < 8 || len(msg) > 64 {
		return fail("malformed")
	}
	switch reason := r.M["reason"].(type) {
	case nil:
		if state == "refused" {
			return fail("malformed")
		}
	case string:
		if state != "refused" || !RefusalCodes[reason] {
			return fail("malformed")
		}
	default:
		return fail("malformed")
	}
	if alg, _ := str(sg, "alg"); alg != "ed25519" {
		return fail("malformed")
	}
	sigKey, ok1 := str(sg, "key")
	sigText, ok2 := str(sg, "sig")
	if !ok1 || !ok2 {
		return fail("malformed")
	}

	signed, err := SignedBytes(DomainReceipt, r)
	if err != nil {
		return fail("malformed")
	}
	sig, ok := decodeSig(sigText)
	if !ok || sigKey != KeyID(pub) || !ed25519.Verify(pub, signed, sig) {
		return fail("signature_invalid")
	}
	if by != instanceID {
		return fail("signature_invalid")
	}
	if msg != sentID || env != sentHash {
		return fail("wrong_message")
	}
	return nil
}

// SignReceipt signs a receipt given as JSON text and returns the signed bytes
// and the wire message {"receipt","sig"}.
func SignReceipt(receipt []byte, priv ed25519.PrivateKey) (signed []byte, wire Value, err error) {
	v, err := ParseJSON(receipt)
	if err != nil {
		return nil, nil, err
	}
	signed, err = SignedBytes(DomainReceipt, v)
	if err != nil {
		return nil, nil, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	wire = &Object{M: map[string]Value{
		"receipt": v,
		"sig": &Object{M: map[string]Value{
			"alg": "ed25519",
			"key": KeyID(pub),
			"sig": B64(ed25519.Sign(priv, signed)),
		}},
	}}
	return signed, wire, nil
}
