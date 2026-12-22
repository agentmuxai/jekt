// Copyright 2026, AgentMux Corp.
// SPDX-License-Identifier: MIT

package jektgo

import (
	"crypto/ed25519"
	"crypto/sha256"
)

// FreshSecs is how old a quote may be and still be `person-attested` (spec 8.4).
const FreshSecs = 24 * 3600

// MaxQuoteTextBytes is the longest text a quote may carry.
const MaxQuoteTextBytes = 16 * 1024

// Quote statuses (spec 8.4).
const (
	QuoteAttested = "person-attested"
	QuoteStale    = "person-attested-stale"
	QuoteUnattest = "unattested"
	QuoteInvalid  = "invalid"
)

var quoteMembers = []string{"type", "person", "agent", "at", "text", "text_sha256", "nonce", "msg", "to", "key", "sig"}

// sameAgent says whether two agent ids name one agent: they are compared
// ignoring ASCII case (v1, "Agent id"), and no other folding.
func sameAgent(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

// CheckQuote computes the status of an attested quote (spec 8.4). pub is the
// key of the sending instance where the receiver has a tie between that
// instance and the quoted person, nil where it has none. msgID and toAgent are
// the id of the envelope that carries the quote and the agent it is for.
func CheckQuote(quote []byte, pub ed25519.PublicKey, msgID, toAgent string, now, skew int64) string {
	v, err := ParseJSON(quote)
	if err != nil {
		return QuoteInvalid
	}
	q, ok := asObject(v)
	if !ok || !exactMembers(q, quoteMembers...) {
		return QuoteInvalid
	}
	typ, ok1 := str(q, "type")
	_, ok2 := str(q, "person")
	_, ok3 := str(q, "agent")
	at, ok4 := integer(q, "at")
	text, ok5 := str(q, "text")
	hash, ok6 := str(q, "text_sha256")
	nonce, ok7 := str(q, "nonce")
	msg, ok8 := str(q, "msg")
	to, ok9 := str(q, "to")
	key, ok10 := str(q, "key")
	sigText, ok11 := str(q, "sig")
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7 && ok8 && ok9 && ok10 && ok11) {
		return QuoteInvalid
	}
	if typ != "person_message" || !noControl(text) || text == "" || len(text) > MaxQuoteTextBytes || at < 0 {
		return QuoteInvalid
	}
	for _, field := range []string{"person", "agent", "msg", "to"} {
		if v, _ := str(q, field); !validName(v) {
			return QuoteInvalid
		}
	}
	if n, err := b64.DecodeString(nonce); err != nil || len(n) != 16 {
		return QuoteInvalid
	}
	h := sha256.Sum256([]byte(text))
	if hash != B64(h[:]) || msg != msgID || !sameAgent(to, toAgent) || at > now+skew {
		return QuoteInvalid
	}

	if pub == nil {
		return QuoteUnattest
	}
	if key != KeyID(pub) {
		return QuoteInvalid
	}
	body := &Object{M: map[string]Value{}}
	for k, val := range q.M {
		if k != "sig" {
			body.M[k] = val
		}
	}
	signed, err := SignedBytes(DomainQuote, body)
	if err != nil {
		return QuoteInvalid
	}
	sig, ok := decodeSig(sigText)
	if !ok || !ed25519.Verify(pub, signed, sig) {
		return QuoteInvalid
	}
	if now-at > FreshSecs {
		return QuoteStale
	}
	return QuoteAttested
}

// QuoteSource is what the sender's machine knows when it builds a quote (spec 8.3).
type QuoteSource struct {
	Person, Agent, Text, Msg, To string
	At                           int64
	Nonce                        [16]byte
}

// SignQuote builds and signs a quote under the sending instance's key and
// returns the signed bytes and the quote object.
func SignQuote(s QuoteSource, priv ed25519.PrivateKey) (signed []byte, quote Value, err error) {
	pub := priv.Public().(ed25519.PublicKey)
	h := sha256.Sum256([]byte(s.Text))
	body := &Object{M: map[string]Value{
		"type":        "person_message",
		"person":      s.Person,
		"agent":       s.Agent,
		"at":          s.At,
		"text":        s.Text,
		"text_sha256": B64(h[:]),
		"nonce":       B64(s.Nonce[:]),
		"msg":         s.Msg,
		"to":          s.To,
		"key":         KeyID(pub),
	}}
	signed, err = SignedBytes(DomainQuote, body)
	if err != nil {
		return nil, nil, err
	}
	body.M["sig"] = B64(ed25519.Sign(priv, signed))
	return signed, body, nil
}
