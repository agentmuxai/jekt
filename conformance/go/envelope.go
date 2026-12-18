// Copyright 2026, AgentMux Corp.
// SPDX-License-Identifier: MIT

package jektgo

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"unicode/utf8"
)

// Domain prefixes (spec 5.2, 7.4, 8.2): each is followed by one line feed.
const (
	DomainEnvelope = "amx-jekt-v2"
	DomainReceipt  = "amx-jekt-v2-receipt"
	DomainQuote    = "amx-jekt-v2-quote"
)

// MaxExpirySecs is the longest lifetime an envelope may ask for (spec 7.1).
const MaxExpirySecs = 7 * 24 * 3600

var b64 = base64.RawURLEncoding.Strict()

// B64 encodes bytes as unpadded base64url.
func B64(b []byte) string { return b64.EncodeToString(b) }

// KeyID is the unpadded base64url SHA-256 of a 32-byte public key.
func KeyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return B64(h[:])
}

// Params are the receiver's time rules: the clock-skew allowance and the
// signature window, both in seconds (spec 5.3 step 4).
type Params struct {
	Skew   int64
	Window int64
}

// SignedBytes returns domain + LF + canonical(v), the bytes a signature covers.
func SignedBytes(domain string, v Value) ([]byte, error) {
	c, err := Canonical(v)
	if err != nil {
		return nil, err
	}
	return append([]byte(domain+"\n"), c...), nil
}

// HashOf is the unpadded base64url SHA-256 of signed bytes (the receipt's `env`).
func HashOf(signed []byte) string {
	h := sha256.Sum256(signed)
	return B64(h[:])
}

var envelopeFields = []string{"v", "id", "from", "to", "created", "expires", "kind", "reply", "reply_by", "priority", "tier", "task", "thread", "in_reply_to", "receipt", "service", "body", "files", "quote", "attempt", "seq", "chain", "action", "crit"}

// Tiers are the values `tier` may take. The specification says only that a receiver
// takes `sensitive` from the sender; the rest are v1's.
var Tiers = map[string]bool{"info": true, "coord": true, "sensitive": true}

var (
	kinds      = map[string]bool{"work": true, "info": true, "question": true, "result": true, "status": true}
	replies    = map[string]bool{"none": true, "optional": true, "required": true}
	priorities = map[string]bool{"normal": true, "urgent": true}
)

// RefusalCodes are the codes of spec section 9.
var RefusalCodes = map[string]bool{
	"malformed": true, "unsupported_version": true, "signature_invalid": true, "not_certified": true,
	"unsupported_critical": true, "too_old": true, "expired": true, "replayed": true,
	"unknown_recipient": true, "not_permitted": true, "unsupported_body": true, "busy": true,
	"chain_required": true, "chain_stale": true, "chain_invalid": true, "chain_too_long": true,
}

func asObject(v Value) (*Object, bool) {
	o, ok := v.(*Object)
	return o, ok
}

func str(o *Object, name string) (string, bool) {
	s, ok := o.M[name].(string)
	return s, ok
}

func integer(o *Object, name string) (int64, bool) {
	n, ok := o.M[name].(int64)
	return n, ok
}

func exactMembers(o *Object, names ...string) bool {
	if len(o.M) != len(names) {
		return false
	}
	for _, n := range names {
		if _, ok := o.M[n]; !ok {
			return false
		}
	}
	return true
}

func validID(s string) bool {
	if len(s) < 8 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// noControl reports whether s has no control character other than tab and newline.
func noControl(s string) bool {
	for _, r := range s {
		if r < 0x20 && r != '\t' && r != '\n' {
			return false
		}
	}
	return true
}

func decodeSig(s string) ([]byte, bool) {
	b, err := b64.DecodeString(s)
	if err != nil || len(b) != ed25519.SignatureSize {
		return nil, false
	}
	return b, true
}

// VerifyEnvelope checks a wire message (the JSON text of {"envelope","sig"}, and
// optionally "cert") as a receiver does in spec 5.3, with pub the key the receiver
// holds for the sender, and reports the first refusal in the order of the specification's
// "Which reason is reported": (a) the wire shape, the version and the signature
// object, (b) the key and the signature, (c) the body form, (d) the field rules,
// (e) the clock. It returns the hash of the signed bytes, or an error carrying a
// refusal code. It does not check certification chains, the recipient, or replay:
// those need receiver state the vectors do not carry.
func VerifyEnvelope(wire []byte, pub ed25519.PublicKey, now int64, p Params) (string, error) {
	// (a) the wire object, the version, the signature object.
	w, err := ParseWire(wire)
	if err != nil {
		return "", fail("malformed")
	}
	wo, ok := asObject(w)
	if !ok {
		return "", fail("malformed")
	}
	members := 2
	if cert, has := wo.M["cert"]; has {
		// The certificate is not covered by the signature and is checked by the caller.
		if _, ok := asObject(cert); !ok {
			return "", fail("malformed")
		}
		members = 3
	}
	if len(wo.M) != members {
		return "", fail("malformed")
	}
	for _, name := range []string{"envelope", "sig"} {
		if _, has := wo.M[name]; !has {
			return "", fail("malformed")
		}
	}
	env, ok := asObject(wo.M["envelope"])
	if !ok {
		return "", fail("malformed")
	}
	v, ok := integer(env, "v")
	if !ok {
		return "", fail("malformed")
	}
	if v != 2 {
		return "", fail("unsupported_version")
	}
	sg, ok := asObject(wo.M["sig"])
	if !ok {
		return "", fail("malformed")
	}
	if !exactMembers(sg, "alg", "key", "sig") {
		return "", fail("malformed")
	}
	alg, ok1 := str(sg, "alg")
	sigKey, ok2 := str(sg, "key")
	sigText, ok3 := str(sg, "sig")
	if !ok1 || !ok2 || !ok3 || alg != "ed25519" {
		return "", fail("malformed")
	}

	// (b) the key and the signature, on the JSON as received, before any field is read as a type.
	from, ok := asObject(env.M["from"])
	if !ok {
		return "", fail("malformed")
	}
	fromKey, ok := str(from, "key")
	if !ok {
		return "", fail("malformed")
	}
	if sigKey != fromKey || sigKey != KeyID(pub) {
		return "", fail("signature_invalid")
	}
	signed, err := SignedBytes(DomainEnvelope, env)
	if err != nil {
		return "", fail("malformed")
	}
	sig, ok := decodeSig(sigText)
	if !ok || !ed25519.Verify(pub, signed, sig) {
		return "", fail("signature_invalid")
	}

	// (c) the body form.
	if err := checkBodyForm(env); err != nil {
		return "", err
	}

	// (d) the field rules.
	if err := checkShape(env); err != nil {
		return "", err
	}
	if err := checkValues(env); err != nil {
		return "", err
	}

	// (e) the clock.
	created, _ := integer(env, "created")
	if created > now+p.Skew || created < now-p.Window {
		return "", fail("too_old")
	}
	if exp, has := integer(env, "expires"); has && exp <= now {
		return "", fail("expired")
	}
	return HashOf(signed), nil
}

// checkBodyForm refuses a body that is not exactly {"text": <string>} or {"sealed": <object>} with an `alg` this
// implementation knows (spec 5.1 and part 5, section 4: a receiver that does not know a body form refuses it).
func checkBodyForm(env *Object) error {
	body, ok := asObject(env.M["body"])
	if !ok {
		return fail("malformed")
	}
	if len(body.M) == 1 {
		if _, ok := str(body, "text"); ok {
			return nil
		}
		if s, ok := sealedOf(body); ok && s.Alg == SealAlg {
			return nil
		}
	}
	return fail("unsupported_body")
}

// sealedOf reads `body.sealed`: exactly the four string members of part 5, section 2.
func sealedOf(body *Object) (Sealed, bool) {
	o, ok := asObject(body.M["sealed"])
	if !ok || !exactMembers(o, "alg", "to", "enc", "ct") {
		return Sealed{}, false
	}
	alg, ok1 := str(o, "alg")
	to, ok2 := str(o, "to")
	enc, ok3 := str(o, "enc")
	ct, ok4 := str(o, "ct")
	return Sealed{Alg: alg, To: to, Enc: enc, Ct: ct}, ok1 && ok2 && ok3 && ok4
}

// OpenBody is the text of the body of an envelope that VerifyEnvelope has accepted: as it is, or opened with the X25519
// secret of the receiving install (part 5, section 4), bound to the envelope's own fields. The caller has checked that
// to.instance is its own install.
func OpenBody(envelope Value, secret []byte) (string, error) {
	env, ok := asObject(envelope)
	if !ok {
		return "", fail("malformed")
	}
	if err := checkBodyForm(env); err != nil {
		return "", err
	}
	body, _ := asObject(env.M["body"])
	if text, ok := str(body, "text"); ok {
		return text, nil
	}
	sealed, _ := sealedOf(body)
	from, ok1 := asObject(env.M["from"])
	to, ok2 := asObject(env.M["to"])
	if !ok1 || !ok2 {
		return "", fail("malformed")
	}
	id, ok1 := str(env, "id")
	created, ok2 := integer(env, "created")
	fromKey, ok3 := str(from, "key")
	toAgent, ok4 := str(to, "agent")
	toInstance, ok5 := str(to, "instance")
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
		return "", fail("malformed")
	}
	return OpenSealed(sealed, SealBinding{Created: created, FromKey: fromKey, ID: id, ToAgent: toAgent, ToInstance: toInstance}, secret)
}

// checkShape checks that the fields the specification types are present with the right types.
func checkShape(env *Object) error {
	id, ok := str(env, "id")
	if !ok || !validID(id) {
		return fail("malformed")
	}
	for _, name := range []string{"from", "to"} {
		o, ok := asObject(env.M[name])
		if !ok {
			return fail("malformed")
		}
		if _, ok := str(o, "agent"); !ok {
			return fail("malformed")
		}
		if name == "from" {
			if _, ok := str(o, "key"); !ok {
				return fail("malformed")
			}
			if _, ok := str(o, "instance"); !ok {
				return fail("malformed")
			}
		} else if inst, has := o.M["instance"]; has {
			if _, ok := inst.(string); !ok {
				return fail("malformed")
			}
		}
	}
	if _, ok := integer(env, "created"); !ok {
		return fail("malformed")
	}
	for _, name := range []string{"expires", "reply_by", "attempt", "seq"} {
		if x, has := env.M[name]; has {
			if _, ok := x.(int64); !ok {
				return fail("malformed")
			}
		}
	}
	for _, name := range []string{"kind", "reply", "priority", "tier"} {
		if _, ok := str(env, name); !ok {
			return fail("malformed")
		}
	}
	for _, name := range []string{"task", "thread", "in_reply_to"} {
		if x, has := env.M[name]; has {
			if _, ok := x.(string); !ok {
				return fail("malformed")
			}
		}
	}
	if x, has := env.M["receipt"]; has {
		if _, ok := x.(bool); !ok {
			return fail("malformed")
		}
	}
	if x, has := env.M["service"]; has {
		if _, ok := x.(string); !ok {
			return fail("malformed")
		}
	}
	if _, ok := asObject(env.M["body"]); !ok {
		return fail("malformed")
	}
	if x, has := env.M["files"]; has {
		list, ok := x.([]Value)
		if !ok {
			return fail("malformed")
		}
		for _, e := range list {
			f, ok := asObject(e)
			if !ok {
				return fail("malformed")
			}
			_, nameOK := str(f, "name")
			_, shaOK := str(f, "sha256")
			size, sizeOK := integer(f, "size")
			if !nameOK || !shaOK || !sizeOK || size < 0 {
				return fail("malformed")
			}
		}
	}
	if x, has := env.M["quote"]; has {
		if _, ok := asObject(x); !ok {
			return fail("malformed")
		}
	}
	if x, has := env.M["crit"]; has {
		list, ok := x.([]Value)
		if !ok {
			return fail("malformed")
		}
		for _, e := range list {
			if _, ok := e.(string); !ok {
				return fail("malformed")
			}
		}
	}
	return nil
}

func checkValues(env *Object) error {
	kind, _ := str(env, "kind")
	reply, _ := str(env, "reply")
	prio, _ := str(env, "priority")
	tier, _ := str(env, "tier")
	if !kinds[kind] || !replies[reply] || !priorities[prio] || !Tiers[tier] {
		return fail("malformed")
	}
	for _, name := range []string{"thread", "in_reply_to"} {
		if linked, has := str(env, name); has && !validID(linked) {
			return fail("malformed")
		}
	}
	from, _ := asObject(env.M["from"])
	to, _ := asObject(env.M["to"])
	fromAgent, _ := str(from, "agent")
	toAgent, _ := str(to, "agent")
	if !validName(fromAgent) || !validName(toAgent) {
		return fail("malformed")
	}
	fromKey, _ := str(from, "key")
	if k, err := b64.DecodeString(fromKey); err != nil || len(k) != sha256.Size {
		return fail("malformed")
	}
	fromInstance, _ := str(from, "instance")
	if !validInstanceID(fromInstance) {
		return fail("malformed")
	}
	if toInstance, has := str(to, "instance"); has && !validInstanceID(toInstance) {
		return fail("malformed")
	}
	created, _ := integer(env, "created")
	if created < 0 {
		return fail("malformed")
	}
	if exp, has := integer(env, "expires"); has && (exp > created+MaxExpirySecs || exp <= created) {
		return fail("malformed")
	}
	if rb, has := integer(env, "reply_by"); has && (reply != "required" || rb <= created) {
		return fail("malformed")
	}
	// The 2.1 fields: `attempt` is 2 to 64 (a resend), `seq` is 1 or more.
	if a, has := integer(env, "attempt"); has && (a < 2 || a > 64) {
		return fail("malformed")
	}
	if n, has := integer(env, "seq"); has && n < 1 {
		return fail("malformed")
	}
	// The 2.2 field `action` is one of the four of that part's section 6.1.
	if v, has := env.M["action"]; has {
		if a, isString := v.(string); !isString || !(a == "release" || a == "deploy" || a == "spend" || a == "delete_secret") {
			return fail("malformed")
		}
	}
	if task, has := str(env, "task"); has && (task == "" || utf8.RuneCountInString(task) > 64 || hasControl(task)) {
		return fail("malformed")
	}
	body, _ := asObject(env.M["body"])
	if text, _ := str(body, "text"); !noControl(text) {
		return fail("malformed")
	}
	// A sealed body is sealed to the install the envelope names (part 5, section 2).
	if sealed, ok := sealedOf(body); ok {
		if named, has := str(to, "instance"); !has || named != sealed.To {
			return fail("malformed")
		}
	}
	if files, has := env.M["files"].([]Value); has {
		for _, e := range files {
			f, _ := asObject(e)
			name, _ := str(f, "name")
			sha, _ := str(f, "sha256")
			if n := utf8.RuneCountInString(name); n < 1 || n > 255 || hasControl(name) {
				return fail("malformed")
			}
			if n := utf8.RuneCountInString(sha); n < 1 || n > 128 || hasControl(sha) {
				return fail("malformed")
			}
		}
	}
	if err := checkServiceFields(env); err != nil {
		return err
	}
	// A name in crit this implementation does not implement is reported last, after every other field rule.
	if list, has := env.M["crit"].([]Value); has {
		for _, e := range list {
			if !understood(e.(string)) {
				return fail("unsupported_critical")
			}
		}
	}
	return nil
}

// hasControl reports a control character or DEL anywhere in s (tab and newline included).
func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// validName is an agent name as the envelope carries it: 1 to 128 characters, no control character.
func validName(s string) bool {
	n := utf8.RuneCountInString(s)
	return n >= 1 && n <= 128 && !hasControl(s)
}

// validInstanceID is an install id: 26 characters of lower-case base32.
func validInstanceID(s string) bool {
	if len(s) != 26 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z') && !(c >= '2' && c <= '7') {
			return false
		}
	}
	return true
}

// understood says whether this implementation implements the envelope field
// named in `crit`: every field of the table in spec 5.1.
func understood(name string) bool {
	for _, f := range envelopeFields {
		if f == name {
			return true
		}
	}
	return false
}

// SignEnvelope signs the envelope given as JSON text and returns the signed
// bytes, their hash and the wire message {"envelope","sig"} (spec 5.2).
func SignEnvelope(envelope []byte, priv ed25519.PrivateKey) (signed []byte, hash string, wire Value, err error) {
	v, err := ParseJSON(envelope)
	if err != nil {
		return nil, "", nil, err
	}
	signed, err = SignedBytes(DomainEnvelope, v)
	if err != nil {
		return nil, "", nil, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	sig := ed25519.Sign(priv, signed)
	wire = &Object{M: map[string]Value{
		"envelope": v,
		"sig": &Object{M: map[string]Value{
			"alg": "ed25519",
			"key": KeyID(pub),
			"sig": B64(sig),
		}},
	}}
	return signed, HashOf(signed), wire, nil
}

// SeedKey makes the vectors' test key: a 32-byte seed of one repeated byte.
func SeedKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed([]byte(strings.Repeat(string([]byte{b}), 32)))
}
