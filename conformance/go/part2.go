// Copyright 2026, AgentMux Corp.
// SPDX-License-Identifier: MIT

package jektgo

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"strings"
	"unicode/utf8"
)

// Part 2 of the specification (spec/JEKT_V2_PART2_CARRIAGE_MAILBOX_TMUX.md): carriage, the
// identity card and its fingerprint, the certificate, the notice line and its MAC, and
// what `jekt verify` answers. Where the spec text is silent the vectors (and, for them,
// the jekt-mailbox crate) fix the rule: see vectors/*.json and the README.

// CertDomain is the domain of a certificate signature.
const CertDomain = "amx-jekt-v2-cert"

// CarriagePrefix starts the text a text-only transport carries a v2 message as.
const CarriagePrefix = "amx-jekt-v2:"

// ------------------------------------------------------------------------ identity card

// InstanceID is the id of an install key: the first 16 bytes of its SHA-256, in lower-case base32 with no padding.
func InstanceID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(h[:16]))
}

// Fingerprint is the first 25 characters of the lower-case base32 of the SHA-256 of the card's canonical JSON, in five groups of five.
func Fingerprint(card Value) (string, error) {
	c, err := Canonical(card)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(c)
	text := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(h[:]))[:25]
	groups := make([]string, 0, 5)
	for i := 0; i < 25; i += 5 {
		groups = append(groups, text[i:i+5])
	}
	return strings.Join(groups, "-"), nil
}

// SameFingerprint compares two typed fingerprints without dashes and without regard to case.
func SameFingerprint(a, b string) bool {
	norm := func(s string) string { return strings.ToLower(strings.ReplaceAll(s, "-", "")) }
	return norm(a) == norm(b)
}

func validAgentName(s string) bool {
	if len(s) < 1 || len(s) > 64 || s[0] == '.' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// ParseCard reads an identity card: name, instance and key, the key 32 bytes, the instance the id of the key, and
// optionally seal_key (part 5, section 2). Any other member is refused.
func ParseCard(text []byte) bool {
	_, ok := CardSealKey(text)
	return ok
}

// CardSealKey reads an identity card and returns the X25519 public key a body for that install is sealed to: the card's
// seal_key when it has one (the unpadded base64url of 32 bytes), else the key derived from the install's Ed25519 key.
func CardSealKey(text []byte) ([]byte, bool) {
	v, err := ParseJSON(text)
	if err != nil {
		return nil, false
	}
	o, ok := asObject(v)
	if !ok {
		return nil, false
	}
	var sealKey []byte
	if x, has := o.M["seal_key"]; has {
		s, ok := x.(string)
		if !ok || !exactMembers(o, "name", "instance", "key", "seal_key") {
			return nil, false
		}
		if sealKey, err = b64.DecodeString(s); err != nil || len(sealKey) != 32 {
			return nil, false
		}
	} else if !exactMembers(o, "name", "instance", "key") {
		return nil, false
	}
	name, ok1 := str(o, "name")
	instance, ok2 := str(o, "instance")
	key, ok3 := str(o, "key")
	if !ok1 || !ok2 || !ok3 {
		return nil, false
	}
	pub, err := b64.DecodeString(key)
	if err != nil || len(pub) != ed25519.PublicKeySize || !validAgentName(name) || InstanceID(pub) != instance {
		return nil, false
	}
	if sealKey == nil {
		sealKey = SealKeyOfInstance(pub)
	}
	return sealKey, sealKey != nil
}

// ------------------------------------------------------------------------ certificate

// CheckCert checks a certificate received as JSON: exactly six members, made by the install whose key is pub (its
// `instance` the id of that key), for `agent` and for the key whose id is agentKeyID, with a `public` that is a 32-byte
// key whose id is `key`, and a signature over the five other members under the cert domain.
func CheckCert(cert Value, pub ed25519.PublicKey, agent, agentKeyID string) bool {
	o, ok := asObject(cert)
	if !ok || !exactMembers(o, "instance", "agent", "key", "public", "issued", "sig") {
		return false
	}
	instance, ok1 := str(o, "instance")
	certAgent, ok2 := str(o, "agent")
	key, ok3 := str(o, "key")
	public, ok4 := str(o, "public")
	sigText, ok5 := str(o, "sig")
	_, ok6 := integer(o, "issued")
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6) {
		return false
	}
	if instance != InstanceID(pub) || certAgent != agent || key != agentKeyID {
		return false
	}
	pk, err := b64.DecodeString(public)
	if err != nil || len(pk) != ed25519.PublicKeySize || KeyID(pk) != key {
		return false
	}
	sig, ok := decodeSig(sigText)
	if !ok {
		return false
	}
	body := &Object{M: map[string]Value{}}
	for k, v := range o.M {
		if k != "sig" {
			body.M[k] = v
		}
	}
	signed, err := SignedBytes(CertDomain, body)
	return err == nil && ed25519.Verify(pub, signed, sig)
}

// MakeCert makes the certificate the install with key priv gives agent, whose own public key is agentPub.
func MakeCert(priv ed25519.PrivateKey, agent string, agentPub ed25519.PublicKey, issued int64) (signed []byte, cert Value, err error) {
	pub := priv.Public().(ed25519.PublicKey)
	body := &Object{M: map[string]Value{
		"instance": InstanceID(pub),
		"agent":    agent,
		"key":      KeyID(agentPub),
		"public":   B64(agentPub),
		"issued":   issued,
	}}
	signed, err = SignedBytes(CertDomain, body)
	if err != nil {
		return nil, nil, err
	}
	body.M["sig"] = B64(ed25519.Sign(priv, signed))
	return signed, body, nil
}

// ------------------------------------------------------------------------ notice line

const (
	NoticeLabel      = "[JEKT-NOTICE"
	UnverifiedLabel  = "[JEKT-UNVERIFIED-TRANSPORT"
	MaxNoticeChars   = 200
	noticeIDMax      = 64
	noticeNameMax    = 48
	noticeInstMax    = 8
	noticeKindMax    = 12
	noticeMACBytes   = 16
	noticeMACKeyLen  = 32
	noticeMemberMAC  = " mac="
	noticeUnverified = "[JEKT-UNVERIFIED id="
)

// noticeField cuts text to limit characters and turns every character but A-Z a-z 0-9 . _ - into ?.
func noticeField(text string, limit int) string {
	var b strings.Builder
	n := 0
	for _, r := range text {
		if n == limit {
			break
		}
		n++
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('?')
		}
	}
	return b.String()
}

// NoticeText is the text of a notice before its ` mac=` member.
func NoticeText(label, id, name, instance, kind string) string {
	return label + " id=" + noticeField(id, noticeIDMax) + " from=" + noticeField(name, noticeNameMax) + "@" +
		noticeField(instance, noticeInstMax) + " kind=" + noticeField(kind, noticeKindMax)
}

// NoticeMAC is the first 16 bytes of HMAC-SHA256 of text under the notice key, as unpadded base64url.
func NoticeMAC(key []byte, text string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(text))
	return B64(m.Sum(nil)[:noticeMACBytes])
}

// NoticeLine is a whole line: the text, ` mac=`, the MAC, `]`.
func NoticeLine(key []byte, label, id, name, instance, kind string) string {
	text := NoticeText(label, id, name, instance, kind)
	return text + noticeMemberMAC + NoticeMAC(key, text) + "]"
}

// Notice is a line taken apart. Text is everything before ` mac=`: what the MAC covers.
type Notice struct {
	ID, From, Kind, Text string
	MAC                  []byte
}

func plainField(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') && c != '.' && c != '_' && c != '-' && c != '?' {
			return false
		}
	}
	return true
}

// ParseNotice reads line as a notice, strictly: the exact form
// `[JEKT-NOTICE id=<id> from=<name>@<id8> kind=<kind> mac=<b64url>]`, ASCII only, at most 200 characters, nothing around it.
func ParseNotice(line string) (Notice, bool) {
	var none Notice
	if utf8.RuneCountInString(line) > MaxNoticeChars {
		return none, false
	}
	for i := 0; i < len(line); i++ {
		if line[i] >= 0x80 {
			return none, false
		}
	}
	rest, ok := strings.CutPrefix(line, NoticeLabel)
	if !ok {
		return none, false
	}
	inner, ok := strings.CutSuffix(rest, "]")
	if !ok {
		return none, false
	}
	at := strings.LastIndex(inner, noticeMemberMAC)
	if at < 0 {
		return none, false
	}
	head, macText := inner[:at], inner[at+len(noticeMemberMAC):]
	head, ok = strings.CutPrefix(head, " ")
	if !ok {
		return none, false
	}
	parts := strings.Split(head, " ")
	if len(parts) != 3 {
		return none, false
	}
	id, ok1 := strings.CutPrefix(parts[0], "id=")
	from, ok2 := strings.CutPrefix(parts[1], "from=")
	kind, ok3 := strings.CutPrefix(parts[2], "kind=")
	if !ok1 || !ok2 || !ok3 {
		return none, false
	}
	name, id8, ok := strings.Cut(from, "@")
	if !ok || !plainField(id) || !plainField(name) || !plainField(id8) || !plainField(kind) {
		return none, false
	}
	mac, err := b64.DecodeString(macText)
	if err != nil || len(mac) != noticeMACBytes {
		return none, false
	}
	return Notice{ID: id, From: from, Kind: kind, MAC: mac, Text: NoticeLabel + " " + head}, true
}

// SameMAC compares two MACs without stopping at the first difference.
func SameMAC(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }

// ------------------------------------------------------------------------ jekt verify

// InboxMessage is what the verifier knows of a message in the inbox: what its own notice line is made from.
type InboxMessage struct{ ID, Name, Instance, Kind string }

// Answer is what `jekt verify` writes.
type Answer struct {
	Verdict      string
	Notices      []NoticeStatus
	Rewritten    string
	ContextEmpty bool // no notice is verified; otherwise context holds the marker of each verified notice, once
}

// NoticeStatus is the status of one notice line: verified, forged, unknown, replayed or duplicate.
type NoticeStatus struct{ ID, Status string }

// Verifier answers `jekt verify` over an inbox and a record of which prompt each notice was shown in.
type Verifier struct {
	Key   []byte
	Inbox []InboxMessage
	shown map[string]string
}

// NewVerifier starts a verifier with nothing shown yet.
func NewVerifier(key []byte, inbox []InboxMessage) *Verifier {
	return &Verifier{Key: key, Inbox: inbox, shown: map[string]string{}}
}

// Verify checks the notice lines of one prompt.
func (v *Verifier) Verify(prompt string) Answer {
	promptHash := HashOf([]byte(prompt))
	verifiedHere := map[string]bool{}
	lines := strings.Split(prompt, "\n")
	var notices []NoticeStatus
	allVerified, anyVerified := true, false
	for i, line := range lines {
		n, ok := ParseNotice(line)
		if !ok {
			continue
		}
		status := v.judge(n, promptHash, verifiedHere)
		notices = append(notices, NoticeStatus{ID: n.ID, Status: status})
		if status != "verified" {
			allVerified = false
			lines[i] = noticeUnverified + n.ID + "]"
		} else {
			anyVerified = true
		}
	}
	verdict := "none"
	if len(notices) > 0 {
		verdict = "unverified"
		if allVerified {
			verdict = "verified"
		}
	}
	return Answer{Verdict: verdict, Notices: notices, Rewritten: strings.Join(lines, "\n"), ContextEmpty: !anyVerified}
}

func (v *Verifier) judge(n Notice, promptHash string, verifiedHere map[string]bool) string {
	if !SameMAC(n.MAC, mustDecodeMAC(NoticeMAC(v.Key, n.Text))) {
		return "forged"
	}
	var found *InboxMessage
	for i := range v.Inbox {
		m := &v.Inbox[i]
		if m.ID == n.ID && NoticeText(NoticeLabel, m.ID, m.Name, m.Instance, m.Kind) == n.Text {
			found = m
			break
		}
	}
	if found == nil {
		return "unknown"
	}
	key := found.ID + "|" + found.Name + "|" + found.Instance
	if verifiedHere[key] {
		return "duplicate"
	}
	if before, shown := v.shown[key]; shown {
		if before != promptHash {
			return "replayed"
		}
	} else {
		v.shown[key] = promptHash
	}
	verifiedHere[key] = true
	return "verified"
}

func mustDecodeMAC(s string) []byte {
	b, _ := b64.DecodeString(s)
	return b
}

// ------------------------------------------------------------------------ carriage

// UnwrapCarriage reads the text a text-only transport carried. A text that does not begin with the prefix is not a v2
// attempt (v2 false). One that does is a v2 attempt: the rest, less one trailing line feed, must be a wire object
// (envelope and sig, and at most a cert object), else the refusal is malformed.
func UnwrapCarriage(text string) (v2 bool, wire Value, err error) {
	rest, ok := strings.CutPrefix(text, CarriagePrefix)
	if !ok {
		return false, nil, nil
	}
	rest = strings.TrimSuffix(rest, "\n")
	if strings.ContainsAny(rest, "\n\r") || strings.HasPrefix(rest, " ") {
		return true, nil, fail("malformed")
	}
	w, perr := ParseWire([]byte(rest))
	if perr != nil {
		return true, nil, fail("malformed")
	}
	o, ok := asObject(w)
	if !ok {
		return true, nil, fail("malformed")
	}
	members := 2
	if cert, has := o.M["cert"]; has {
		if _, ok := asObject(cert); !ok {
			return true, nil, fail("malformed")
		}
		members = 3
	}
	if len(o.M) != members || o.M["envelope"] == nil || o.M["sig"] == nil {
		return true, nil, fail("malformed")
	}
	return true, w, nil
}

// CheckConsistency checks section 1.3: the envelope's id, sending agent and receiving agent are the ones the transport carries.
func CheckConsistency(wire Value, id, sender, target string) error {
	o, _ := asObject(wire)
	env, ok := asObject(o.M["envelope"])
	if !ok {
		return fail("malformed")
	}
	from, _ := asObject(env.M["from"])
	to, _ := asObject(env.M["to"])
	envID, _ := str(env, "id")
	fromAgent, _ := str(from, "agent")
	toAgent, _ := str(to, "agent")
	if envID != id || fromAgent != sender || toAgent != target {
		return fail("malformed")
	}
	return nil
}

// CheckMailboxConsistency is section 1.3 in the mailbox profile: the recipient is an agent of this install
// (unknown_recipient otherwise), and from.agent and from.instance are the agent and instance the wire object's
// certificate names (malformed otherwise).
func CheckMailboxConsistency(wire Value, localAgents []string) error {
	o, _ := asObject(wire)
	env, ok := asObject(o.M["envelope"])
	if !ok {
		return fail("malformed")
	}
	from, _ := asObject(env.M["from"])
	to, _ := asObject(env.M["to"])
	toAgent, _ := str(to, "agent")
	here := false
	for _, a := range localAgents {
		if a == toAgent {
			here = true
		}
	}
	if !here {
		return fail("unknown_recipient")
	}
	cert, ok := asObject(o.M["cert"])
	if !ok {
		return fail("malformed")
	}
	fromAgent, _ := str(from, "agent")
	fromInstance, _ := str(from, "instance")
	certAgent, _ := str(cert, "agent")
	certInstance, _ := str(cert, "instance")
	if fromAgent != certAgent || fromInstance != certInstance {
		return fail("malformed")
	}
	return nil
}
