// Copyright 2026, AgentMux Corp.
// SPDX-License-Identifier: MIT

package jektgo

import (
	"crypto/ed25519"
	"crypto/sha256"
	"strings"
)

// The provenance chain of Jekt 2.2 (spec/JEKT_V2_2_PROVENANCE_CHAIN.md), written from that text and vectors/chain.json.

// DomainLink is the signing domain of a link (spec 3.2), followed by one line feed.
const DomainLink = "amx-jekt-v2-link"

// The bounds of a chain (spec 3.1).
const (
	MaxChainLinks = 8
	MaxChainBytes = 24 * 1024
	MaxLinkBytes  = 512
)

// Chain statuses (spec 5.2).
const (
	ChainBroken     = "broken"
	ChainVerified   = "verified"
	ChainStale      = "stale"
	ChainPartial    = "partial"
	ChainUnattested = "unattested"
	ChainRootless   = "rootless"
	ChainUnrooted   = "unrooted"
)

// Codes a chain check or a required action can answer (spec 5.1 step 1, 6.1, 6.3), and the one sending refuses a source with.
const (
	CodeChainTooLong  = "chain_too_long"
	CodeChainInvalid  = "chain_invalid"
	CodeChainStale    = "chain_stale"
	CodeChainRequired = "chain_required"
	CodeBadField      = "bad_field"
)

// ChainActions is the set of values `action` may take (spec 6.1).
var ChainActions = map[string]bool{"release": true, "deploy": true, "spend": true, "delete_secret": true}

// linkSeen is the nine trust values a link's `seen` may hold (spec 3.2); the first four are the proven ones (spec 5.1 step 6).
var linkSeen = map[string]bool{
	"host-verified": true, "channel-verified": true, "lan-verified": true, "wan-verified": true,
	"person-verified": false, "service-verified": false, "unverified": false, "self-declared": false, "network-claimed": false,
}

var linkMembers = []string{"type", "agent", "k", "from", "on", "d", "seen", "msg", "to", "at", "prev", "sig"}

// Link is a parsed link (spec 3.2).
type Link struct {
	Agent, K, From, On, D, Seen, Msg, To, Prev, Sig string
	At                                              int64
	Obj                                             *Object
	pub                                             ed25519.PublicKey
}

// Chain is a parsed `chain` member whose shape and bounds are sound.
type Chain struct {
	Obj          *Object
	Root         *Object // the root quote, nil when the root is withheld or absent
	Withheld     bool
	WithheldHash string
	Links        []*Link
}

// ElementHash is the first 16 bytes of the SHA-256 of the canonical form (with `sig`) of a link or a root quote (spec 3.2).
func ElementHash(v Value) (string, error) {
	c, err := Canonical(v)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(c)
	return B64(h[:16]), nil
}

func withoutMember(o *Object, name string) *Object {
	out := &Object{M: map[string]Value{}}
	for k, v := range o.M {
		if k != name {
			out.M[k] = v
		}
	}
	return out
}

// decodedLen reports whether s is the canonical unpadded base64url of exactly n bytes.
func decodedLen(s string, n int) ([]byte, bool) {
	b, err := b64.DecodeString(s)
	if err != nil || len(b) != n {
		return nil, false
	}
	return b, true
}

func parseLink(v Value) (*Link, bool) {
	o, ok := asObject(v)
	if !ok || !exactMembers(o, linkMembers...) {
		return nil, false
	}
	l := &Link{Obj: o}
	var oks [12]bool
	var typ string
	typ, oks[0] = str(o, "type")
	l.Agent, oks[1] = str(o, "agent")
	l.K, oks[2] = str(o, "k")
	l.From, oks[3] = str(o, "from")
	l.On, oks[4] = str(o, "on")
	l.D, oks[5] = str(o, "d")
	l.Seen, oks[6] = str(o, "seen")
	l.Msg, oks[7] = str(o, "msg")
	l.To, oks[8] = str(o, "to")
	l.At, oks[9] = integer(o, "at")
	l.Prev, oks[10] = str(o, "prev")
	l.Sig, oks[11] = str(o, "sig")
	for _, k := range oks {
		if !k {
			return nil, false
		}
	}
	if typ != "hop" || l.At < 0 {
		return nil, false
	}
	for _, name := range []string{l.Agent, l.From, l.On, l.Msg, l.To} {
		if !validName(name) {
			return nil, false
		}
	}
	if _, known := linkSeen[l.Seen]; !known {
		return nil, false
	}
	pub, ok := decodedLen(l.K, ed25519.PublicKeySize)
	if !ok {
		return nil, false
	}
	l.pub = pub
	if _, ok := decodeSig(l.Sig); !ok {
		return nil, false
	}
	if _, ok := decodedLen(l.D, 16); !ok {
		return nil, false
	}
	if l.Prev != "" {
		if _, ok := decodedLen(l.Prev, 16); !ok {
			return nil, false
		}
	}
	return l, true
}

// ParseChain checks the shape and bounds of a `chain` member in the order of spec 5.1 step 1. The error is nil, or carries
// chain_too_long or chain_invalid.
func ParseChain(v Value) (*Chain, error) {
	o, ok := asObject(v)
	if !ok {
		return nil, fail(CodeChainInvalid)
	}
	for name := range o.M {
		if name != "root" && name != "links" {
			return nil, fail(CodeChainInvalid)
		}
	}
	linksV, has := o.M["links"]
	links, ok := linksV.([]Value)
	if !has || !ok {
		return nil, fail(CodeChainInvalid)
	}
	// Bounds, before anything else about the shape.
	if len(links) > MaxChainLinks {
		return nil, fail(CodeChainTooLong)
	}
	whole, err := Canonical(o)
	if err != nil {
		return nil, fail(CodeChainInvalid)
	}
	if len(whole) > MaxChainBytes {
		return nil, fail(CodeChainTooLong)
	}
	for _, l := range links {
		c, err := Canonical(l)
		if err != nil {
			return nil, fail(CodeChainInvalid)
		}
		if len(c) > MaxLinkBytes {
			return nil, fail(CodeChainTooLong)
		}
	}
	// Shape.
	if len(links) == 0 {
		return nil, fail(CodeChainInvalid)
	}
	c := &Chain{Obj: o}
	if rv, has := o.M["root"]; has {
		ro, ok := asObject(rv)
		if !ok {
			return nil, fail(CodeChainInvalid)
		}
		if _, withheld := ro.M["withheld"]; withheld {
			wv, ok1 := ro.M["withheld"].(bool)
			hash, ok2 := str(ro, "quote_sha256")
			if !exactMembers(ro, "withheld", "quote_sha256") || !ok1 || !wv || !ok2 {
				return nil, fail(CodeChainInvalid)
			}
			if _, ok := decodedLen(hash, 16); !ok {
				return nil, fail(CodeChainInvalid)
			}
			c.Withheld, c.WithheldHash = true, hash
		} else {
			c.Root = ro
		}
	}
	for _, lv := range links {
		l, ok := parseLink(lv)
		if !ok {
			return nil, fail(CodeChainInvalid)
		}
		c.Links = append(c.Links, l)
	}
	return c, nil
}

// ChainReceiver is what the receiver brings to the check: its clock, the skew of part 1, the instance ids it ties to
// someone it trusts, and the key of the instance that signed the root where it ties that instance to the person (nil where not).
type ChainReceiver struct {
	Now     int64
	Skew    int64
	Known   map[string]bool
	RootKey ed25519.PublicKey
}

// ChainEnvelope is what a chain check reads from the envelope that carries the chain.
type ChainEnvelope struct {
	ID           string
	FromAgent    string
	FromInstance string
	ToAgent      string
}

// ChainVerdict is the receiver's result for a parsed chain: its status (spec 5.2), the root's status where the root
// is a quote and the chain is not broken, and for each link whether it is marked in the path (claimed or unproven).
type ChainVerdict struct {
	Status     string
	RootStatus string
	Marked     []bool
}

// CheckChain runs spec 5.1 steps 2 to 6 on a chain whose shape is sound and computes the status of 5.2.
func CheckChain(c *Chain, env ChainEnvelope, r ChainReceiver) ChainVerdict {
	broken := ChainVerdict{Status: ChainBroken}

	// Step 2: the root.
	rootStatus := ""
	var rootHash string
	if c.Root != nil {
		rootBytes, err := Canonical(c.Root)
		if err != nil {
			return broken
		}
		msg, _ := str(c.Root, "msg")
		to, _ := str(c.Root, "to")
		rootStatus = CheckQuote(rootBytes, r.RootKey, msg, to, r.Now, r.Skew)
		if rootStatus == QuoteInvalid {
			return broken
		}
		if rootHash, err = ElementHash(c.Root); err != nil {
			return broken
		}
	}

	// Step 3: continuity and binding.
	var prevAgent, prevTo, prevMsg string
	var prevAt int64
	havePrev := false // the previous element is a root quote or an earlier link
	prevHash := ""
	switch {
	case c.Root != nil:
		prevAgent, _ = str(c.Root, "agent")
		prevTo, _ = str(c.Root, "to")
		prevMsg, _ = str(c.Root, "msg")
		prevAt, _ = integer(c.Root, "at")
		prevHash, havePrev = rootHash, true
	case c.Withheld:
		prevHash = c.WithheldHash
	}
	for i, l := range c.Links {
		if i == 0 && c.Root == nil && !c.Withheld {
			// Unrooted: nothing to hash.
			if l.Prev != "" {
				return broken
			}
		} else if l.Prev == "" || l.Prev != prevHash {
			return broken
		}
		if havePrev {
			if !sameAgent(l.Agent, prevTo) || !sameAgent(l.From, prevAgent) || l.On != prevMsg || prevAt-l.At > r.Skew {
				return broken
			}
		}
		if l.At-r.Now > r.Skew {
			return broken
		}
		h, err := ElementHash(l.Obj)
		if err != nil {
			return broken
		}
		prevAgent, prevTo, prevMsg, prevAt, prevHash, havePrev = l.Agent, l.To, l.Msg, l.At, h, true
	}
	last := c.Links[len(c.Links)-1]
	if last.Msg != env.ID || !sameAgent(last.To, env.ToAgent) || !sameAgent(last.Agent, env.FromAgent) || InstanceID(last.pub) != env.FromInstance {
		return broken
	}

	// Step 4: signatures.
	for _, l := range c.Links {
		signed, err := SignedBytes(DomainLink, withoutMember(l.Obj, "sig"))
		if err != nil {
			return broken
		}
		sig, _ := decodeSig(l.Sig)
		if !ed25519.Verify(l.pub, signed, sig) {
			return broken
		}
	}

	// Steps 5 and 6: ties and what the acting machines could prove.
	marked := make([]bool, len(c.Links))
	anyMarked := false
	for i, l := range c.Links {
		id := InstanceID(l.pub)
		known := r.Known[id] || id == env.FromInstance
		unproven := !linkSeen[l.Seen]
		marked[i] = !known || unproven
		anyMarked = anyMarked || marked[i]
	}

	v := ChainVerdict{RootStatus: rootStatus, Marked: marked}
	switch {
	case c.Root == nil && !c.Withheld:
		v.Status = ChainUnrooted
	case c.Withheld:
		v.Status = ChainRootless
	case rootStatus == QuoteUnattest:
		v.Status = ChainUnattested
	case !anyMarked && rootStatus == QuoteAttested:
		v.Status = ChainVerified
	case !anyMarked && rootStatus == QuoteStale:
		v.Status = ChainStale
	default:
		v.Status = ChainPartial
	}
	return v
}

// PathName cleans one name for the marker's path (spec 5.3): only A-Za-z0-9._- are kept, a name left empty is `_`,
// and it is cut at 32 characters.
func PathName(name string) string {
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			b.WriteByte(c)
		}
	}
	s := b.String()
	if s == "" {
		return "_"
	}
	if len(s) > 32 {
		s = s[:32]
	}
	return s
}

// PathAgent is one agent of a path and whether it is proven to the receiving machine.
type PathAgent struct {
	Name   string
	Proven bool
}

// PathText is the path of the marker's CHAIN field (spec 5.3): the person's handle where there is one, then the agents,
// joined by `>`, a `?` after an agent that is not proven, and a path over 160 characters cut to 157 and `...`.
func PathText(person *string, agents []PathAgent) string {
	var parts []string
	if person != nil {
		parts = append(parts, PathName(*person))
	}
	for _, a := range agents {
		n := PathName(a.Name)
		if !a.Proven {
			n += "?"
		}
		parts = append(parts, n)
	}
	p := strings.Join(parts, ">")
	if len(p) > 160 {
		p = p[:157] + "..."
	}
	return p
}

func chainPath(c *Chain, v ChainVerdict) string {
	var person *string
	var agents []PathAgent
	if c.Root != nil {
		p, _ := str(c.Root, "person")
		a, _ := str(c.Root, "agent")
		person = &p
		agents = append(agents, PathAgent{Name: a, Proven: true})
	} else {
		agents = append(agents, PathAgent{Name: c.Links[0].From, Proven: true})
	}
	for i, l := range c.Links {
		agents = append(agents, PathAgent{Name: l.Agent, Proven: !v.Marked[i]})
	}
	return PathText(person, agents)
}

// ChainOutcome is what a receiver answers for an envelope (the fields of the vectors' `expect`).
type ChainOutcome struct {
	ChainError string  // chain_too_long or chain_invalid: the chain was not checked
	Status     string  // "" when there is no chain or it was not checked
	Path       string  // the marker's path text, empty for no chain or a broken one
	RootStatus string  // the root quote's status when the chain was checked and is not broken
	Words      *string // the root's words, to be shown when the status is not broken
	Refusal    string  // "" when the message is delivered, else the code
}

func envString(o *Object, name string) string {
	s, _ := str(o, name)
	return s
}

// ReceiveChain applies spec 5 and 6.3 to an envelope (the JSON object of its members): the chain checks, and for a message
// with `action` whether it may be delivered.
func ReceiveChain(env *Object, r ChainReceiver) ChainOutcome {
	var out ChainOutcome
	from, _ := asObject(env.M["from"])
	to, _ := asObject(env.M["to"])
	ce := ChainEnvelope{ID: envString(env, "id")}
	if from != nil {
		ce.FromAgent, ce.FromInstance = envString(from, "agent"), envString(from, "instance")
	}
	if to != nil {
		ce.ToAgent = envString(to, "agent")
	}

	var chain *Chain
	var verdict ChainVerdict
	if cv, has := env.M["chain"]; has {
		c, err := ParseChain(cv)
		if err != nil {
			out.ChainError = CodeOf(err)
		} else {
			chain = c
			verdict = CheckChain(c, ce, r)
			out.Status = verdict.Status
			if verdict.Status != ChainBroken {
				out.Path = chainPath(c, verdict)
				out.RootStatus = verdict.RootStatus
				if c.Root != nil {
					text, _ := str(c.Root, "text")
					out.Words = &text
				}
			}
		}
	}

	// Section 6.3: a message that asks for a required action.
	av, has := env.M["action"]
	if !has {
		return out
	}
	action, ok := av.(string)
	if !ok || !ChainActions[action] {
		out.Refusal = "malformed"
		return out
	}
	quoteStatus := ""
	if qv, has := env.M["quote"]; has {
		quoteStatus = QuoteInvalid
		if qb, err := Canonical(qv); err == nil {
			quoteStatus = CheckQuote(qb, r.RootKey, ce.ID, ce.ToAgent, r.Now, r.Skew)
		}
	}
	out.Refusal = RequiredActionRefusal(quoteStatus, chain != nil || out.ChainError != "", out.ChainError, out.Status)
	return out
}

// RequiredActionRefusal is the decision of spec 6.3 for a message with a valid `action`: "" to deliver, else the code.
// quoteStatus is the status of a plain `quote` bound to the envelope ("" when it has none), hasChain whether it carries a
// `chain`, chainError and chainStatus what the chain check answered.
func RequiredActionRefusal(quoteStatus string, hasChain bool, chainError, chainStatus string) string {
	if quoteStatus == QuoteAttested || chainStatus == ChainVerified {
		return ""
	}
	switch {
	case chainError == CodeChainTooLong:
		return CodeChainTooLong
	case chainError == CodeChainInvalid || chainStatus == ChainBroken:
		return CodeChainInvalid
	case chainStatus == ChainStale || (quoteStatus == QuoteStale && !hasChain):
		return CodeChainStale
	}
	return CodeChainRequired
}

// LinkSource is what the sender's machine knows when it makes a link (spec 4.1): read from its own record of the message
// the agent acts on, never from the agent.
type LinkSource struct {
	Agent, From, On, Text, Seen, Msg, To string
	At                                   int64
}

func (s LinkSource) valid() bool {
	for _, n := range []string{s.Agent, s.From, s.On, s.Msg, s.To} {
		if !validName(n) {
			return false
		}
	}
	_, known := linkSeen[s.Seen]
	return known && s.At >= 0
}

// SignLink builds and signs a link under the acting instance's key, with the given `prev`, and returns the signed bytes
// and the link object.
func SignLink(s LinkSource, prev string, priv ed25519.PrivateKey) (signed []byte, link *Object, err error) {
	if !s.valid() {
		return nil, nil, fail(CodeBadField)
	}
	pub := priv.Public().(ed25519.PublicKey)
	d := sha256.Sum256([]byte(s.Text))
	body := &Object{M: map[string]Value{
		"type": "hop", "agent": s.Agent, "k": B64(pub), "from": s.From, "on": s.On, "d": B64(d[:16]),
		"seen": s.Seen, "msg": s.Msg, "to": s.To, "at": s.At, "prev": prev,
	}}
	signed, err = SignedBytes(DomainLink, body)
	if err != nil {
		return nil, nil, err
	}
	body.M["sig"] = B64(ed25519.Sign(priv, signed))
	return signed, body, nil
}

// ExtendChain makes the `chain` member for a message that acts on one the agent was delivered (spec 4.1 and 4.4). priorChain
// and priorQuote are what that message carried (a chain, a plain quote, or neither: nil). A chain at its bounds, or one
// that is not well formed, is not extended.
func ExtendChain(priorChain, priorQuote Value, s LinkSource, priv ed25519.PrivateKey) (Value, error) {
	if !s.valid() {
		return nil, fail(CodeBadField)
	}
	var root Value
	var links []Value
	prev := ""
	switch {
	case priorChain != nil:
		c, err := ParseChain(priorChain)
		if err != nil {
			return nil, err
		}
		if len(c.Links) >= MaxChainLinks {
			return nil, fail(CodeChainTooLong)
		}
		if rv, has := c.Obj.M["root"]; has {
			root = rv
		}
		for _, l := range c.Links {
			links = append(links, l.Obj)
		}
		if prev, err = ElementHash(c.Links[len(c.Links)-1].Obj); err != nil {
			return nil, fail(CodeChainInvalid)
		}
	case priorQuote != nil:
		if _, ok := asObject(priorQuote); !ok {
			return nil, fail(CodeChainInvalid)
		}
		h, err := ElementHash(priorQuote)
		if err != nil {
			return nil, fail(CodeChainInvalid)
		}
		root, prev = priorQuote, h
	}
	_, link, err := SignLink(s, prev, priv)
	if err != nil {
		return nil, err
	}
	if lc, err := Canonical(link); err != nil || len(lc) > MaxLinkBytes {
		return nil, fail(CodeChainTooLong)
	}
	links = append(links, link)
	out := &Object{M: map[string]Value{"links": links}}
	if root != nil {
		out.M["root"] = root
	}
	if len(links) > MaxChainLinks {
		return nil, fail(CodeChainTooLong)
	}
	if c, err := Canonical(out); err != nil || len(c) > MaxChainBytes {
		return nil, fail(CodeChainTooLong)
	}
	return out, nil
}

// WithholdRoot replaces the root of a chain with its withheld form (spec 4.7). It returns nil when the chain has no
// root quote to withhold; a root that is already withheld is kept.
func WithholdRoot(chain Value) (Value, error) {
	o, ok := asObject(chain)
	if !ok {
		return nil, fail(CodeChainInvalid)
	}
	rv, has := o.M["root"]
	if !has {
		return nil, nil
	}
	ro, ok := asObject(rv)
	if !ok {
		return nil, fail(CodeChainInvalid)
	}
	if _, withheld := ro.M["withheld"]; withheld {
		return chain, nil
	}
	h, err := ElementHash(ro)
	if err != nil {
		return nil, fail(CodeChainInvalid)
	}
	out := &Object{M: map[string]Value{}}
	for k, v := range o.M {
		out.M[k] = v
	}
	out.M["root"] = &Object{M: map[string]Value{"withheld": true, "quote_sha256": h}}
	return out, nil
}
