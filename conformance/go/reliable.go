// Copyright 2026, AgentMux Corp.
// SPDX-License-Identifier: MIT

package jektgo

import (
	"crypto/ed25519"
	"crypto/sha256"
	"sort"
)

// Reliable delivery and ordering (spec 2.1, sections 4 and 5): the decisions of a sender's outbox, of a receiver's dedup
// record and of its order tracker, as functions of the state they are given and the clock.

const (
	// MaxAttempts is the most attempts of one message; MaxAnswers the most answers a receiver gives one message.
	MaxAttempts = 24
	MaxAnswers  = 24
	// MaxJitterPerMille is the most a delay is lengthened by chance, in thousandths.
	MaxJitterPerMille = 200
	// MinLeftSecs: a message with fewer seconds left is not sent again.
	MinLeftSecs = 5
	// ForgetAfterSecs: a conversation idle longer than this is forgotten.
	ForgetAfterSecs = 3600
	// MaxWaitSecs is the most the order wait may be set to.
	MaxWaitSecs = 60
)

var delaysSecs = [6]int64{5, 15, 60, 300, 900, 1800}

// DelaySecs is the delay after attemptsMade attempts (at least 1), lengthened by jitterPerMille thousandths (0 to 200).
func DelaySecs(attemptsMade int, jitterPerMille int64) int64 {
	if attemptsMade < 1 {
		attemptsMade = 1
	}
	i := attemptsMade - 1
	if i > len(delaysSecs)-1 {
		i = len(delaysSecs) - 1
	}
	if jitterPerMille < 0 {
		jitterPerMille = 0
	}
	if jitterPerMille > MaxJitterPerMille {
		jitterPerMille = MaxJitterPerMille
	}
	base := delaysSecs[i]
	return base + base*jitterPerMille/1000
}

// SenderEntry is an outbox entry as far as the schedule is concerned.
type SenderEntry struct {
	Attempts    int
	MaxAttempts int
	LastAt      int64
	HopLifeSecs int64
	Expires     int64
	Accepted    bool
	Terminal    bool
}

// NextAttemptAt is when the next attempt may be made; ok is false when there is to be none.
func NextAttemptAt(e SenderEntry, jitterPerMille int64) (at int64, ok bool) {
	limit := e.MaxAttempts
	if limit > MaxAttempts {
		limit = MaxAttempts
	}
	if e.Terminal || e.Accepted || e.Attempts >= limit {
		return 0, false
	}
	wait := DelaySecs(e.Attempts, jitterPerMille)
	if e.HopLifeSecs > wait {
		wait = e.HopLifeSecs
	}
	at = e.LastAt + wait
	return at, e.Expires > at+MinLeftSecs
}

// Phase names what the sending agent is shown: sent, resending, accepted, expired, "gave up" or done.
func Phase(e SenderEntry, now, jitterPerMille int64) (phase string, attempts int) {
	if e.Terminal {
		return "done", 0
	}
	if e.Accepted {
		if now >= e.Expires {
			return "expired", 0
		}
		return "accepted", 0
	}
	if _, ok := NextAttemptAt(e, jitterPerMille); ok {
		switch {
		case now >= e.Expires:
			return "gave up", 0
		case e.Attempts <= 1:
			return "sent", 0
		default:
			return "resending", e.Attempts
		}
	}
	// No attempt is due: the last one gets one more delay to be answered, never past `expires`; a peer that is sent once
	// stays `sent` until `expires`.
	lastChance := e.Expires
	if e.MaxAttempts > 1 {
		if c := e.LastAt + DelaySecs(e.Attempts, 0); c < lastChance {
			lastChance = c
		}
	}
	if now >= lastChance {
		return "gave up", 0
	}
	return "sent", 0
}

// ReceiptEffect is what a verified receipt that names attempt number `attempt` (1-based) does to an outbox entry:
// accepted, delivered, delivered_probably, expired, refused:<code> or retry. peerResend is whether the peer advertises
// `resend`: such a peer says `replayed` only for a different message, which is a plain refusal.
func ReceiptEffect(state, reason string, attempt int, peerResend bool) string {
	switch state {
	case "accepted":
		return "accepted"
	case "delivered":
		return "delivered"
	case "expired":
		return "expired"
	}
	switch {
	case reason == "busy":
		return "retry"
	case reason == "replayed" && attempt > 1 && !peerResend:
		return "delivered_probably"
	}
	return "refused:" + reason
}

// VerifyReceiptAny is VerifyReceipt for a message sent more than once: the receipt may name the hash of any attempt in
// attemptHashes. It returns the 1-based number of the attempt it names, and the receipt's state and reason.
func VerifyReceiptAny(wire []byte, pub ed25519.PublicKey, instanceID, sentID string, attemptHashes []string) (attempt int, state, reason string, err error) {
	for i, h := range attemptHashes {
		err = VerifyReceipt(wire, pub, instanceID, sentID, h)
		if err == nil {
			w, _ := ParseJSON(wire)
			wo, _ := asObject(w)
			r, _ := asObject(wo.M["receipt"])
			state, _ = str(r, "state")
			reason, _ = str(r, "reason")
			return i + 1, state, reason, nil
		}
		if CodeOf(err) != "wrong_message" {
			return 0, "", "", err
		}
	}
	return 0, "", "", fail("wrong_message")
}

// MessageDigest is the digest two copies of one message share: the canonical envelope without `created` and `attempt`,
// hashed. A copy whose digest differs is a different message under the same id.
func MessageDigest(envelope *Object) (string, error) {
	rest := &Object{M: map[string]Value{}}
	for k, v := range envelope.M {
		if k != "created" && k != "attempt" {
			rest.M[k] = v
		}
	}
	c, err := Canonical(rest)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(c)
	return B64(h[:]), nil
}

// DedupRecord is a receiver's record of a message it took.
type DedupRecord struct {
	Digest    string
	FirstEnv  string
	State     string
	Reason    string
	Expires   int64
	HasExpiry bool
	KeptUntil int64
	Answers   int
	Answered  []string
}

// NewDedupRecord makes the record of a first copy taken at now, in state, with the signature window windowSecs.
func NewDedupRecord(state, digest, env string, expires *int64, now, windowSecs int64) *DedupRecord {
	r := &DedupRecord{Digest: digest, FirstEnv: env, State: state, KeptUntil: now + windowSecs, Answers: 1, Answered: []string{env}}
	if expires != nil {
		r.Expires, r.HasExpiry = *expires, true
		r.KeptUntil = *expires + windowSecs
	}
	return r
}

// NoteAnswer records that a copy was answered for attempt env.
func (r *DedupRecord) NoteAnswer(env string) {
	r.Answers++
	r.Answered = append(r.Answered, env)
}

// CopyAnswer is what a receiver does with a copy. Kind is "first" (no record: take it), "refuse" (a refused receipt with
// Reason: expired, replayed or busy; nothing noted), "receipt" (a receipt with the recorded State and Reason; the caller
// notes it) or "silent".
type CopyAnswer struct {
	Kind   string
	State  string
	Reason string
}

// DecideCopy is spec 4.4 rules 2 to 4, for a message that already passed the checks of part 1.
func DecideCopy(r *DedupRecord, digest, env string, now int64, storeFull bool) CopyAnswer {
	if r == nil || now > r.KeptUntil {
		if storeFull {
			return CopyAnswer{Kind: "refuse", State: "refused", Reason: "busy"}
		}
		return CopyAnswer{Kind: "first"}
	}
	if r.HasExpiry && r.Expires <= now {
		return CopyAnswer{Kind: "refuse", State: "refused", Reason: "expired"}
	}
	if r.Digest != digest {
		return CopyAnswer{Kind: "refuse", State: "refused", Reason: "replayed"}
	}
	if r.Answers >= MaxAnswers {
		return CopyAnswer{Kind: "silent"}
	}
	for _, e := range r.Answered {
		if e == env {
			return CopyAnswer{Kind: "silent"}
		}
	}
	return CopyAnswer{Kind: "receipt", State: r.State, Reason: r.Reason}
}

// Owed is what a receiver that restarts owes a message it recorded as accepted: "deliver", "expire" or "".
func Owed(r *DedupRecord, now int64) string {
	if r.State != "accepted" {
		return ""
	}
	if r.HasExpiry && r.Expires <= now {
		return "expire"
	}
	return "deliver"
}

// Delivery is a message to hand to the agent now; Order is the text of ORDER=.
type Delivery struct {
	Seq   uint64
	Order string
}

// Tracker is a conversation's order state. It sees only first copies.
type Tracker struct {
	next       uint64
	hasNext    bool
	lastActive int64
	held       map[uint64]int64
}

// NewTracker makes an empty tracker.
func NewTracker() *Tracker { return &Tracker{held: map[uint64]int64{}} }

func (t *Tracker) forgetIfIdle(now int64) {
	if t.hasNext && len(t.held) == 0 && now-t.lastActive > ForgetAfterSecs {
		t.hasNext = false
	}
}

func (t *Tracker) deliverInOrder(seq uint64, out *[]Delivery) {
	*out = append(*out, Delivery{seq, "in-order"})
	t.next, t.hasNext = seq+1, true
	t.releaseConsecutive(out)
}

func (t *Tracker) releaseConsecutive(out *[]Delivery) {
	for t.hasNext {
		if _, ok := t.held[t.next]; !ok {
			return
		}
		delete(t.held, t.next)
		*out = append(*out, Delivery{t.next, "in-order"})
		t.next++
	}
}

// Arrive handles the first copy of a message numbered seq at now; waitSecs is the receiver's order wait.
func (t *Tracker) Arrive(seq uint64, now, waitSecs int64) (deliver []Delivery, held bool) {
	t.forgetIfIdle(now)
	t.lastActive = now
	switch {
	case !t.hasNext || seq == t.next:
		t.deliverInOrder(seq, &deliver)
	case seq > t.next:
		if waitSecs < 1 {
			waitSecs = 1
		}
		if waitSecs > MaxWaitSecs {
			waitSecs = MaxWaitSecs
		}
		t.held[seq] = now + waitSecs
		held = true
	default:
		deliver = append(deliver, Delivery{seq, "late"})
	}
	return deliver, held
}

// Tick releases waiting messages whose wait is over, from the lowest waiting number up, until none that is due is left.
func (t *Tracker) Tick(now int64) (deliver []Delivery) {
	for {
		due := false
		for _, until := range t.held {
			if until <= now {
				due = true
			}
		}
		if !due {
			break
		}
		seqs := make([]uint64, 0, len(t.held))
		for s := range t.held {
			seqs = append(seqs, s)
		}
		sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
		seq := seqs[0]
		delete(t.held, seq)
		order := "in-order"
		if t.hasNext && seq > t.next {
			order = "after-gap:" + itoa(seq-t.next)
		}
		deliver = append(deliver, Delivery{seq, order})
		t.next, t.hasNext = seq+1, true
		t.releaseConsecutive(&deliver)
	}
	if len(deliver) > 0 {
		t.lastActive = now
	}
	return deliver
}

func itoa(n uint64) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
