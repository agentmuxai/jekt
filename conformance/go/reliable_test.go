// Copyright 2026, AgentMux Corp.
// SPDX-License-Identifier: MIT

package jektgo

import (
	"encoding/json"
	"fmt"
	"sort"
	"testing"
)

func TestReliableSchedule(t *testing.T) {
	var f struct {
		Schedule []struct {
			Name           string `json:"name"`
			AttemptsMade   int    `json:"attempts_made"`
			JitterPerMille int64  `json:"jitter_per_mille"`
			Expect         int64  `json:"expect"`
		} `json:"schedule"`
		Entries []struct {
			Name  string `json:"name"`
			Entry struct {
				Attempts    int   `json:"attempts"`
				MaxAttempts int   `json:"max_attempts"`
				LastAt      int64 `json:"last_at"`
				HopLifeSecs int64 `json:"hop_life_secs"`
				Expires     int64 `json:"expires"`
				Accepted    bool  `json:"accepted"`
				Terminal    bool  `json:"terminal"`
			} `json:"entry"`
			Now            int64 `json:"now"`
			JitterPerMille int64 `json:"jitter_per_mille"`
			Expect         struct {
				NextAttemptAt *int64 `json:"next_attempt_at"`
				Phase         string `json:"phase"`
				Attempts      int    `json:"attempts"`
			} `json:"expect"`
		} `json:"entries"`
	}
	load(t, "reliable.json", &f)
	for _, c := range f.Schedule {
		if got := DelaySecs(c.AttemptsMade, c.JitterPerMille); got != c.Expect {
			t.Errorf("%s: delay %d, want %d", c.Name, got, c.Expect)
		}
	}
	for _, c := range f.Entries {
		e := SenderEntry{c.Entry.Attempts, c.Entry.MaxAttempts, c.Entry.LastAt, c.Entry.HopLifeSecs, c.Entry.Expires, c.Entry.Accepted, c.Entry.Terminal}
		at, ok := NextAttemptAt(e, c.JitterPerMille)
		switch {
		case c.Expect.NextAttemptAt == nil && ok:
			t.Errorf("%s: next attempt %d, want none", c.Name, at)
		case c.Expect.NextAttemptAt != nil && (!ok || at != *c.Expect.NextAttemptAt):
			t.Errorf("%s: next attempt %d (%v), want %d", c.Name, at, ok, *c.Expect.NextAttemptAt)
		}
		phase, attempts := Phase(e, c.Now, c.JitterPerMille)
		if phase != c.Expect.Phase || (phase == "resending" && attempts != c.Expect.Attempts) {
			t.Errorf("%s: phase %s (%d), want %s (%d)", c.Name, phase, attempts, c.Expect.Phase, c.Expect.Attempts)
		}
	}
}

func TestReliableReceipts(t *testing.T) {
	var f struct {
		Keys     keySet `json:"keys"`
		Receipts []struct {
			Name          string          `json:"name"`
			VerifyingKey  string          `json:"verifying_key"`
			SentID        string          `json:"sent_id"`
			AttemptHashes []string        `json:"attempt_hashes"`
			PeerResend    bool            `json:"peer_resend"`
			Wire          json.RawMessage `json:"wire"`
			Expect        struct {
				OK      bool   `json:"ok"`
				Error   string `json:"error"`
				Attempt int    `json:"attempt"`
				Effect  string `json:"effect"`
			} `json:"expect"`
		} `json:"receipts"`
	}
	load(t, "reliable.json", &f)
	for _, c := range f.Receipts {
		t.Run(c.Name, func(t *testing.T) {
			attempt, state, reason, err := VerifyReceiptAny(c.Wire, f.Keys.pub(t, c.VerifyingKey), f.Keys[c.VerifyingKey].InstanceID, c.SentID, c.AttemptHashes)
			if !c.Expect.OK {
				if CodeOf(err) != c.Expect.Error {
					t.Fatalf("got %v; want error %s", err, c.Expect.Error)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if attempt != c.Expect.Attempt {
				t.Errorf("attempt %d, want %d", attempt, c.Expect.Attempt)
			}
			if got := ReceiptEffect(state, reason, attempt, c.PeerResend); got != c.Expect.Effect {
				t.Errorf("effect %s, want %s", got, c.Expect.Effect)
			}
		})
	}
}

func TestReliableReceiver(t *testing.T) {
	var f struct {
		WindowSecs int64 `json:"window_secs"`
		Receiver   []struct {
			Name           string `json:"name"`
			StoreFull      bool   `json:"store_full"`
			FullAfterSteps *int   `json:"full_after_steps"`
			Steps          []struct {
				At   int64 `json:"at"`
				Copy *struct {
					Envelope   json.RawMessage `json:"envelope"`
					Env        string          `json:"env"`
					Digest     string          `json:"digest"`
					FirstState string          `json:"first_state"`
				} `json:"copy"`
				Event  string `json:"event"`
				ID     string `json:"id"`
				Owed   []struct{ ID, Action string }
				Expect json.RawMessage `json:"expect"`
			} `json:"steps"`
			RecordsAfter map[string]struct {
				State     string `json:"state"`
				Answers   int    `json:"answers"`
				KeptUntil int64  `json:"kept_until"`
			} `json:"records_after"`
		} `json:"receiver"`
	}
	load(t, "reliable.json", &f)
	for _, sc := range f.Receiver {
		t.Run(sc.Name, func(t *testing.T) {
			records := map[string]*DedupRecord{}
			for n, step := range sc.Steps {
				label := fmt.Sprintf("step %d", n)
				if step.Copy == nil {
					switch step.Event {
					case "delivered":
						records[step.ID].State = "delivered"
					case "restart":
						var got []string
						ids := make([]string, 0, len(records))
						for id := range records {
							ids = append(ids, id)
						}
						sort.Strings(ids)
						for _, id := range ids {
							switch Owed(records[id], step.At) {
							case "deliver":
								records[id].State = "delivered"
								got = append(got, id+":deliver")
							case "expire":
								records[id].State = "expired"
								got = append(got, id+":expire")
							}
						}
						var want []string
						for _, o := range step.Owed {
							want = append(want, o.ID+":"+o.Action)
						}
						if fmt.Sprint(got) != fmt.Sprint(want) {
							t.Fatalf("%s: owed %v, want %v", label, got, want)
						}
					default:
						t.Fatalf("%s: unknown event %q", label, step.Event)
					}
					continue
				}
				v, err := ParseJSON(step.Copy.Envelope)
				if err != nil {
					t.Fatal(err)
				}
				obj, _ := asObject(v)
				signed, err := SignedBytes(DomainEnvelope, v)
				if err != nil {
					t.Fatal(err)
				}
				env := HashOf(signed)
				digest, err := MessageDigest(obj)
				if err != nil {
					t.Fatal(err)
				}
				if env != step.Copy.Env || digest != step.Copy.Digest {
					t.Fatalf("%s: env %s digest %s; vector has %s %s", label, env, digest, step.Copy.Env, step.Copy.Digest)
				}
				id, _ := str(obj, "id")
				full := sc.StoreFull || (sc.FullAfterSteps != nil && n >= *sc.FullAfterSteps)
				a := DecideCopy(records[id], digest, env, step.At, full)
				var got string
				switch a.Kind {
				case "first", "silent":
					got = `"` + a.Kind + `"`
				default:
					reason := "null"
					if a.Reason != "" {
						reason = `"` + a.Reason + `"`
					}
					got = `{"receipt":{"state":"` + a.State + `","reason":` + reason + `}}`
				}
				if canon(t, []byte(got)) != canon(t, step.Expect) {
					t.Fatalf("%s: answered %s, want %s", label, got, step.Expect)
				}
				switch a.Kind {
				case "first":
					var exp *int64
					if x, ok := obj.M["expires"].(int64); ok {
						exp = &x
					}
					records[id] = NewDedupRecord(step.Copy.FirstState, digest, env, exp, step.At, f.WindowSecs)
				case "receipt":
					records[id].NoteAnswer(env)
				}
			}
			if len(records) != len(sc.RecordsAfter) {
				t.Fatalf("%d records, want %d", len(records), len(sc.RecordsAfter))
			}
			for id, w := range sc.RecordsAfter {
				r := records[id]
				if r == nil || r.State != w.State || r.Answers != w.Answers || r.KeptUntil != w.KeptUntil {
					t.Errorf("record %s: %+v, want %+v", id, r, w)
				}
			}
		})
	}
}

func TestOrdering(t *testing.T) {
	type delivery struct {
		ID    string  `json:"id"`
		Order *string `json:"order"`
	}
	var f struct {
		Scenarios []struct {
			Name     string `json:"name"`
			Orders   bool   `json:"orders"`
			WaitSecs int64  `json:"wait_secs"`
			Steps    []struct {
				At      int64 `json:"at"`
				Tick    bool  `json:"tick"`
				Restart bool  `json:"restart"`
				Arrive  *struct {
					Conv string  `json:"conv"`
					ID   string  `json:"id"`
					Seq  *uint64 `json:"seq"`
				} `json:"arrive"`
				Expect struct {
					Deliver []delivery `json:"deliver"`
					Held    bool       `json:"held"`
					Copy    bool       `json:"copy"`
				} `json:"expect"`
			} `json:"steps"`
		} `json:"scenarios"`
	}
	load(t, "ordering.json", &f)
	render := func(ds []delivery) string {
		b, _ := json.Marshal(ds)
		return string(b)
	}
	for _, sc := range f.Scenarios {
		t.Run(sc.Name, func(t *testing.T) {
			trackers := map[string]*Tracker{}
			ids := map[string]string{}
			seen := map[string]bool{}
			key := func(conv string, seq uint64) string { return fmt.Sprintf("%s/%d", conv, seq) }
			for n, step := range sc.Steps {
				label := fmt.Sprintf("step %d", n)
				if step.Restart {
					trackers = map[string]*Tracker{}
					continue
				}
				got := []delivery{}
				held := false
				if step.Tick {
					convs := make([]string, 0, len(trackers))
					for c := range trackers {
						convs = append(convs, c)
					}
					sort.Strings(convs)
					for _, c := range convs {
						for _, d := range trackers[c].Tick(step.At) {
							order := d.Order
							got = append(got, delivery{ids[key(c, d.Seq)], &order})
						}
					}
				} else {
					a := step.Arrive
					if seen[a.ID] {
						if !step.Expect.Copy {
							t.Fatalf("%s: a copy was not expected as one", label)
						}
						continue
					}
					seen[a.ID] = true
					if sc.Orders && a.Seq != nil {
						ids[key(a.Conv, *a.Seq)] = a.ID
						tr := trackers[a.Conv]
						if tr == nil {
							tr = NewTracker()
							trackers[a.Conv] = tr
						}
						ds, h := tr.Arrive(*a.Seq, step.At, sc.WaitSecs)
						held = h
						for _, d := range ds {
							order := d.Order
							got = append(got, delivery{ids[key(a.Conv, d.Seq)], &order})
						}
					} else {
						got = append(got, delivery{a.ID, nil})
					}
				}
				want := step.Expect.Deliver
				if want == nil {
					want = []delivery{}
				}
				if render(got) != render(want) {
					t.Fatalf("%s: delivered %s, want %s", label, render(got), render(want))
				}
				if step.Arrive != nil && held != step.Expect.Held {
					t.Fatalf("%s: held %v, want %v", label, held, step.Expect.Held)
				}
			}
		})
	}
}
