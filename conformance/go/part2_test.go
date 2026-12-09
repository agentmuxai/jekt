// Copyright 2026, AgentMux Corp.
// SPDX-License-Identifier: MIT

package jektgo

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"testing"
)

func TestCertVectors(t *testing.T) {
	var f struct {
		Keys keySet `json:"keys"`
		Sign []struct {
			Name       string `json:"name"`
			SigningKey string `json:"signing_key"`
			Agent      string `json:"agent"`
			AgentKey   string `json:"agent_key"`
			Issued     int64  `json:"issued"`
			Expect     struct {
				SignedBytes string          `json:"signed_bytes_utf8"`
				Cert        json.RawMessage `json:"cert"`
			} `json:"expect"`
		} `json:"sign_cases"`
		Check []struct {
			Name        string          `json:"name"`
			InstanceKey string          `json:"instance_key"`
			Agent       string          `json:"agent"`
			AgentKeyID  string          `json:"agent_key_id"`
			Cert        json.RawMessage `json:"cert"`
			Expect      struct {
				OK bool `json:"ok"`
			} `json:"expect"`
		} `json:"check_cases"`
	}
	load(t, "cert.json", &f)
	for _, c := range f.Sign {
		t.Run("sign/"+c.Name, func(t *testing.T) {
			signed, cert, err := MakeCert(f.Keys.priv(t, c.SigningKey), c.Agent, f.Keys.pub(t, c.AgentKey), c.Issued)
			if err != nil {
				t.Fatal(err)
			}
			if string(signed) != c.Expect.SignedBytes {
				t.Errorf("signed bytes\n got %q\nwant %q", signed, c.Expect.SignedBytes)
			}
			if got, want := canonValue(t, cert), canon(t, c.Expect.Cert); got != want {
				t.Errorf("cert\n got %s\nwant %s", got, want)
			}
		})
	}
	for _, c := range f.Check {
		t.Run("check/"+c.Name, func(t *testing.T) {
			cert, err := ParseJSON(c.Cert)
			got := err == nil && CheckCert(cert, f.Keys.pub(t, c.InstanceKey), c.Agent, c.AgentKeyID)
			if got != c.Expect.OK {
				t.Fatalf("got %v, want %v", got, c.Expect.OK)
			}
		})
	}
}

func TestFingerprintVectors(t *testing.T) {
	var f struct {
		Fingerprints []struct {
			Name   string          `json:"name"`
			Card   json.RawMessage `json:"card"`
			Expect struct {
				Canonical   string `json:"canonical_json"`
				SHA256      string `json:"sha256_hex"`
				Fingerprint string `json:"fingerprint"`
			} `json:"expect"`
		} `json:"fingerprint_cases"`
		Parse []struct {
			Name     string `json:"name"`
			CardJSON string `json:"card_json"`
			Expect   struct {
				OK bool `json:"ok"`
			} `json:"expect"`
		} `json:"parse_cases"`
		Compare []struct {
			Name   string `json:"name"`
			A      string `json:"a"`
			B      string `json:"b"`
			Expect struct {
				Equal bool `json:"equal"`
			} `json:"expect"`
		} `json:"compare_cases"`
	}
	load(t, "fingerprint.json", &f)
	for _, c := range f.Fingerprints {
		t.Run("fingerprint/"+c.Name, func(t *testing.T) {
			card, err := ParseJSON(c.Card)
			if err != nil {
				t.Fatal(err)
			}
			if got := canonValue(t, card); got != c.Expect.Canonical {
				t.Errorf("canonical %s, want %s", got, c.Expect.Canonical)
			}
			got, err := Fingerprint(card)
			if err != nil || got != c.Expect.Fingerprint {
				t.Errorf("fingerprint %q (%v), want %q", got, err, c.Expect.Fingerprint)
			}
		})
	}
	for _, c := range f.Parse {
		t.Run("parse/"+c.Name, func(t *testing.T) {
			if got := ParseCard([]byte(c.CardJSON)); got != c.Expect.OK {
				t.Fatalf("got %v, want %v", got, c.Expect.OK)
			}
		})
	}
	for _, c := range f.Compare {
		t.Run("compare/"+c.Name, func(t *testing.T) {
			if got := SameFingerprint(c.A, c.B); got != c.Expect.Equal {
				t.Fatalf("got %v, want %v", got, c.Expect.Equal)
			}
		})
	}
}

func TestNoticeVectors(t *testing.T) {
	var f struct {
		KeyHex string `json:"notice_key_hex"`
		MAC    []struct {
			Name  string `json:"name"`
			Input struct {
				Label    string `json:"label"`
				ID       string `json:"id"`
				Name     string `json:"name"`
				Instance string `json:"instance"`
				Kind     string `json:"kind"`
			} `json:"input"`
			Expect struct {
				Text string `json:"text"`
				MAC  string `json:"mac"`
				Line string `json:"line"`
			} `json:"expect"`
		} `json:"mac_cases"`
		Parse []struct {
			Name   string `json:"name"`
			Line   string `json:"line"`
			KeyHex string `json:"key_hex"`
			Expect struct {
				Parses bool  `json:"parses"`
				MACOK  *bool `json:"mac_ok"`
			} `json:"expect"`
		} `json:"parse_cases"`
	}
	load(t, "notice.json", &f)
	key, _ := hex.DecodeString(f.KeyHex)
	for _, c := range f.MAC {
		t.Run("mac/"+c.Name, func(t *testing.T) {
			in := c.Input
			text := NoticeText(in.Label, in.ID, in.Name, in.Instance, in.Kind)
			if text != c.Expect.Text {
				t.Errorf("text %q, want %q", text, c.Expect.Text)
			}
			if mac := NoticeMAC(key, text); mac != c.Expect.MAC {
				t.Errorf("mac %s, want %s", mac, c.Expect.MAC)
			}
			if line := NoticeLine(key, in.Label, in.ID, in.Name, in.Instance, in.Kind); line != c.Expect.Line {
				t.Errorf("line %q, want %q", line, c.Expect.Line)
			}
		})
	}
	for _, c := range f.Parse {
		t.Run("parse/"+c.Name, func(t *testing.T) {
			k, _ := hex.DecodeString(c.KeyHex)
			n, ok := ParseNotice(c.Line)
			if ok != c.Expect.Parses {
				t.Fatalf("parses %v, want %v", ok, c.Expect.Parses)
			}
			if ok && c.Expect.MACOK != nil {
				if got := SameMAC(n.MAC, mustDecodeMAC(NoticeMAC(k, n.Text))); got != *c.Expect.MACOK {
					t.Fatalf("mac ok %v, want %v", got, *c.Expect.MACOK)
				}
			}
		})
	}
}

func TestVerifyVectors(t *testing.T) {
	var f struct {
		KeyHex    string `json:"notice_key_hex"`
		Scenarios []struct {
			Name  string `json:"name"`
			Inbox []struct {
				ID       string `json:"id"`
				Name     string `json:"name"`
				Instance string `json:"instance"`
				Kind     string `json:"kind"`
			} `json:"inbox"`
			Steps []struct {
				Prompt string `json:"prompt"`
				Expect struct {
					Verdict string `json:"verdict"`
					Notices []struct {
						ID     string `json:"id"`
						Status string `json:"status"`
					} `json:"notices"`
					Rewritten    string `json:"rewritten"`
					ContextEmpty bool   `json:"context_empty"`
				} `json:"expect"`
			} `json:"steps"`
		} `json:"scenarios"`
	}
	load(t, "verify.json", &f)
	key, _ := hex.DecodeString(f.KeyHex)
	for _, s := range f.Scenarios {
		t.Run(s.Name, func(t *testing.T) {
			var inbox []InboxMessage
			for _, m := range s.Inbox {
				inbox = append(inbox, InboxMessage{ID: m.ID, Name: m.Name, Instance: m.Instance, Kind: m.Kind})
			}
			v := NewVerifier(key, inbox)
			for i, step := range s.Steps {
				got := v.Verify(step.Prompt)
				want := step.Expect
				if got.Verdict != want.Verdict || got.Rewritten != want.Rewritten || got.ContextEmpty != want.ContextEmpty {
					t.Fatalf("step %d: got verdict %q rewritten %q context_empty %v; want %q %q %v", i, got.Verdict, got.Rewritten, got.ContextEmpty, want.Verdict, want.Rewritten, want.ContextEmpty)
				}
				var gotN, wantN [][2]string
				for _, n := range got.Notices {
					gotN = append(gotN, [2]string{n.ID, n.Status})
				}
				for _, n := range want.Notices {
					wantN = append(wantN, [2]string{n.ID, n.Status})
				}
				if !reflect.DeepEqual(gotN, wantN) {
					t.Fatalf("step %d: notices %v, want %v", i, gotN, wantN)
				}
			}
		})
	}
}

func TestCarriageVectors(t *testing.T) {
	var f struct {
		Unwrap []struct {
			Name   string `json:"name"`
			Text   string `json:"text"`
			Expect struct {
				V2     bool            `json:"v2"`
				Refuse string          `json:"refuse"`
				Wire   json.RawMessage `json:"wire"`
			} `json:"expect"`
		} `json:"unwrap_cases"`
		Consistency []struct {
			Name      string `json:"name"`
			Text      string `json:"text"`
			Transport struct {
				ID     string `json:"id"`
				Sender string `json:"sender"`
				Target string `json:"target"`
			} `json:"transport"`
			Expect struct {
				OK     bool   `json:"ok"`
				Refuse string `json:"refuse"`
			} `json:"expect"`
		} `json:"consistency_cases"`
	}
	load(t, "carriage.json", &f)
	var m struct {
		Cases []struct {
			Name        string   `json:"name"`
			Text        string   `json:"text"`
			LocalAgents []string `json:"local_agents"`
			Expect      struct {
				OK     bool   `json:"ok"`
				Refuse string `json:"refuse"`
			} `json:"expect"`
		} `json:"mailbox_cases"`
	}
	load(t, "carriage.json", &m)
	for _, c := range m.Cases {
		t.Run("mailbox/"+c.Name, func(t *testing.T) {
			_, wire, err := UnwrapCarriage(c.Text)
			if err != nil {
				t.Fatal(err)
			}
			err = CheckMailboxConsistency(wire, c.LocalAgents)
			if c.Expect.OK != (err == nil) || (!c.Expect.OK && CodeOf(err) != c.Expect.Refuse) {
				t.Fatalf("got %v, want ok %v refuse %q", err, c.Expect.OK, c.Expect.Refuse)
			}
		})
	}
	for _, c := range f.Unwrap {
		t.Run("unwrap/"+c.Name, func(t *testing.T) {
			v2, wire, err := UnwrapCarriage(c.Text)
			if v2 != c.Expect.V2 {
				t.Fatalf("v2 %v, want %v", v2, c.Expect.V2)
			}
			if c.Expect.Refuse != "" {
				if CodeOf(err) != c.Expect.Refuse {
					t.Fatalf("got %v, want refuse %s", err, c.Expect.Refuse)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if c.Expect.V2 {
				if got, want := canonValue(t, wire), canon(t, c.Expect.Wire); got != want {
					t.Fatalf("wire\n got %s\nwant %s", got, want)
				}
			}
		})
	}
	for _, c := range f.Consistency {
		t.Run("consistency/"+c.Name, func(t *testing.T) {
			_, wire, err := UnwrapCarriage(c.Text)
			if err != nil {
				t.Fatal(err)
			}
			err = CheckConsistency(wire, c.Transport.ID, c.Transport.Sender, c.Transport.Target)
			if c.Expect.OK != (err == nil) || (!c.Expect.OK && CodeOf(err) != c.Expect.Refuse) {
				t.Fatalf("got %v, want ok %v refuse %q", err, c.Expect.OK, c.Expect.Refuse)
			}
		})
	}
}

var _ = ed25519.PublicKeySize
