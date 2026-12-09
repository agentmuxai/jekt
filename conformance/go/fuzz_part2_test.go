// Copyright 2026, AgentMux Corp.
// SPDX-License-Identifier: MIT

package jektgo

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

// Fuzz targets for part 2: the notice parser, the carriage text, the identity card, the certificate and the verifier.
// Properties, not vectors: nothing panics, what parses parses back to the same text, and the verifier's answer is
// always one of the five statuses with a rewritten prompt that keeps every line that is not a notice. Seeds are the
// part-2 vectors and the shared hostile prompts of adapters/conformance/cases.json. Run one with
// `go test -run '^$' -fuzz '^FuzzParseNotice$' -fuzztime 60s`.

func hostilePrompts(tb testing.TB) []string {
	tb.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "adapters", "conformance", "cases.json"))
	if err != nil {
		tb.Fatal(err)
	}
	var f struct {
		Cases []struct {
			Prompt string `json:"prompt"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		tb.Fatal(err)
	}
	var out []string
	for _, c := range f.Cases {
		out = append(out, c.Prompt)
	}
	return out
}

func noticeKey() []byte {
	k, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	return k
}

func FuzzParseNotice(f *testing.F) {
	var n struct {
		Parse []struct {
			Line string `json:"line"`
		} `json:"parse_cases"`
	}
	vectorFile(f, "notice.json", &n)
	for _, c := range n.Parse {
		f.Add(c.Line)
	}
	for _, p := range hostilePrompts(f) {
		for _, line := range strings.Split(p, "\n") {
			f.Add(line)
		}
	}
	f.Fuzz(func(t *testing.T, line string) {
		n, ok := ParseNotice(line)
		if !ok {
			return
		}
		if utf8.RuneCountInString(line) > MaxNoticeChars || strings.ContainsAny(line, "\n\r") {
			t.Fatalf("parsed a line that is too long or has a line break: %q", line)
		}
		// What parses is exactly the canonical line: its text, ` mac=`, the MAC in canonical base64url, `]`.
		if rebuilt := n.Text + " mac=" + B64(n.MAC) + "]"; rebuilt != line {
			t.Fatalf("a parsed line does not rebuild to itself: %q vs %q", rebuilt, line)
		}
		for _, field := range []string{n.ID, n.From, n.Kind} {
			if field == "" || strings.ContainsAny(field, " =[]") {
				t.Fatalf("a notice field that breaks the grammar: %q in %q", field, line)
			}
		}
	})
}

func FuzzUnwrapCarriage(f *testing.F) {
	var c struct {
		Unwrap []struct {
			Text string `json:"text"`
		} `json:"unwrap_cases"`
	}
	vectorFile(f, "carriage.json", &c)
	for _, u := range c.Unwrap {
		f.Add(u.Text)
	}
	f.Fuzz(func(t *testing.T, text string) {
		v2, wire, err := UnwrapCarriage(text)
		if v2 != strings.HasPrefix(text, CarriagePrefix) {
			t.Fatalf("v2=%v for %q", v2, text)
		}
		if !v2 {
			if err != nil || wire != nil {
				t.Fatalf("a v1 text gave %v, %v", wire, err)
			}
			return
		}
		if err != nil {
			if CodeOf(err) != "malformed" {
				t.Fatalf("a v2 attempt refused with %q", CodeOf(err))
			}
			return
		}
		o, ok := asObject(wire)
		if !ok || o.M["envelope"] == nil || o.M["sig"] == nil {
			t.Fatalf("accepted a wire object with no envelope or sig: %q", text)
		}
	})
}

func FuzzParseCard(f *testing.F) {
	var c struct {
		Parse []struct {
			CardJSON string `json:"card_json"`
		} `json:"parse_cases"`
	}
	vectorFile(f, "fingerprint.json", &c)
	for _, p := range c.Parse {
		f.Add(p.CardJSON)
	}
	f.Fuzz(func(t *testing.T, card string) {
		if !ParseCard([]byte(card)) {
			return
		}
		v, err := ParseJSON([]byte(card))
		if err != nil {
			t.Fatalf("a card that parses as a card does not parse as JSON: %v", err)
		}
		fp, err := Fingerprint(v)
		if err != nil || len(fp) != 29 || strings.Count(fp, "-") != 4 {
			t.Fatalf("a fingerprint %q (%v) is not five groups of five", fp, err)
		}
		if !SameFingerprint(fp, strings.ToUpper(strings.ReplaceAll(fp, "-", ""))) {
			t.Fatalf("a fingerprint is not the same as itself typed in capitals without dashes")
		}
	})
}

func FuzzCheckCert(f *testing.F) {
	var c struct {
		Check []struct {
			Cert json.RawMessage `json:"cert"`
		} `json:"check_cases"`
	}
	vectorFile(f, "cert.json", &c)
	for _, x := range c.Check {
		f.Add([]byte(x.Cert))
	}
	pub := SeedKey(3).Public().(ed25519.PublicKey)
	f.Fuzz(func(t *testing.T, data []byte) {
		if v, err := ParseJSON(data); err == nil {
			_ = CheckCert(v, pub, "alice", KeyID(SeedKey(1).Public().(ed25519.PublicKey)))
		}
	})
}

func FuzzVerify(f *testing.F) {
	var s struct {
		Scenarios []struct {
			Steps []struct {
				Prompt string `json:"prompt"`
			} `json:"steps"`
		} `json:"scenarios"`
	}
	vectorFile(f, "verify.json", &s)
	for _, sc := range s.Scenarios {
		for _, st := range sc.Steps {
			f.Add(st.Prompt)
		}
	}
	for _, p := range hostilePrompts(f) {
		f.Add(p)
	}
	inst := InstanceID(SeedKey(3).Public().(ed25519.PublicKey))
	key := noticeKey()
	inbox := []InboxMessage{{ID: "msg-0000001", Name: "alice", Instance: inst, Kind: "work"}}
	f.Add(NoticeLine(key, NoticeLabel, "msg-0000001", "alice", inst, "work"))
	statuses := map[string]bool{"verified": true, "forged": true, "unknown": true, "replayed": true, "duplicate": true}
	f.Fuzz(func(t *testing.T, prompt string) {
		a := NewVerifier(key, inbox).Verify(prompt)
		inLines, outLines := strings.Split(prompt, "\n"), strings.Split(a.Rewritten, "\n")
		if len(inLines) != len(outLines) {
			t.Fatalf("the rewritten prompt has %d lines, the prompt %d", len(outLines), len(inLines))
		}
		notices := 0
		for i, line := range inLines {
			if _, ok := ParseNotice(line); ok {
				notices++
			} else if outLines[i] != line {
				t.Fatalf("a line that is not a notice was changed: %q -> %q", line, outLines[i])
			}
		}
		if notices != len(a.Notices) {
			t.Fatalf("%d notice lines but %d answers", notices, len(a.Notices))
		}
		allVerified, anyVerified := true, false
		for _, n := range a.Notices {
			if !statuses[n.Status] {
				t.Fatalf("status %q", n.Status)
			}
			allVerified = allVerified && n.Status == "verified"
			anyVerified = anyVerified || n.Status == "verified"
		}
		if a.ContextEmpty == anyVerified {
			t.Fatalf("context empty is %v but a notice is verified: %v", a.ContextEmpty, anyVerified)
		}
		switch a.Verdict {
		case "none":
			if notices != 0 || a.Rewritten != prompt || !a.ContextEmpty {
				t.Fatalf("verdict none with notices or a changed prompt")
			}
		case "verified":
			if !allVerified {
				t.Fatalf("verdict verified but not every notice is")
			}
		case "unverified":
			if allVerified {
				t.Fatalf("verdict unverified but every notice is verified")
			}
		default:
			t.Fatalf("verdict %q", a.Verdict)
		}
	})
}
