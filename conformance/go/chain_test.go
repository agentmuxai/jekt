// Copyright 2026, AgentMux Corp.
// SPDX-License-Identifier: MIT

package jektgo

import (
	"encoding/json"
	"testing"
)

func mustParse(t *testing.T, raw []byte) Value {
	t.Helper()
	v, err := ParseJSON(raw)
	if err != nil {
		t.Fatalf("parse %s: %v", raw, err)
	}
	return v
}

type chainSource struct {
	Agent string `json:"agent"`
	From  string `json:"from"`
	On    string `json:"on"`
	Text  string `json:"text"`
	Seen  string `json:"seen"`
	Msg   string `json:"msg"`
	To    string `json:"to"`
	At    int64  `json:"at"`
}

func (s chainSource) link() LinkSource {
	return LinkSource{Agent: s.Agent, From: s.From, On: s.On, Text: s.Text, Seen: s.Seen, Msg: s.Msg, To: s.To, At: s.At}
}

func rawPresent(r json.RawMessage) bool { return len(r) > 0 && string(r) != "null" }

func TestChainCases(t *testing.T) {
	var f struct {
		Keys  keySet `json:"keys"`
		Cases []struct {
			Name     string `json:"name"`
			Receiver struct {
				Now     int64    `json:"now"`
				Skew    int64    `json:"skew_secs"`
				Known   []string `json:"known_instances"`
				RootKey *string  `json:"root_key"`
			} `json:"receiver"`
			Envelope json.RawMessage `json:"envelope"`
			Expect   struct {
				ChainError *string `json:"chain_error"`
				Status     *string `json:"status"`
				Path       string  `json:"path"`
				RootStatus *string `json:"root_status"`
				Words      *string `json:"words"`
				Refusal    *string `json:"refusal"`
			} `json:"expect"`
		} `json:"cases"`
	}
	load(t, "chain.json", &f)
	if len(f.Cases) == 0 {
		t.Fatal("no cases")
	}
	same := func(t *testing.T, what, got string, want *string) {
		t.Helper()
		w := ""
		if want != nil {
			w = *want
		}
		if got != w {
			t.Errorf("%s: got %q, want %q", what, got, w)
		}
	}
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			env, ok := asObject(mustParse(t, c.Envelope))
			if !ok {
				t.Fatal("envelope is not an object")
			}
			r := ChainReceiver{Now: c.Receiver.Now, Skew: c.Receiver.Skew, Known: map[string]bool{}}
			for _, id := range c.Receiver.Known {
				r.Known[id] = true
			}
			if c.Receiver.RootKey != nil {
				r.RootKey = f.Keys.pub(t, *c.Receiver.RootKey)
			}
			got := ReceiveChain(env, r)
			same(t, "chain_error", got.ChainError, c.Expect.ChainError)
			same(t, "status", got.Status, c.Expect.Status)
			if got.Path != c.Expect.Path {
				t.Errorf("path: got %q, want %q", got.Path, c.Expect.Path)
			}
			same(t, "root_status", got.RootStatus, c.Expect.RootStatus)
			same(t, "refusal", got.Refusal, c.Expect.Refusal)
			switch {
			case got.Words == nil && c.Expect.Words != nil:
				t.Errorf("words: none, want %q", *c.Expect.Words)
			case got.Words != nil && c.Expect.Words == nil:
				t.Errorf("words: %q, want none", *got.Words)
			case got.Words != nil && *got.Words != *c.Expect.Words:
				t.Errorf("words: got %q, want %q", *got.Words, *c.Expect.Words)
			}
		})
	}
}

func TestChainPaths(t *testing.T) {
	var f struct {
		Cases []struct {
			Name   string  `json:"name"`
			Person *string `json:"person"`
			Agents []struct {
				Name   string `json:"name"`
				Proven bool   `json:"proven"`
			} `json:"agents"`
			Expect string `json:"expect"`
		} `json:"path_cases"`
	}
	load(t, "chain.json", &f)
	if len(f.Cases) == 0 {
		t.Fatal("no path cases")
	}
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			var agents []PathAgent
			for _, a := range c.Agents {
				agents = append(agents, PathAgent{Name: a.Name, Proven: a.Proven})
			}
			if got := PathText(c.Person, agents); got != c.Expect {
				t.Errorf("got %q, want %q", got, c.Expect)
			}
		})
	}
}

func TestChainSign(t *testing.T) {
	var f struct {
		Keys  keySet `json:"keys"`
		Cases []struct {
			Name       string      `json:"name"`
			SigningKey string      `json:"signing_key"`
			Source     chainSource `json:"source"`
			Prev       string      `json:"prev"`
			Expect     struct {
				SignedBytes string          `json:"signed_bytes_utf8"`
				Link        json.RawMessage `json:"link"`
			} `json:"expect"`
		} `json:"sign_cases"`
	}
	load(t, "chain.json", &f)
	if len(f.Cases) == 0 {
		t.Fatal("no sign cases")
	}
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			signed, link, err := SignLink(c.Source.link(), c.Prev, f.Keys.priv(t, c.SigningKey))
			if err != nil {
				t.Fatal(err)
			}
			if string(signed) != c.Expect.SignedBytes {
				t.Errorf("signed bytes\n got %q\nwant %q", signed, c.Expect.SignedBytes)
			}
			if got, want := canonValue(t, link), canon(t, c.Expect.Link); got != want {
				t.Errorf("link\n got %s\nwant %s", got, want)
			}
		})
	}
}

func TestChainExtend(t *testing.T) {
	var f struct {
		Keys  keySet `json:"keys"`
		Cases []struct {
			Name       string `json:"name"`
			SigningKey string `json:"signing_key"`
			Prior      struct {
				Chain json.RawMessage `json:"chain"`
				Quote json.RawMessage `json:"quote"`
			} `json:"prior"`
			Source chainSource `json:"source"`
			Expect struct {
				Chain json.RawMessage `json:"chain"`
				Error string          `json:"error"`
			} `json:"expect"`
		} `json:"extend_cases"`
	}
	load(t, "chain.json", &f)
	if len(f.Cases) == 0 {
		t.Fatal("no extend cases")
	}
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			var priorChain, priorQuote Value
			if rawPresent(c.Prior.Chain) {
				priorChain = mustParse(t, c.Prior.Chain)
			}
			if rawPresent(c.Prior.Quote) {
				priorQuote = mustParse(t, c.Prior.Quote)
			}
			got, err := ExtendChain(priorChain, priorQuote, c.Source.link(), f.Keys.priv(t, c.SigningKey))
			if c.Expect.Error != "" {
				if CodeOf(err) != c.Expect.Error {
					t.Fatalf("got %v, %v; want error %s", got, err, c.Expect.Error)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if g, w := canonValue(t, got), canon(t, c.Expect.Chain); g != w {
				t.Errorf("chain\n got %s\nwant %s", g, w)
			}
			if _, perr := ParseChain(got); perr != nil {
				t.Fatalf("the extended chain does not parse: %v", perr)
			}
		})
	}
}

func TestChainWithhold(t *testing.T) {
	var f struct {
		Cases []struct {
			Name   string          `json:"name"`
			Chain  json.RawMessage `json:"chain"`
			Expect json.RawMessage `json:"expect"`
		} `json:"withhold_cases"`
	}
	load(t, "chain.json", &f)
	if len(f.Cases) == 0 {
		t.Fatal("no withhold cases")
	}
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			got, err := WithholdRoot(mustParse(t, c.Chain))
			if err != nil {
				t.Fatal(err)
			}
			if !rawPresent(c.Expect) {
				if got != nil {
					t.Fatalf("got %s, want nothing", canonValue(t, got))
				}
				return
			}
			if got == nil {
				t.Fatal("got nothing")
			}
			if g, w := canonValue(t, got), canon(t, c.Expect); g != w {
				t.Errorf("got %s\nwant %s", g, w)
			}
		})
	}
}
