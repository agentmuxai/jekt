// Copyright 2026, AgentMux Corp.
// SPDX-License-Identifier: MIT

package jektgo

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"
)

func TestServiceVectors(t *testing.T) {
	type entry struct {
		Name    string   `json:"name"`
		Keys    []string `json:"keys"`
		Kinds   []string `json:"kinds"`
		MaxTier string   `json:"max_tier"`
		To      []string `json:"to"`
	}
	var f struct {
		Skew       int64              `json:"skew_secs"`
		Window     int64              `json:"window_secs"`
		Registries map[string][]entry `json:"registries"`
		Cases      []struct {
			Name     string          `json:"name"`
			Registry string          `json:"registry"`
			Seen     []string        `json:"seen_ids"`
			Now      int64           `json:"now"`
			Wire     json.RawMessage `json:"wire"`
			Expect   struct {
				Admitted *struct {
					Name string `json:"name"`
					Tier string `json:"tier"`
				} `json:"admitted"`
				Refuse string `json:"refuse"`
			} `json:"expect"`
		} `json:"cases"`
	}
	load(t, "service.json", &f)
	if len(f.Cases) < 20 {
		t.Fatalf("only %d cases", len(f.Cases))
	}
	registries := map[string][]ServiceEntry{}
	for name, entries := range f.Registries {
		registry := []ServiceEntry{}
		for _, e := range entries {
			se := ServiceEntry{Name: e.Name, Kinds: e.Kinds, MaxTier: e.MaxTier, To: e.To}
			for _, k := range e.Keys {
				pub, err := b64.DecodeString(k)
				if err != nil || len(pub) != ed25519.PublicKeySize {
					t.Fatalf("%s: bad key", name)
				}
				se.Keys = append(se.Keys, ed25519.PublicKey(pub))
			}
			registry = append(registry, se)
		}
		registries[name] = registry
	}
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			registry, ok := registries[c.Registry]
			if !ok {
				t.Fatalf("no registry %q", c.Registry)
			}
			seen := map[string]bool{}
			for _, id := range c.Seen {
				seen[id] = true
			}
			got, err := CheckService(c.Wire, registry, seen, c.Now, Params{Skew: f.Skew, Window: f.Window})
			if c.Expect.Admitted != nil {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				if got.Name != c.Expect.Admitted.Name || got.Tier != c.Expect.Admitted.Tier {
					t.Fatalf("admitted %+v, want %+v", got, *c.Expect.Admitted)
				}
				return
			}
			if code := CodeOf(err); code != c.Expect.Refuse {
				t.Fatalf("got %q, want %q", code, c.Expect.Refuse)
			}
		})
	}
}
