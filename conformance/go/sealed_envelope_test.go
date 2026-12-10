// Copyright 2026, AgentMux Corp.
// SPDX-License-Identifier: MIT

package jektgo

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"
)

// The envelope of a vector's sealed body: `sealed_basic` of seal.json, whose binding names the vectors' agent key, signed here
// and read as a receiver reads it (part 5, section 4).
func TestSealedEnvelope(t *testing.T) {
	var f struct {
		Keys  map[string]sealKey `json:"keys"`
		Cases []struct {
			Name  string `json:"name"`
			Input struct {
				Sealed  map[string]string `json:"sealed"`
				Binding struct {
					Created    int64  `json:"created"`
					FromKey    string `json:"from_key"`
					ID         string `json:"id"`
					ToAgent    string `json:"to_agent"`
					ToInstance string `json:"to_instance"`
				} `json:"binding"`
			} `json:"input"`
			Expect struct {
				Text string `json:"text"`
			} `json:"expect"`
		} `json:"cases"`
	}
	load(t, "seal.json", &f)
	c := f.Cases[0]
	if c.Name != "sealed_basic" {
		t.Fatalf("first case is %q", c.Name)
	}
	b := c.Input.Binding
	priv := SeedKey(1)
	pub := priv.Public().(ed25519.PublicKey)
	if KeyID(pub) != b.FromKey {
		t.Fatalf("the vector's sender is not seed 1")
	}
	secret, err := hex.DecodeString(f.Keys["install"].SealSecretHex)
	if err != nil {
		t.Fatal(err)
	}
	envelope := func(body any, toInstance string) []byte {
		to := map[string]any{"agent": b.ToAgent}
		if toInstance != "" {
			to["instance"] = toInstance
		}
		raw, err := json.Marshal(map[string]any{
			"v": 2, "id": b.ID, "created": b.Created, "to": to, "body": body,
			"from": map[string]any{"agent": "alice", "key": b.FromKey, "instance": f.Keys["other_install"].InstanceID},
			"kind": "work", "reply": "optional", "priority": "normal", "tier": "info",
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	verify := func(raw []byte) (Value, error) {
		_, _, wire, err := SignEnvelope(raw, priv)
		if err != nil {
			t.Fatal(err)
		}
		text, err := Canonical(wire)
		if err != nil {
			t.Fatal(err)
		}
		_, err = VerifyEnvelope(text, pub, b.Created, Params{Skew: 300, Window: 2100})
		w, _ := asObject(wire)
		return w.M["envelope"], err
	}
	sealed := map[string]any{"sealed": c.Input.Sealed}

	env, err := verify(envelope(sealed, b.ToInstance))
	if err != nil {
		t.Fatalf("a sealed envelope is refused: %v", err)
	}
	if text, err := OpenBody(env, secret); err != nil || text != c.Expect.Text {
		t.Fatalf("opened %q, %v", text, err)
	}

	with := func(name string, value any) map[string]any {
		m := map[string]any{}
		for k, v := range c.Input.Sealed {
			m[k] = v
		}
		m[name] = value
		return map[string]any{"sealed": m}
	}
	for _, x := range []struct {
		name, to, want string
		body           any
	}{
		{"no to.instance", "", "malformed", sealed},
		{"another to.instance", f.Keys["other_install"].InstanceID, "malformed", sealed},
		{"another alg", b.ToInstance, "unsupported_body", with("alg", "other")},
		{"a fifth member", b.ToInstance, "unsupported_body", with("more", "x")},
		{"a member that is not a string", b.ToInstance, "unsupported_body", with("ct", 1)},
		{"text beside sealed", b.ToInstance, "unsupported_body", map[string]any{"text": "x", "sealed": c.Input.Sealed}},
	} {
		if _, err := verify(envelope(x.body, x.to)); CodeOf(err) != x.want {
			t.Errorf("%s: got %q, want %q", x.name, CodeOf(err), x.want)
		}
	}
}

func TestCardSealKey(t *testing.T) {
	pub := SeedKey(3).Public().(ed25519.PublicKey)
	three := fmt.Sprintf(`"name":"bob","instance":%q,"key":%q`, InstanceID(pub), B64(pub))
	own := B64(make([]byte, 32))
	for _, x := range []struct{ name, card, want string }{
		{"no seal_key", "{" + three + "}", B64(SealKeyOfInstance(pub))},
		{"a seal_key", "{" + three + `,"seal_key":"` + own + `"}`, own},
	} {
		got, ok := CardSealKey([]byte(x.card))
		if !ok || B64(got) != x.want || !ParseCard([]byte(x.card)) {
			t.Errorf("%s: %q %v", x.name, B64(got), ok)
		}
	}
	for name, extra := range map[string]string{
		"a short seal_key":         `,"seal_key":"AAAA"`,
		"a padded seal_key":        `,"seal_key":"` + own + `="`,
		"a seal_key not a string":  `,"seal_key":1`,
		"another member":           `,"other":"x"`,
		"seal_key and another one": `,"seal_key":"` + own + `","other":"x"`,
	} {
		if ParseCard([]byte("{" + three + extra + "}")) {
			t.Errorf("%s: accepted", name)
		}
	}
}
