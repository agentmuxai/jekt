// Copyright 2026, AgentMux Corp.
// SPDX-License-Identifier: MIT

package jektgo

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"testing"
)

type sealKey struct {
	SeedByte         *int   `json:"seed_byte"`
	PublicKey        string `json:"public_key_b64url"`
	InstanceID       string `json:"instance_id"`
	SealSecretHex    string `json:"seal_secret_hex"`
	SealPublicB64url string `json:"seal_public_b64url"`
}

func TestSealVectors(t *testing.T) {
	var f struct {
		Alg    string             `json:"alg"`
		Info   string             `json:"info_ascii"`
		Bucket int                `json:"bucket"`
		Keys   map[string]sealKey `json:"keys"`
		Cases  []struct {
			Name  string `json:"name"`
			Input struct {
				Sealed struct {
					Alg string `json:"alg"`
					To  string `json:"to"`
					Enc string `json:"enc"`
					Ct  string `json:"ct"`
				} `json:"sealed"`
				Binding struct {
					Created    int64  `json:"created"`
					FromKey    string `json:"from_key"`
					ID         string `json:"id"`
					ToAgent    string `json:"to_agent"`
					ToInstance string `json:"to_instance"`
				} `json:"binding"`
				Recipient string `json:"recipient"`
			} `json:"input"`
			Expect struct {
				Text            *string `json:"text"`
				Refuse          string  `json:"refuse"`
				CiphertextBytes *int    `json:"ciphertext_bytes"`
			} `json:"expect"`
		} `json:"cases"`
	}
	load(t, "seal.json", &f)
	if f.Alg != SealAlg || f.Info != string(sealInfo) || f.Bucket != SealBucket {
		t.Fatalf("constants: %q %q %d", f.Alg, f.Info, f.Bucket)
	}
	secrets := map[string][]byte{}
	for name, k := range f.Keys {
		secret, err := hex.DecodeString(k.SealSecretHex)
		if err != nil || len(secret) != 32 {
			t.Fatalf("%s: bad secret", name)
		}
		secrets[name] = secret
		if k.SeedByte == nil {
			continue
		}
		// What an install is sealed to, and with, derives from its Ed25519 key and seed (part 5, section 2).
		seed := bytes.Repeat([]byte{byte(*k.SeedByte)}, 32)
		if got := SealSecretFromSeed(seed); !bytes.Equal(got, secret) {
			t.Errorf("%s: secret from the seed\n got %x\nwant %x", name, got, secret)
		}
		pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		if got := B64(SealKeyOfInstance(pub)); got != k.SealPublicB64url {
			t.Errorf("%s: seal key of the install key\n got %s\nwant %s", name, got, k.SealPublicB64url)
		}
		if got := KeyID(pub); got == "" || B64(pub) != k.PublicKey {
			t.Errorf("%s: public key", name)
		}
	}
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			secret, ok := secrets[c.Input.Recipient]
			if !ok {
				t.Fatalf("no key %q", c.Input.Recipient)
			}
			s := Sealed{Alg: c.Input.Sealed.Alg, To: c.Input.Sealed.To, Enc: c.Input.Sealed.Enc, Ct: c.Input.Sealed.Ct}
			b := SealBinding{Created: c.Input.Binding.Created, FromKey: c.Input.Binding.FromKey, ID: c.Input.Binding.ID, ToAgent: c.Input.Binding.ToAgent, ToInstance: c.Input.Binding.ToInstance}
			text, err := OpenSealed(s, b, secret)
			if c.Expect.Text != nil {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				if text != *c.Expect.Text {
					t.Fatalf("got %q, want %q", text, *c.Expect.Text)
				}
				if c.Expect.CiphertextBytes != nil {
					ct, err := b64.DecodeString(s.Ct)
					if err != nil || len(ct) != *c.Expect.CiphertextBytes {
						t.Fatalf("ciphertext of %d bytes (%v), want %d", len(ct), err, *c.Expect.CiphertextBytes)
					}
				}
				return
			}
			if got := CodeOf(err); got != c.Expect.Refuse {
				t.Fatalf("got %q (%q), want %q", got, text, c.Expect.Refuse)
			}
		})
	}
}
