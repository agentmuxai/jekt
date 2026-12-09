// Copyright 2026, AgentMux Corp.
// SPDX-License-Identifier: MIT

package jektgo

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type keyEntry struct {
	SeedByte   byte   `json:"seed_byte"`
	PublicKey  string `json:"public_key_b64url"`
	KeyID      string `json:"key_id"`
	InstanceID string `json:"instance_id"`
}

type keySet map[string]keyEntry

func load(t *testing.T, name string, into any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "vectors", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, into); err != nil {
		t.Fatal(name, err)
	}
}

func (ks keySet) priv(t *testing.T, name string) ed25519.PrivateKey {
	t.Helper()
	k, ok := ks[name]
	if !ok {
		t.Fatalf("no key %q in the vector's keys", name)
	}
	return SeedKey(k.SeedByte)
}

func (ks keySet) pub(t *testing.T, name string) ed25519.PublicKey {
	t.Helper()
	return ks.priv(t, name).Public().(ed25519.PublicKey)
}

// canon re-serialises JSON text through the canonicaliser so two documents compare as values.
func canon(t *testing.T, raw []byte) string {
	t.Helper()
	c, err := CanonicalJSON(raw)
	if err != nil {
		t.Fatalf("canonical of %s: %v", raw, err)
	}
	return string(c)
}

func canonValue(t *testing.T, v Value) string {
	t.Helper()
	c, err := Canonical(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(c)
}

func TestKeyDerivations(t *testing.T) {
	var f struct {
		Keys keySet `json:"keys"`
	}
	load(t, "envelope.json", &f)
	for name, k := range f.Keys {
		pub := f.Keys.pub(t, name)
		if got := B64(pub); got != k.PublicKey {
			t.Errorf("%s: public key %s, vector says %s", name, got, k.PublicKey)
		}
		if got := KeyID(pub); got != k.KeyID {
			t.Errorf("%s: key id %s, vector says %s", name, got, k.KeyID)
		}
		if k.InstanceID != "" {
			h := sha256.Sum256(pub)
			got := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(h[:16]))
			if got != k.InstanceID {
				t.Errorf("%s: instance id %s, vector says %s", name, got, k.InstanceID)
			}
		}
	}
}

func TestCanonical(t *testing.T) {
	var f struct {
		Cases []struct {
			Name      string `json:"name"`
			InputJSON string `json:"input_json"`
			Expect    struct {
				Canonical *string `json:"canonical"`
				Error     string  `json:"error"`
			} `json:"expect"`
		} `json:"cases"`
	}
	load(t, "canonical.json", &f)
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			got, err := CanonicalJSON([]byte(c.InputJSON))
			if c.Expect.Canonical != nil {
				if err != nil || string(got) != *c.Expect.Canonical {
					t.Fatalf("got %q, %v; want %q", got, err, *c.Expect.Canonical)
				}
				return
			}
			if CodeOf(err) != c.Expect.Error {
				t.Fatalf("got %q, %v; want error %s", got, err, c.Expect.Error)
			}
		})
	}
}

type expectOK struct {
	OK           bool   `json:"ok"`
	EnvelopeHash string `json:"envelope_hash"`
	Refuse       string `json:"refuse"`
	Error        string `json:"error"`
}

func TestEnvelopeSign(t *testing.T) {
	var f struct {
		Keys  keySet `json:"keys"`
		Cases []struct {
			Name       string          `json:"name"`
			SigningKey string          `json:"signing_key"`
			Envelope   json.RawMessage `json:"envelope"`
			Expect     struct {
				SignedBytes string          `json:"signed_bytes_utf8"`
				Hash        string          `json:"envelope_hash"`
				Wire        json.RawMessage `json:"wire"`
			} `json:"expect"`
		} `json:"sign_cases"`
	}
	load(t, "envelope.json", &f)
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			signed, hash, wire, err := SignEnvelope(c.Envelope, f.Keys.priv(t, c.SigningKey))
			if err != nil {
				t.Fatal(err)
			}
			if string(signed) != c.Expect.SignedBytes {
				t.Errorf("signed bytes\n got %q\nwant %q", signed, c.Expect.SignedBytes)
			}
			if hash != c.Expect.Hash {
				t.Errorf("hash %s, want %s", hash, c.Expect.Hash)
			}
			if got, want := canonValue(t, wire), canon(t, c.Expect.Wire); got != want {
				t.Errorf("wire\n got %s\nwant %s", got, want)
			}
		})
	}
}

func TestEnvelopeVerify(t *testing.T) {
	var f struct {
		Keys   keySet `json:"keys"`
		Skew   int64  `json:"skew_secs"`
		Window int64  `json:"window_secs"`
		Cases  []struct {
			Name         string          `json:"name"`
			VerifyingKey string          `json:"verifying_key"`
			Now          int64           `json:"now"`
			Wire         json.RawMessage `json:"wire"`
			Expect       expectOK        `json:"expect"`
		} `json:"verify_cases"`
	}
	load(t, "envelope.json", &f)
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			hash, err := VerifyEnvelope(c.Wire, f.Keys.pub(t, c.VerifyingKey), c.Now, Params{Skew: f.Skew, Window: f.Window})
			if c.Expect.OK {
				if err != nil || hash != c.Expect.EnvelopeHash {
					t.Fatalf("got %q, %v; want ok %s", hash, err, c.Expect.EnvelopeHash)
				}
				return
			}
			if CodeOf(err) != c.Expect.Refuse {
				t.Fatalf("got %q, %v; want refuse %s", hash, err, c.Expect.Refuse)
			}
		})
	}
}

func TestReceipts(t *testing.T) {
	var f struct {
		Keys keySet `json:"keys"`
		Sign []struct {
			Name       string          `json:"name"`
			SigningKey string          `json:"signing_key"`
			Receipt    json.RawMessage `json:"receipt"`
			Expect     struct {
				SignedBytes string          `json:"signed_bytes_utf8"`
				Wire        json.RawMessage `json:"wire"`
			} `json:"expect"`
		} `json:"sign_cases"`
		Verify []struct {
			Name         string          `json:"name"`
			VerifyingKey string          `json:"verifying_key"`
			SentID       string          `json:"sent_id"`
			SentHash     string          `json:"sent_hash"`
			Wire         json.RawMessage `json:"wire"`
			Expect       expectOK        `json:"expect"`
		} `json:"verify_cases"`
	}
	load(t, "receipt.json", &f)
	for _, c := range f.Sign {
		t.Run("sign/"+c.Name, func(t *testing.T) {
			signed, wire, err := SignReceipt(c.Receipt, f.Keys.priv(t, c.SigningKey))
			if err != nil {
				t.Fatal(err)
			}
			if string(signed) != c.Expect.SignedBytes {
				t.Errorf("signed bytes\n got %q\nwant %q", signed, c.Expect.SignedBytes)
			}
			if got, want := canonValue(t, wire), canon(t, c.Expect.Wire); got != want {
				t.Errorf("wire\n got %s\nwant %s", got, want)
			}
		})
	}
	for _, c := range f.Verify {
		t.Run("verify/"+c.Name, func(t *testing.T) {
			err := VerifyReceipt(c.Wire, f.Keys.pub(t, c.VerifyingKey), f.Keys[c.VerifyingKey].InstanceID, c.SentID, c.SentHash)
			if c.Expect.OK {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if CodeOf(err) != c.Expect.Error {
				t.Fatalf("got %v; want error %s", err, c.Expect.Error)
			}
		})
	}
}

func TestQuotes(t *testing.T) {
	var f struct {
		Keys keySet `json:"keys"`
		Sign []struct {
			Name       string `json:"name"`
			SigningKey string `json:"signing_key"`
			Source     struct {
				Person   string `json:"person"`
				Agent    string `json:"agent"`
				At       int64  `json:"at"`
				Text     string `json:"text"`
				NonceHex string `json:"nonce_hex"`
				Msg      string `json:"msg"`
				To       string `json:"to"`
			} `json:"source"`
			Expect struct {
				SignedBytes string          `json:"signed_bytes_utf8"`
				Quote       json.RawMessage `json:"quote"`
			} `json:"expect"`
		} `json:"sign_cases"`
		Check []struct {
			Name        string          `json:"name"`
			InstanceKey *string         `json:"instance_key"`
			MsgID       string          `json:"msg_id"`
			ToAgent     string          `json:"to_agent"`
			Now         int64           `json:"now"`
			Skew        int64           `json:"skew_secs"`
			Quote       json.RawMessage `json:"quote"`
			Expect      string          `json:"expect"`
		} `json:"check_cases"`
	}
	load(t, "quote.json", &f)
	for _, c := range f.Sign {
		t.Run("sign/"+c.Name, func(t *testing.T) {
			nonce, err := hex.DecodeString(c.Source.NonceHex)
			if err != nil || len(nonce) != 16 {
				t.Fatal("bad nonce_hex", err)
			}
			src := QuoteSource{Person: c.Source.Person, Agent: c.Source.Agent, At: c.Source.At, Text: c.Source.Text, Msg: c.Source.Msg, To: c.Source.To}
			copy(src.Nonce[:], nonce)
			signed, quote, err := SignQuote(src, f.Keys.priv(t, c.SigningKey))
			if err != nil {
				t.Fatal(err)
			}
			if string(signed) != c.Expect.SignedBytes {
				t.Errorf("signed bytes\n got %q\nwant %q", signed, c.Expect.SignedBytes)
			}
			if got, want := canonValue(t, quote), canon(t, c.Expect.Quote); got != want {
				t.Errorf("quote\n got %s\nwant %s", got, want)
			}
		})
	}
	for _, c := range f.Check {
		t.Run("check/"+c.Name, func(t *testing.T) {
			var pub ed25519.PublicKey
			if c.InstanceKey != nil {
				pub = f.Keys.pub(t, *c.InstanceKey)
			}
			if got := CheckQuote(c.Quote, pub, c.MsgID, c.ToAgent, c.Now, c.Skew); got != c.Expect {
				t.Fatalf("got %s, want %s", got, c.Expect)
			}
		})
	}
}
