// Copyright 2026, AgentMux Corp.
// SPDX-License-Identifier: MIT

package jektgo

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// The fuzz targets check properties, not vectors: nothing panics, every
// refusal carries a code the specification defines, and canonical bytes are stable
// (canonicalising the canonical bytes changes nothing). Run one with, for
// example, `go test -fuzz=FuzzCanonical -fuzztime=30s`. Without -fuzz, `go test`
// runs each target over its seed corpus, which is every wire message, receipt,
// quote and canonical input in vectors/.

func vectorFile(tb testing.TB, name string, into any) {
	tb.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "vectors", name))
	if err != nil {
		tb.Fatal(err)
	}
	if err := json.Unmarshal(b, into); err != nil {
		tb.Fatal(name, err)
	}
}

// fuzzKey is the key every fuzz target verifies under (seed byte 1, the vectors' "agent" key).
func fuzzKey() ed25519.PublicKey { return SeedKey(1).Public().(ed25519.PublicKey) }

func FuzzCanonical(f *testing.F) {
	var c struct {
		Cases []struct {
			InputJSON string `json:"input_json"`
		} `json:"cases"`
	}
	vectorFile(f, "canonical.json", &c)
	for _, x := range c.Cases {
		f.Add([]byte(x.InputJSON))
	}
	f.Add([]byte(`{"a":[1,{"b":"😀"}],"שׁ":null}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		v, err := ParseJSON(data)
		if err != nil {
			if CodeOf(err) == "" || CodeOf(err) == "error" {
				t.Fatalf("a parse failure with no code: %v", err)
			}
			return
		}
		first, err := Canonical(v)
		if err != nil {
			// A value nested deeper than the specification allows parses (up to the parser's own bound) and is refused here.
			if CodeOf(err) != "too_deep" {
				t.Fatalf("a parsed value that cannot be canonicalised: %v", err)
			}
			return
		}
		again, err := ParseJSON(first)
		if err != nil {
			t.Fatalf("canonical bytes %q do not parse: %v", first, err)
		}
		if !reflect.DeepEqual(v, again) {
			t.Fatalf("canonical bytes %q parse to a different value", first)
		}
		second, err := Canonical(again)
		if err != nil || !bytes.Equal(first, second) {
			t.Fatalf("canonical bytes are not stable: %q then %q (%v)", first, second, err)
		}
	})
}

func FuzzVerifyEnvelope(f *testing.F) {
	var e struct {
		Cases []struct {
			Wire json.RawMessage `json:"wire"`
		} `json:"verify_cases"`
	}
	vectorFile(f, "envelope.json", &e)
	for _, c := range e.Cases {
		f.Add([]byte(c.Wire))
	}
	pub := fuzzKey()
	f.Fuzz(func(t *testing.T, data []byte) {
		hash, err := VerifyEnvelope(data, pub, 1790000000, Params{Skew: 300, Window: 2100})
		if err == nil {
			if hash == "" {
				t.Fatal("accepted with no hash")
			}
			return
		}
		if !RefusalCodes[CodeOf(err)] {
			t.Fatalf("refused with %q, which is not a code of spec section 9", CodeOf(err))
		}
	})
}

func FuzzVerifyReceipt(f *testing.F) {
	var r struct {
		Cases []struct {
			Wire json.RawMessage `json:"wire"`
		} `json:"verify_cases"`
	}
	vectorFile(f, "receipt.json", &r)
	for _, c := range r.Cases {
		f.Add([]byte(c.Wire))
	}
	pub := SeedKey(4).Public().(ed25519.PublicKey)
	f.Fuzz(func(t *testing.T, data []byte) {
		err := VerifyReceipt(data, pub, "yw4ub3j7mxbzdfs55auv7rosl4", "msg-0000001", "RDF5qMYynEjU2WjigrQtA9CFKE-oRM6Uekunc_cI2CQ")
		switch CodeOf(err) {
		case "", "malformed", "signature_invalid", "wrong_message":
		default:
			t.Fatalf("a receipt refused with %q", CodeOf(err))
		}
	})
}

func FuzzCheckQuote(f *testing.F) {
	var q struct {
		Cases []struct {
			Quote json.RawMessage `json:"quote"`
		} `json:"check_cases"`
	}
	vectorFile(f, "quote.json", &q)
	for _, c := range q.Cases {
		f.Add([]byte(c.Quote))
	}
	pub := SeedKey(3).Public().(ed25519.PublicKey)
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, key := range []ed25519.PublicKey{pub, nil} {
			switch got := CheckQuote(data, key, "msg-0000001", "bob", 1790000000, 300); got {
			case QuoteAttested, QuoteStale, QuoteUnattest, QuoteInvalid:
			default:
				t.Fatalf("a quote status of %q", got)
			}
		}
	})
}
