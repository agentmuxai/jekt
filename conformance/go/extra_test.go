// Copyright 2026, AgentMux Corp.
// SPDX-License-Identifier: MIT

package jektgo

import "testing"

// Cases the published vectors do not cover, found by the differential fuzz against jekt-core.
func TestNegativeZeroIsRefused(t *testing.T) {
	for _, in := range []string{"-0", "[1,-0]", `{"a":-0}`} {
		if _, err := CanonicalJSON([]byte(in)); CodeOf(err) != "not_an_integer" {
			t.Errorf("%s: got %v, want not_an_integer", in, err)
		}
	}
	if got, err := CanonicalJSON([]byte("[0,-1,10]")); err != nil || string(got) != "[0,-1,10]" {
		t.Errorf("got %q, %v", got, err)
	}
}
