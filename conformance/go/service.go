// Copyright 2026, AgentMux Corp.
// SPDX-License-Identifier: MIT

package jektgo

import (
	"crypto/ed25519"
)

// MaxServiceNameChars is the longest name of a service (part 4, section 2).
const MaxServiceNameChars = 64

// validServiceName is 1 to 64 characters from a-z 0-9 . _ - .
func validServiceName(s string) bool {
	if len(s) < 1 || len(s) > MaxServiceNameChars {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// checkServiceFields applies what part 4 section 2 says an envelope from a service must and must not say: its name is a service
// name and is from.agent; it asks for no reply, takes no receipt and carries no quote; and it names `service` in `crit`. All
// of it is `malformed`.
func checkServiceFields(env *Object) error {
	name, has := str(env, "service")
	if !has {
		return nil
	}
	from, _ := asObject(env.M["from"])
	fromAgent, _ := str(from, "agent")
	reply, _ := str(env, "reply")
	_, hasReceipt := env.M["receipt"]
	_, hasQuote := env.M["quote"]
	if !validServiceName(name) || fromAgent != name || reply != "none" || hasReceipt || hasQuote {
		return fail("malformed")
	}
	if list, ok := env.M["crit"].([]Value); ok {
		for _, e := range list {
			if s, _ := e.(string); s == "service" {
				return nil
			}
		}
	}
	return fail("malformed")
}

// ServiceEntry is one service in a machine's registry (part 4, section 3).
type ServiceEntry struct {
	Name    string
	Keys    []ed25519.PublicKey
	Kinds   []string
	MaxTier string
	To      []string
}

// ServiceAdmitted is what a checked service envelope is admitted as: its name and the tier the receiver gives it.
type ServiceAdmitted struct {
	Name string
	Tier string
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// CheckService is what a receiver does with an envelope that names a service (part 4, section 4), in this order: the registry
// has an entry of that name and the envelope's from.key is one of its keys (`not_certified`); the envelope verifies with that
// key, with the field rules of section 2 among them; its kind and recipient are the entry's (`not_permitted`); and its id was
// not delivered before from this service (`replayed`). seen holds the ids already delivered.
func CheckService(wire []byte, registry []ServiceEntry, seen map[string]bool, now int64, p Params) (ServiceAdmitted, error) {
	w, err := ParseWire(wire)
	if err != nil {
		return ServiceAdmitted{}, fail("malformed")
	}
	wo, ok := asObject(w)
	if !ok {
		return ServiceAdmitted{}, fail("malformed")
	}
	env, ok := asObject(wo.M["envelope"])
	if !ok {
		return ServiceAdmitted{}, fail("malformed")
	}
	name, _ := str(env, "service")
	var entry *ServiceEntry
	for i := range registry {
		if registry[i].Name == name {
			entry = &registry[i]
		}
	}
	if entry == nil {
		return ServiceAdmitted{}, fail("not_certified")
	}
	from, _ := asObject(env.M["from"])
	fromKey, _ := str(from, "key")
	var key ed25519.PublicKey
	for _, k := range entry.Keys {
		if KeyID(k) == fromKey {
			key = k
		}
	}
	if key == nil {
		return ServiceAdmitted{}, fail("not_certified")
	}
	if _, err := VerifyEnvelope(wire, key, now, p); err != nil {
		return ServiceAdmitted{}, err
	}
	kind, _ := str(env, "kind")
	to, _ := asObject(env.M["to"])
	toAgent, _ := str(to, "agent")
	if !contains(entry.Kinds, kind) || !(contains(entry.To, "*") || contains(entry.To, toAgent)) {
		return ServiceAdmitted{}, fail("not_permitted")
	}
	if id, _ := str(env, "id"); seen[id] {
		return ServiceAdmitted{}, fail("replayed")
	}
	tier := entry.MaxTier
	if declared, _ := str(env, "tier"); declared == "sensitive" {
		tier = "sensitive"
	}
	return ServiceAdmitted{Name: name, Tier: tier}, nil
}
