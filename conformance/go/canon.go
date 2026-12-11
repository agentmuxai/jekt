// Copyright 2026, AgentMux Corp.
// SPDX-License-Identifier: MIT

// Package jektgo is an independent second implementation of the Jekt 2.0
// (spec/JEKT_V2_PART1_ENVELOPE.md), written from the specification text and the
// published vectors only. It exists so that a disagreement with the reference
// crate shows up as a spec bug or a code bug (spec section 13).
package jektgo

import (
	"sort"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// Value is a parsed JSON value: nil, bool, string, int64, []Value or *Object.
type Value any

// Object is a JSON object. Member order is not kept: canonical bytes sort them.
type Object struct {
	M map[string]Value
}

// Error carries one of the specification's refusal or canonicalisation codes.
type Error struct{ Code string }

func (e *Error) Error() string { return e.Code }

func fail(code string) error { return &Error{Code: code} }

// CodeOf returns the code of err, or "" when err is nil or carries none.
func CodeOf(err error) string {
	if e, ok := err.(*Error); ok {
		return e.Code
	}
	if err == nil {
		return ""
	}
	return "error"
}

// MaxSafeInt is 2^53 - 1: the specification allows integers only, and only in the range
// every JSON implementation reads back exactly.
const MaxSafeInt = 9007199254740991

// MaxDepth is how many levels of containers a JSON value may nest (spec 5.1).
const MaxDepth = 32

// maxParseDepth bounds what a parser reads at all (spec 5.3: a receiver MUST bound what it parses). It is above
// MaxDepth so that a value nested too deeply to canonicalise is refused where the specification's order puts that refusal.
const maxParseDepth = 128

type parser struct {
	b     []byte
	i     int
	depth int
	loose bool
}

// badNumber stands for a number the specification cannot write: it is only made by ParseWire, so the checks that come
// before the canonical bytes can run on a message that holds one; Canonical refuses it with Code.
type badNumber struct{ Code string }

// ParseJSON parses one JSON document in the specification's subset: UTF-8, integers
// only, no duplicate member names, no lone surrogate escapes.
func ParseJSON(b []byte) (Value, error) { return parse(b, false) }

// ParseWire is ParseJSON for a received message: a number that is not an integer
// (a fraction, an exponent, "-0", beyond 2^53 - 1) is kept as a value that
// Canonical refuses, not refused at once, so the version and key checks that
// the specification puts before the canonical bytes (5.3, "Which reason is reported")
// still run first.
func ParseWire(b []byte) (Value, error) { return parse(b, true) }

func parse(b []byte, loose bool) (Value, error) {
	if !utf8.Valid(b) {
		return nil, fail("invalid_utf8")
	}
	p := &parser{b: b, loose: loose}
	p.space()
	v, err := p.value()
	if err != nil {
		return nil, err
	}
	p.space()
	if p.i != len(p.b) {
		return nil, fail("syntax")
	}
	return v, nil
}

func (p *parser) space() {
	for p.i < len(p.b) {
		switch p.b[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *parser) value() (Value, error) {
	if p.i >= len(p.b) {
		return nil, fail("syntax")
	}
	switch c := p.b[p.i]; {
	case c == '{':
		return p.object()
	case c == '[':
		return p.array()
	case c == '"':
		return p.str()
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	case p.lit("true"):
		return true, nil
	case p.lit("false"):
		return false, nil
	case p.lit("null"):
		return nil, nil
	}
	return nil, fail("syntax")
}

func (p *parser) lit(word string) bool {
	if len(p.b)-p.i >= len(word) && string(p.b[p.i:p.i+len(word)]) == word {
		p.i += len(word)
		return true
	}
	return false
}

func (p *parser) object() (Value, error) {
	p.depth++
	defer func() { p.depth-- }()
	if p.depth > maxParseDepth {
		return nil, fail("too_deep")
	}
	p.i++
	o := &Object{M: map[string]Value{}}
	p.space()
	if p.i < len(p.b) && p.b[p.i] == '}' {
		p.i++
		return o, nil
	}
	for {
		p.space()
		if p.i >= len(p.b) || p.b[p.i] != '"' {
			return nil, fail("syntax")
		}
		k, err := p.str()
		if err != nil {
			return nil, err
		}
		name := k.(string)
		if _, dup := o.M[name]; dup {
			return nil, fail("duplicate_member")
		}
		p.space()
		if p.i >= len(p.b) || p.b[p.i] != ':' {
			return nil, fail("syntax")
		}
		p.i++
		p.space()
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		o.M[name] = v
		p.space()
		if p.i >= len(p.b) {
			return nil, fail("syntax")
		}
		switch p.b[p.i] {
		case ',':
			p.i++
		case '}':
			p.i++
			return o, nil
		default:
			return nil, fail("syntax")
		}
	}
}

func (p *parser) array() (Value, error) {
	p.depth++
	defer func() { p.depth-- }()
	if p.depth > maxParseDepth {
		return nil, fail("too_deep")
	}
	p.i++
	out := []Value{}
	p.space()
	if p.i < len(p.b) && p.b[p.i] == ']' {
		p.i++
		return out, nil
	}
	for {
		p.space()
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		out = append(out, v)
		p.space()
		if p.i >= len(p.b) {
			return nil, fail("syntax")
		}
		switch p.b[p.i] {
		case ',':
			p.i++
		case ']':
			p.i++
			return out, nil
		default:
			return nil, fail("syntax")
		}
	}
}

func hex4(b []byte) (rune, bool) {
	if len(b) < 4 {
		return 0, false
	}
	var r rune
	for _, c := range b[:4] {
		r <<= 4
		switch {
		case c >= '0' && c <= '9':
			r |= rune(c - '0')
		case c >= 'a' && c <= 'f':
			r |= rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			r |= rune(c-'A') + 10
		default:
			return 0, false
		}
	}
	return r, true
}

func (p *parser) str() (Value, error) {
	p.i++ // opening quote
	var out []byte
	for {
		if p.i >= len(p.b) {
			return nil, fail("syntax")
		}
		c := p.b[p.i]
		switch {
		case c == '"':
			p.i++
			return string(out), nil
		case c < 0x20:
			return nil, fail("syntax")
		case c != '\\':
			out = append(out, c)
			p.i++
			continue
		}
		p.i++
		if p.i >= len(p.b) {
			return nil, fail("syntax")
		}
		e := p.b[p.i]
		p.i++
		switch e {
		case '"', '\\', '/':
			out = append(out, e)
		case 'b':
			out = append(out, 8)
		case 't':
			out = append(out, 9)
		case 'n':
			out = append(out, 10)
		case 'f':
			out = append(out, 12)
		case 'r':
			out = append(out, 13)
		case 'u':
			r, ok := hex4(p.b[p.i:])
			if !ok {
				return nil, fail("syntax")
			}
			p.i += 4
			if r >= 0xD800 && r <= 0xDBFF {
				if p.i+6 > len(p.b) || p.b[p.i] != '\\' || p.b[p.i+1] != 'u' {
					return nil, fail("lone_surrogate")
				}
				lo, ok := hex4(p.b[p.i+2:])
				if !ok || lo < 0xDC00 || lo > 0xDFFF {
					return nil, fail("lone_surrogate")
				}
				p.i += 6
				r = utf16.DecodeRune(r, lo)
			} else if r >= 0xDC00 && r <= 0xDFFF {
				return nil, fail("lone_surrogate")
			}
			out = utf8.AppendRune(out, r)
		default:
			return nil, fail("syntax")
		}
	}
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func (p *parser) number() (Value, error) {
	start := p.i
	neg := false
	if p.b[p.i] == '-' {
		neg = true
		p.i++
	}
	if p.i >= len(p.b) || !isDigit(p.b[p.i]) {
		return nil, fail("syntax")
	}
	if p.b[p.i] == '0' {
		p.i++
		if p.i < len(p.b) && isDigit(p.b[p.i]) {
			return nil, fail("syntax")
		}
	} else {
		for p.i < len(p.b) && isDigit(p.b[p.i]) {
			p.i++
		}
	}
	intEnd := p.i
	if p.i < len(p.b) && (p.b[p.i] == '.' || p.b[p.i] == 'e' || p.b[p.i] == 'E') {
		if !p.loose {
			return nil, fail("not_an_integer")
		}
		if err := p.skipFractionAndExponent(); err != nil {
			return nil, err
		}
		return badNumber{Code: "not_an_integer"}, nil
	}
	digits := p.b[start:intEnd]
	if neg {
		digits = digits[1:]
	}
	if neg && len(digits) == 1 && digits[0] == '0' {
		// "-0" is a minus sign on zero: integers are written 0 or -?[1-9][0-9]*, so it is not one (spec 5.1).
		return p.badNumber("not_an_integer")
	}
	if len(digits) > 16 {
		return p.badNumber("integer_out_of_range")
	}
	n, err := strconv.ParseInt(string(digits), 10, 64)
	if err != nil || n > MaxSafeInt {
		return p.badNumber("integer_out_of_range")
	}
	if neg {
		n = -n
	}
	return n, nil
}

// badNumber refuses a number the specification cannot write, or keeps it as a value Canonical refuses when parsing a wire message.
func (p *parser) badNumber(code string) (Value, error) {
	if p.loose {
		return badNumber{Code: code}, nil
	}
	return nil, fail(code)
}

// skipFractionAndExponent reads what follows the integer part of a number that is not an integer.
func (p *parser) skipFractionAndExponent() error {
	if p.i < len(p.b) && p.b[p.i] == '.' {
		p.i++
		if p.i >= len(p.b) || !isDigit(p.b[p.i]) {
			return fail("syntax")
		}
		for p.i < len(p.b) && isDigit(p.b[p.i]) {
			p.i++
		}
	}
	if p.i < len(p.b) && (p.b[p.i] == 'e' || p.b[p.i] == 'E') {
		p.i++
		if p.i < len(p.b) && (p.b[p.i] == '+' || p.b[p.i] == '-') {
			p.i++
		}
		if p.i >= len(p.b) || !isDigit(p.b[p.i]) {
			return fail("syntax")
		}
		for p.i < len(p.b) && isDigit(p.b[p.i]) {
			p.i++
		}
	}
	return nil
}

// Canonical returns the RFC 8785 canonical bytes of v for the specification's subset.
func Canonical(v Value) ([]byte, error) {
	return appendCanonical(nil, v, 0)
}

// CanonicalJSON parses b and returns its canonical bytes.
func CanonicalJSON(b []byte) ([]byte, error) {
	v, err := ParseJSON(b)
	if err != nil {
		return nil, err
	}
	return Canonical(v)
}

func appendCanonical(out []byte, v Value, depth int) ([]byte, error) {
	switch x := v.(type) {
	case badNumber:
		return nil, fail(x.Code)
	case nil:
		return append(out, "null"...), nil
	case bool:
		if x {
			return append(out, "true"...), nil
		}
		return append(out, "false"...), nil
	case int64:
		return strconv.AppendInt(out, x, 10), nil
	case string:
		return appendString(out, x), nil
	case []Value:
		if depth+1 > MaxDepth {
			return nil, fail("too_deep")
		}
		out = append(out, '[')
		for i, e := range x {
			if i > 0 {
				out = append(out, ',')
			}
			var err error
			if out, err = appendCanonical(out, e, depth+1); err != nil {
				return nil, err
			}
		}
		return append(out, ']'), nil
	case *Object:
		if depth+1 > MaxDepth {
			return nil, fail("too_deep")
		}
		names := make([]string, 0, len(x.M))
		for k := range x.M {
			names = append(names, k)
		}
		sort.Slice(names, func(i, j int) bool { return utf16Less(names[i], names[j]) })
		out = append(out, '{')
		for i, k := range names {
			if i > 0 {
				out = append(out, ',')
			}
			out = appendString(out, k)
			out = append(out, ':')
			var err error
			if out, err = appendCanonical(out, x.M[k], depth+1); err != nil {
				return nil, err
			}
		}
		return append(out, '}'), nil
	}
	return nil, fail("unsupported_value")
}

// utf16Less orders names by their UTF-16 code units, as RFC 8785 requires.
func utf16Less(a, b string) bool {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

const hexDigits = "0123456789abcdef"

func appendString(out []byte, s string) []byte {
	out = append(out, '"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"':
			out = append(out, '\\', '"')
		case c == '\\':
			out = append(out, '\\', '\\')
		case c == 8:
			out = append(out, '\\', 'b')
		case c == 9:
			out = append(out, '\\', 't')
		case c == 10:
			out = append(out, '\\', 'n')
		case c == 12:
			out = append(out, '\\', 'f')
		case c == 13:
			out = append(out, '\\', 'r')
		case c < 0x20:
			out = append(out, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&15])
		default:
			out = append(out, c)
		}
	}
	return append(out, '"')
}
