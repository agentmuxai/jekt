// Copyright 2026, AgentMux Corp.
// SPDX-License-Identifier: MIT

// Command jektdiff is the Go half of the differential fuzz of the Jekt v2
// implementations: it reads inputs from standard input and answers, for each,
// what this implementation makes of it, so a fuzz target in jekt-core can
// compare the two (crates/jekt-core/fuzz/fuzz_targets/differential.rs).
//
// Protocol. A request is a 4-byte big-endian length and that many bytes. The
// answer is one line, five fields separated by a tab:
//
//	canon  ok:<hex of canonical bytes> | err
//	env    ok:<envelope hash> | <refusal code>
//	rcpt   ok | <error code>
//	quote  the status under the sending instance's key
//	quote  the status with no key tying the instance to the person
//
// Every field is computed from the same bytes, read as a wire message, a
// receipt wire message and a quote. The keys, clock and ids are fixed and match
// the constants in differential.rs.
package main

import (
	"bufio"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"strings"

	jekt "github.com/agentmuxai/jekt/conformance/go"
)

const (
	now         = 1790000000
	skew        = 300
	window      = 2100
	msgID       = "msg-0000001"
	toAgent     = "bob"
	instanceID  = "yw4ub3j7mxbzdfs55auv7rosl4"
	sentHash    = "RDF5qMYynEjU2WjigrQtA9CFKE-oRM6Uekunc_cI2CQ"
	agentSeed   = 1
	senderSeed  = 3
	receiverSed = 4
)

func canon(data []byte) string {
	v, err := jekt.ParseJSON(data)
	if err != nil {
		return "err"
	}
	c, err := jekt.Canonical(v)
	if err != nil {
		return "err"
	}
	return "ok:" + hex.EncodeToString(c)
}

func main() {
	agent := jekt.SeedKey(agentSeed).Public().(ed25519.PublicKey)
	sender := jekt.SeedKey(senderSeed).Public().(ed25519.PublicKey)
	receiver := jekt.SeedKey(receiverSed).Public().(ed25519.PublicKey)

	in := bufio.NewReaderSize(os.Stdin, 1<<16)
	out := bufio.NewWriterSize(os.Stdout, 1<<16)
	var lenBuf [4]byte
	for {
		if _, err := io.ReadFull(in, lenBuf[:]); err != nil {
			return
		}
		data := make([]byte, binary.BigEndian.Uint32(lenBuf[:]))
		if _, err := io.ReadFull(in, data); err != nil {
			return
		}

		env := "ok:"
		if hash, err := jekt.VerifyEnvelope(data, agent, now, jekt.Params{Skew: skew, Window: window}); err != nil {
			env = jekt.CodeOf(err)
		} else {
			env += hash
		}
		rcpt := "ok"
		if err := jekt.VerifyReceipt(data, receiver, instanceID, msgID, sentHash); err != nil {
			rcpt = jekt.CodeOf(err)
		}
		fields := []string{
			canon(data),
			env,
			rcpt,
			jekt.CheckQuote(data, sender, msgID, toAgent, now, skew),
			jekt.CheckQuote(data, nil, msgID, toAgent, now, skew),
		}
		out.WriteString(strings.Join(fields, "\t"))
		out.WriteByte('\n')
		if err := out.Flush(); err != nil {
			return
		}
	}
}
