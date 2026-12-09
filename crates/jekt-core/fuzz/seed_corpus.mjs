// Copyright 2026, AgentMux Corp.
// SPDX-License-Identifier: MIT
//
// Seeds each fuzz target's corpus (fuzz/corpus/<target>/) from the published vectors, so a run starts from inputs that
// reach the deep checks instead of finding the shape of a message by chance. Run it from this directory:
//
//   node seed_corpus.mjs
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const vectors = (name) => JSON.parse(readFileSync(join("..", "..", "..", "vectors", name), "utf8"));
const raw = (value) => Buffer.from(JSON.stringify(value));

const canonical = vectors("canonical.json").cases.map((c) => Buffer.from(c.input_json));
const envelopes = vectors("envelope.json");
const wires = [...envelopes.sign_cases.map((c) => c.expect.wire), ...envelopes.verify_cases.map((c) => c.wire)].map(raw);
const receipts = vectors("receipt.json");
const receiptWires = [...receipts.sign_cases.map((c) => c.expect.wire), ...receipts.verify_cases.map((c) => c.wire)].map(raw);
const quotes = vectors("quote.json");
const quoteValues = [...quotes.sign_cases.map((c) => c.expect.quote), ...quotes.check_cases.map((c) => c.quote)].map(raw);

const targets = {
  canonical: [...canonical, ...wires, ...quoteValues],
  verify_envelope: wires,
  verify_receipt: receiptWires,
  check_quote: quoteValues,
  differential: [...canonical, ...wires, ...receiptWires, ...quoteValues],
};
for (const [target, seeds] of Object.entries(targets)) {
  const dir = join("corpus", target);
  mkdirSync(dir, { recursive: true });
  seeds.forEach((seed, i) => writeFileSync(join(dir, `seed-${String(i).padStart(3, "0")}`), seed));
  console.log(`${target}: ${seeds.length} seeds`);
}
