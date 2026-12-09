// Copyright 2026, AgentMux Corp.
// SPDX-License-Identifier: MIT
//
// Seeds each fuzz target's corpus (fuzz/corpus/<target>/) from the published vectors, so a run starts from inputs that
// reach the deep checks instead of finding the shape of a message by chance. Run it from this directory:
//
//   node seed_corpus.mjs
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const vectors = (name) => JSON.parse(readFileSync(join("..", "..", "..", "vectors", name), "utf8"));
const raw = (value) => Buffer.from(JSON.stringify(value));

const notice = vectors("notice.json");
const noticeLines = notice.parse_cases.map((c) => Buffer.from(c.line));
const fingerprint = vectors("fingerprint.json");
const cards = [
  ...fingerprint.fingerprint_cases.map((c) => raw(c.card)),
  ...fingerprint.parse_cases.map((c) => Buffer.from(c.card_json)),
];
const certs = vectors("cert.json").check_cases.map((c) => raw(c.cert));
const carriage = vectors("carriage.json");
const texts = [
  ...carriage.unwrap_cases.map((c) => c.text),
  ...carriage.consistency_cases.map((c) => c.text),
  ...(carriage.mailbox_cases ?? []).map((c) => c.text),
].map((t) => Buffer.from(t));
const prompts = vectors("verify.json").scenarios.flatMap((s) => s.steps.map((step) => Buffer.from(step.prompt)));

const targets = {
  parse_notice: noticeLines,
  card_parse: cards,
  check_cert: certs,
  receive: texts,
  verify_prompt: [...prompts, ...noticeLines],
};
for (const [target, seeds] of Object.entries(targets)) {
  const dir = join("corpus", target);
  mkdirSync(dir, { recursive: true });
  seeds.forEach((seed, i) => writeFileSync(join(dir, `seed-${String(i).padStart(3, "0")}`), seed));
  // Inputs that crashed a target once stay as seeds in seeds/<target>/, so a fix cannot come undone unseen.
  const kept = join("seeds", target);
  if (existsSync(kept)) {
    for (const name of readdirSync(kept)) writeFileSync(join(dir, `kept-${name}`), readFileSync(join(kept, name)));
  }
  console.log(`${target}: ${seeds.length} seeds`);
}
