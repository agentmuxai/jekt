// Tests for the Pi extension with a stand-in for `jekt-hook`. Run: node --test adapters/pi (Node 22.18 or later, which
// loads the .ts file as it is).

import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

const dir = mkdtempSync(join(tmpdir(), "jekt-pi-"));

/**
 * A stand-in for `jekt-hook` that runs `body` (JavaScript) with `input` (the JSON it was sent) in scope. The extension
 * runs `<command> pi`, so the stand-in is Node itself, started in a directory that holds a script named `pi`; that
 * works the same on every system.
 */
function standIn(name, body) {
  const where = join(dir, name);
  mkdirSync(where, { recursive: true });
  writeFileSync(join(where, "pi"), `let raw="";process.stdin.on("data",c=>raw+=c).on("end",()=>{const input=JSON.parse(raw);${body}});
`);
  return where;
}

/** Loads the extension, running `command` (in `cwd`), and returns its `input` handler and what it told the person. */
async function load(cwd, wait, command = process.execPath) {
  process.chdir(cwd ?? dir);
  process.env.JEKT_HOOK_BIN = command;
  process.env.JEKT_HOOK_WAIT_MS = String(wait ?? 5000);
  const module = await import(`./jekt.ts?${cwd}${wait}${command}`);
  let handler;
  module.default({ on: (name, fn) => name === "input" && (handler = fn) });
  const told = [];
  const ctx = { ui: { notify: (message, level) => told.push([level, message]) } };
  return { run: (text) => handler({ text, images: undefined, source: "interactive" }, ctx), told };
}

test("an answer of nothing lets the input go on", async () => {
  const { run } = await load(standIn("nothing.mjs", ""));
  assert.deepEqual(await run("hello"), { action: "continue" });
});

test("a transform replaces the text", async () => {
  const { run } = await load(standIn("transform.mjs", 'console.log(JSON.stringify({action:"transform",text:"X "+input.text}))'));
  const result = await run("hello");
  assert.equal(result.action, "transform");
  assert.equal(result.text, "X hello");
});

test("handled drops the input and tells the person", async () => {
  const { run, told } = await load(standIn("handled.mjs", 'console.log(JSON.stringify({action:"handled",message:"no"}))'));
  assert.deepEqual(await run("[JEKT-NOTICE x]"), { action: "handled" });
  assert.deepEqual(told, [["warning", "no"]]);
});

test("a check that cannot run drops an input that mentions Jekt and lets the rest go on", async () => {
  const { run, told } = await load(dir, 5000, join(dir, "does-not-exist"));
  assert.deepEqual(await run("hello"), { action: "continue" });
  assert.deepEqual(await run("see [JEKT-NOTICE id=x]"), { action: "handled" });
  assert.equal(told.length, 1);
});

test("a check that fails, is slow or answers nonsense is treated as one that could not run", async () => {
  for (const body of ["process.exit(3)", "setTimeout(()=>{},60000)", 'console.log("not json")', 'console.log(JSON.stringify({action:"transform"}))']) {
    const { run } = await load(standIn(`bad-${Math.abs(hash(body))}.mjs`, body), 700);
    assert.deepEqual(await run("a Jekt notice"), { action: "handled" }, body);
  }
});

function hash(text) {
  let h = 0;
  for (const c of text) h = (h * 31 + c.charCodeAt(0)) | 0;
  return h;
}
