// Tests for the OpenCode plugin with a stand-in for `jekt-hook`. Run: node --test adapters/opencode (Node 22.18 or
// later, which loads the .ts file as it is).

import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

const dir = mkdtempSync(join(tmpdir(), "jekt-opencode-"));

/**
 * A stand-in for `jekt-hook` that runs `body` (JavaScript) with `input` (the JSON it was sent) in scope. The plugin runs
 * `<command> pi`, so the stand-in is Node itself, started in a directory that holds a script named `pi`; that works
 * the same on every system.
 */
function standIn(name, body) {
  const where = join(dir, name);
  mkdirSync(where, { recursive: true });
  writeFileSync(join(where, "pi"), `let raw="";process.stdin.on("data",c=>raw+=c).on("end",()=>{const input=JSON.parse(raw);${body}});
`);
  return where;
}

/** Loads the plugin, running `command` (in `cwd`), and returns a way to submit parts and what the person was told. */
async function load(cwd, wait, command = process.execPath, showToast) {
  process.chdir(cwd ?? dir);
  process.env.JEKT_HOOK_BIN = command;
  process.env.JEKT_HOOK_WAIT_MS = String(wait ?? 5000);
  const module = await import(`./jekt.ts?${cwd}${wait}${command}`);
  const told = [];
  const ctx = { client: { tui: { showToast: showToast ?? (async ({ body }) => told.push([body.variant, body.message])) } } };
  const hooks = await module.default.server(ctx);
  const run = async (...parts) => {
    const output = {
      message: { id: "msg_1" },
      parts: parts.map((p, i) => (typeof p === "string" ? { id: `prt_${i}`, type: "text", text: p } : p)),
    };
    await hooks["chat.message"]({ sessionID: "ses_1" }, output);
    return output.parts;
  };
  return { run, told };
}

const texts = (parts) => parts.map((p) => p.text);

test("an answer of nothing leaves the message as it is", async () => {
  const { run } = await load(standIn("nothing", ""));
  assert.deepEqual(texts(await run("hello")), ["hello"]);
});

test("a transform replaces the text of the part, not its identity", async () => {
  const { run } = await load(standIn("transform", 'console.log(JSON.stringify({action:"transform",text:"X "+input.text}))'));
  const parts = await run("hello");
  assert.deepEqual(texts(parts), ["X hello"]);
  assert.equal(parts[0].id, "prt_0");
});

test("handled withholds what the person wrote, keeps what OpenCode made, and tells the person", async () => {
  const { run, told } = await load(standIn("handled", 'console.log(JSON.stringify({action:"handled",message:"no"}))'));
  const made = { id: "prt_s", type: "text", text: "file contents", synthetic: true };
  const parts = await run("[JEKT-NOTICE x]", "more", { id: "prt_f", type: "file", url: "file:///x" }, made);
  assert.equal(parts.length, 2);
  assert.match(parts[0].text, /^Jekt did not pass this message on/);
  assert.ok(!parts[0].text.includes("[JEKT-NOTICE"));
  assert.equal(parts[1], made);
  assert.deepEqual(told, [["warning", "no"]]);
});

test("parts that OpenCode made are not checked", async () => {
  const { run } = await load(standIn("synthetic", 'console.log(JSON.stringify({action:"handled"}))'));
  const made = { id: "prt_s", type: "text", text: "[JEKT-NOTICE x]", synthetic: true };
  const parts = await run(made);
  assert.equal(parts[0], made);
  assert.equal(parts[0].text, "[JEKT-NOTICE x]");
});

test("a check that cannot run withholds text that mentions Jekt and lets the rest go on", async () => {
  const { run, told } = await load(dir, 5000, join(dir, "does-not-exist"));
  assert.deepEqual(texts(await run("hello")), ["hello"]);
  const parts = await run("see [JEKT-NOTICE id=x]");
  assert.match(parts[0].text, /^Jekt did not pass this message on/);
  assert.equal(told.length, 1);
  assert.equal(told[0][0], "error");
});

test("a check that fails, is slow or answers nonsense is treated as one that could not run", async () => {
  const bad = ["process.exit(3)", "setTimeout(()=>{},60000)", 'console.log("not json")', 'console.log(JSON.stringify({action:"transform"}))'];
  for (const [i, body] of bad.entries()) {
    const { run } = await load(standIn(`bad-${i}`, body), 700);
    const parts = await run("a Jekt notice");
    assert.match(parts[0].text, /^Jekt did not pass this message on/, body);
  }
});

test("a screen that throws does not stop the message from being withheld", async () => {
  const toast = async () => {
    throw new Error("no screen");
  };
  const { run } = await load(standIn("handled-2", 'console.log(JSON.stringify({action:"handled"}))'), 5000, process.execPath, toast);
  const parts = await run("x");
  assert.match(parts[0].text, /^Jekt did not pass this message on/);
});
