// Jekt receiver check for Pi: asks `jekt-hook pi` about every input before the agent sees it.
//
// Install: copy this file to ~/.pi/agent/extensions/jekt.ts (or load it once with `pi -e ./jekt.ts`) and put
// `jekt-hook` and `jekt` on the PATH. See README.md next to this file.

import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { spawn } from "node:child_process";

/** The command that answers; `JEKT_HOOK_BIN` names another one. */
const HOOK = process.env.JEKT_HOOK_BIN || "jekt-hook";
/** How long to wait for it, in milliseconds. `jekt-hook` stops itself after `JEKT_HOOK_BUDGET_MS` (default 9000). */
const WAIT_MS = Number(process.env.JEKT_HOOK_WAIT_MS) || 11000;
/** The most of its answer that is read. */
const MAX_OUTPUT = 4 * 1024 * 1024;

type Answer =
  | { action: "transform"; text: string }
  | { action: "handled"; message?: string }
  | { action: "continue" };

/**
 * What `jekt-hook pi` says about `text`: an answer, or `null` when it could not be run, was too slow, exited with
 * a status other than 0 or wrote something this does not understand. Nothing at all means "go on".
 */
function ask(text: string): Promise<Answer | null> {
  return new Promise((resolve) => {
    let done = false;
    const finish = (answer: Answer | null) => {
      if (!done) {
        done = true;
        clearTimeout(timer);
        resolve(answer);
      }
    };
    let child;
    try {
      child = spawn(HOOK, ["pi"], { stdio: ["pipe", "pipe", "ignore"] });
    } catch {
      resolve(null);
      return;
    }
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      finish(null);
    }, WAIT_MS);
    let out = "";
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      out += chunk;
      if (out.length > MAX_OUTPUT) {
        child.kill("SIGKILL");
        finish(null);
      }
    });
    child.on("error", () => finish(null));
    child.on("close", (code: number | null) => {
      if (code !== 0) return finish(null);
      if (out.trim() === "") return finish({ action: "continue" });
      try {
        const answer = JSON.parse(out);
        if (answer && answer.action === "transform" && typeof answer.text === "string") return finish(answer);
        if (answer && answer.action === "handled") return finish(answer);
      } catch {
        // not understood: handled below as a failed check
      }
      finish(null);
    });
    child.stdin.on("error", () => {});
    child.stdin.end(JSON.stringify({ text }));
  });
}

/** What to do when the check itself could not be run: an input that mentions Jekt is not sent. */
function failed(text: string): { action: "handled" } | { action: "continue" } {
  return /jekt/i.test(text) ? { action: "handled" } : { action: "continue" };
}

export default function (pi: ExtensionAPI) {
  pi.on("input", async (event, ctx) => {
    const text = typeof event.text === "string" ? event.text : "";
    const say = (message: string, level: "info" | "warning" | "error") => {
      try {
        ctx.ui?.notify?.(message, level);
      } catch {
        // there may be no screen to tell (a script or RPC run)
      }
    };
    try {
      const answer = await ask(text);
      if (answer === null) {
        const result = failed(text);
        if (result.action === "handled") {
          say("Jekt: the receiving check could not run, so an input that mentions Jekt was not sent to the agent.", "error");
        }
        return result;
      }
      if (answer.action === "transform") {
        return { action: "transform", text: answer.text, images: event.images };
      }
      if (answer.action === "handled") {
        say(answer.message || "Jekt: this input was not sent to the agent.", "warning");
        return { action: "handled" };
      }
      return { action: "continue" };
    } catch {
      return failed(text);
    }
  });
}
