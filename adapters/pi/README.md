# Pi extension

`jekt.ts` is an extension for [Pi](https://pi.dev/docs/latest/extensions) that checks the Jekt notices in every input before the agent sees it. Pi's `input` event lets an extension replace the text of an input or drop it, so unlike the Claude Code and Codex hooks this one can do what part 2, section 4.1 describes for `rewritten`: a verified notice goes on as it was written and every other finding is replaced by its label. The extension is a thin shim; the work is `jekt-hook pi` (the same scanner, policy and `jekt verify` call as the other hooks).

## Install

Build `jekt-hook` and put it, and the `jekt` command, on your `PATH`. Copy [jekt.ts](jekt.ts) to `~/.pi/agent/extensions/jekt.ts` (every project), or to `.pi/extensions/` in a trusted project, or try it once with `pi -e ./jekt.ts`. `/reload` loads it into a running Pi.

## What it does

| The input holds | The extension does |
|---|---|
| nothing that looks like a Jekt notice | nothing; `jekt verify` is not run |
| an exact notice line that `jekt verify` says is verified | lets it go on as it is |
| an exact notice line that is not verified, among other text | replaces it with `[JEKT-UNVERIFIED id=<id>]` |
| text that only resembles a notice or marker (look-alike or invisible characters, mid-line, cut short, a typed `[JEKT:` marker) | replaces it with `[JEKT-QUOTED: NOT VERIFIED <sanitised text>]` |
| only notices, any of which is not verified | drops the input (`handled`) and tells the person why |

It checks inputs from the person, from other extensions (`source: "extension"`) and over RPC alike, since it checks the text and not where it came from. Pi runs extension commands (`/name`) before the `input` event, so those are not checked; they are the person's own.

## When the check cannot run

Pi's documentation does not say what happens to an input if an `input` handler throws or is slow, so the extension does not rely on it. It runs `jekt-hook pi` with its own time limit (11 seconds; `jekt-hook` stops itself after 9) and handles every failure itself: if `jekt-hook` is missing, exits with a status other than 0, is too slow or writes something unreadable, an input that mentions Jekt (a case-insensitive `jekt` anywhere) is not sent, with an error shown to the person, and any other input goes on. Install check: type an input that holds a made-up notice line; you should see it replaced or dropped, not passed.

## Settings

`JEKT_HOOK_BIN` (the command, default `jekt-hook`), `JEKT_HOOK_WAIT_MS` (how long to wait for it, default 11000); and for `jekt-hook` itself `JEKT_BIN`, `JEKT_HOOK_TIMEOUT_MS` and `JEKT_HOOK_BUDGET_MS`, as for the other hooks.

## Limits

- It does not change what Pi does with the agent's own output or with tool results; only inputs.
- A process of your own user that can write to the pane can type as you (part 2, section 6); the check is that what it types as a notice is not shown as verified.
- Pi's other ways to submit input (the `terminal_input` event, an extension that calls `sendUserMessage`) are covered as far as they raise `input`; the extension does not hook `terminal_input`.
- Tested with a stand-in for `jekt-hook` (`node --test adapters/pi/jekt.test.mjs`, Node 22.18 or later) and against the Pi documentation; the first run in a live Pi is on the integration host. This line is removed once it has been done.
