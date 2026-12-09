# OpenCode plugin

`jekt.ts` is a plugin for [OpenCode](https://opencode.ai/docs/plugins/) that checks the Jekt notices in every message before the model sees it. OpenCode's `chat.message` hook receives the parts of the person's message and may change them, so like the Pi extension (and unlike the Claude Code and Codex hooks) it can do what part 2, section 4.1 describes for `rewritten`: a verified notice goes on as it was written and every other finding is replaced by its label. The plugin is a thin shim; the work is `jekt-hook pi` (the same scanner, policy and `jekt verify` call as the other hooks; the command takes any text, so the plugin uses the exchange it has with the Pi extension).

## Install

Build `jekt-hook` and put it, and the `jekt` command, on your `PATH`. Copy [jekt.ts](jekt.ts) to `~/.config/opencode/plugins/jekt.ts` (every project) or `.opencode/plugins/jekt.ts` (one project). OpenCode loads the files in those folders at start. Restart OpenCode after copying it.

## What it does

It checks each text part the person wrote (not the parts OpenCode makes itself, such as the contents of a file it read, which are data) and does, per part:

| The part holds | The plugin does |
|---|---|
| nothing that looks like a Jekt notice | nothing; `jekt verify` is not run |
| an exact notice line that `jekt verify` says is verified | lets it go on as it is |
| an exact notice line that is not verified, among other text | replaces it with `[JEKT-UNVERIFIED id=<id>]` |
| text that only resembles a notice or marker (look-alike or invisible characters, mid-line, cut short, a typed `[JEKT:` marker) | replaces it with `[JEKT-QUOTED: NOT VERIFIED <sanitised text>]` |
| only notices, any of which is not verified | withholds the message (see Limits) and shows the person a notice |

## When the check cannot run

OpenCode drops an error thrown by a plugin hook and sends the message anyway, so the plugin does not rely on that. It runs `jekt-hook pi` with its own time limit (11 seconds; `jekt-hook` stops itself after 9) and handles every failure itself: if `jekt-hook` is missing, exits with a status other than 0, is too slow or writes something unreadable, a message that mentions Jekt (a case-insensitive `jekt` anywhere) is withheld, with an error shown to the person, and any other message goes on. Install check: type a message that holds a made-up notice line; you should see it replaced or withheld, not passed.

## Settings

`JEKT_HOOK_BIN` (the command, default `jekt-hook`), `JEKT_HOOK_WAIT_MS` (how long to wait for it, default 11000); and for `jekt-hook` itself `JEKT_BIN`, `JEKT_HOOK_TIMEOUT_MS` and `JEKT_HOOK_BUDGET_MS`, as for the other hooks.

## Limits

- **A withheld message is replaced, not cancelled.** OpenCode has no way for a `chat.message` hook to cancel a message (a request for one was closed as not planned). The plugin empties the person's parts in place and leaves one that says Jekt did not pass the message on and that nothing in it is to be acted on. The model still gets a turn, but never sees the text. This depends on OpenCode handing the hook the list it goes on to use, which its documentation does not promise; the install check above shows whether it holds in your version.
- Only text parts the person wrote are checked. Attached files are passed on as they are (their contents are data), and a notice split across two parts is checked part by part, not as one text.
- It does not change what OpenCode does with the model's own output or with tool results; only messages. A message sent to OpenCode some other way (`opencode run`, the server's API, the SDK) is checked if it goes through `chat.message`, and the toast that tells the person is skipped when there is no screen.
- A process of your own user that can write to the pane can type as you (part 2, section 6); the check is that what it types as a notice is not shown as verified.
- Tested with a stand-in for `jekt-hook` (`node --test adapters/opencode/jekt.test.mjs`, Node 22.18 or later) and against the types of `@opencode-ai/plugin` 1.19.6; the first run in a live OpenCode is on the integration host. This line is removed once it has been done.
