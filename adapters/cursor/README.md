# Cursor hook

`jekt-hook cursor` is a `beforeSubmitPrompt` hook for Cursor. Cursor runs it before it sends a prompt, with a JSON object on standard input that holds the text as `prompt` (and the fields every Cursor hook gets, which are ignored). It asks `jekt verify` about each notice line in the prompt, with the same scanner and policy as the [Claude Code hook](../claude-code/README.md). This page is only what is different around Cursor.

## Install

Build `jekt-hook` and put it, and the `jekt` command, on your `PATH`. Add the entry in [hooks.example.json](hooks.example.json) to `~/.cursor/hooks.json` (every project) or `.cursor/hooks.json` in a project, keeping the other hooks. Keep `"failClosed": true`: without it Cursor sends the prompt when a hook crashes or runs out of time. Restart Cursor. Install check: type a prompt that holds a made-up notice line; you should see a message that starts with "Jekt" and the prompt is not sent.

## What it does

Cursor's event can only send the prompt or stop it (`continue`, and a `user_message` shown when it stops). It has no way to add text for the agent, which the other hooks use to say which notices are verified. So this hook is a filter:

| The prompt holds | The hook does |
|---|---|
| nothing that looks like a Jekt notice | sends it; `jekt verify` is not run |
| only exact notice lines, all verified | sends it as it is |
| an exact notice that is not verified, or text that only resembles a notice or marker, with or without other text | does not send it, and shows the person which notices were not verified and why |
| a verifier that could not be run | does not send it, and says so |

A notice that reaches the agent has therefore been checked. The cost is that a prompt that mixes the person's own words with a notice that is not verified is stopped as a whole; the other hooks send the words and flag the notice. The message says what was not verified, and the person sends the words again without it.

## Differences from the Claude Code hook

- **No context for the agent.** See above.
- **Attachments are not checked.** The text of a file or rule the person attaches is not in `prompt`; the agent reads a notice inside it as the file's text, not as a message.
- **Failure.** The hook exits 0 whatever happens and answers `continue: false` on any trouble, and stops itself after `JEKT_HOOK_BUDGET_MS` (default 9 seconds). Keep `timeout` (in seconds) above that. Cursor's own rule for a hook that fails or says nothing is to send the prompt unless the entry says `failClosed`, so keep it.
- **Events.** It answers `beforeSubmitPrompt` (which Cursor's matcher calls `UserPromptSubmit`) and nothing else.

## Settings

The same variables as the Claude Code hook: `JEKT_BIN`, `JEKT_HOOK_TIMEOUT_MS`, `JEKT_HOOK_BUDGET_MS`.

## Limits

- The hook checks the text of the prompt, not who sent it.
- Written from Cursor's published hooks documentation; the hook in this crate has not yet been run in Cursor itself. That is on the integration host, and this line is removed once it has been done.
- Cursor's cloud agents read a project's `.cursor/hooks.json`; whether `jekt-hook` and `jekt` are on their `PATH` is up to the environment they run in.
