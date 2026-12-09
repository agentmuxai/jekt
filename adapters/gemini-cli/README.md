# Gemini CLI hook

`jekt-hook gemini` is a `BeforeAgent` hook for Gemini CLI. Gemini CLI runs it after the person submits a prompt and before the agent plans, with the prompt on standard input as JSON. It is the same exchange as the [Claude Code hook](../claude-code/README.md), and the rules of what it does with a prompt are the same; read that page for the table. This page is only what is different around Gemini CLI.

## Install

Build `jekt-hook` and put it, and the `jekt` command, on your `PATH`. Add the entry in [settings.example.json](settings.example.json) to `~/.gemini/settings.json` (every project) or `.gemini/settings.json` in a project (merge it into an existing `hooks` object, keeping the other hooks). Restart Gemini CLI. Install check: type a prompt that holds a made-up notice line; you should see the block, or the "NOT VERIFIED" context in what the agent says it was told.

## Differences from the Claude Code hook

- **Names.** The event is `BeforeAgent` and the decision that stops the prompt is `deny` (Gemini CLI also accepts `block`). A denied prompt is discarded and is not kept in the history. The added context is `hookSpecificOutput.additionalContext`, which Gemini CLI appends to the prompt for that turn only.
- **Output.** Gemini CLI takes standard output that is not JSON as a message to the person and lets the turn go on. `jekt-hook gemini` writes only the one JSON object (and nothing at all for an ordinary prompt).
- **Failure.** Exit status 2 stops the turn; any other non-zero status is only a warning and the prompt goes on. So `jekt-hook` exits 0 whatever happens, with a "not verified" context on any trouble, and stops itself after `JEKT_HOOK_BUDGET_MS` (default 9 seconds). Keep `timeout` (milliseconds) in the entry above that and well below Gemini CLI's default of 60 seconds; what a timeout does is not stated.
- **It cannot change the prompt.** As with Claude Code and Codex, the hook can add context or block, nothing else. An unverified notice still reaches the agent, beside a line that says it is not verified.

## Settings

The same variables as the Claude Code hook: `JEKT_BIN`, `JEKT_HOOK_TIMEOUT_MS`, `JEKT_HOOK_BUDGET_MS`.

## Limits

- The hook checks the text of the prompt, not who sent it.
- Gemini CLI's documentation does not say whether `BeforeAgent` runs for a prompt a subagent or a non-interactive run (`gemini -p`) sends, nor whether a project's `.gemini/settings.json` hooks need to be trusted before they run; do not assume either.
- Written from Gemini CLI's published hook description; the first run against a live Gemini CLI is on the integration host. This line is removed once it has been done.
