# Codex hook

`jekt-hook codex` is a `UserPromptSubmit` hook for Codex. Codex runs it before it sends a prompt to the model, with the prompt on standard input as JSON. It is the same exchange as the [Claude Code hook](../claude-code/README.md), and the rules of what it does with a prompt are the same; read that page for the table. This page is only what is different around Codex.

## Install

Build `jekt-hook` and put it, and the `jekt` command, on your `PATH`. Register the hook in one of:

- `~/.codex/hooks.json` for every project, or `.codex/hooks.json` in a trusted project: [hooks.example.json](hooks.example.json) is the whole entry;
- `config.toml`, inline: [config.example.toml](config.example.toml).

Then **review and trust the hook**: Codex does not run a new or changed hook until the person has reviewed it (`/hooks` in the command-line client). Codex keeps the trust against the hook's current hash, so changing the command asks again. A hook that was never trusted is the same as no hook at all: the prompt reaches the agent with no check. After installing, type a prompt that holds a made-up notice line and look for the "NOT VERIFIED" context, or for the block, to be sure the hook runs.

## Differences from the Claude Code hook

- **Standard output.** Codex adds plain text a hook writes to standard output as extra context for the model. `jekt-hook codex` writes only the one JSON object (and nothing at all for an ordinary prompt), so nothing else can reach the agent that way.
- **Failure.** Codex's documentation does not say what a failing or slow `UserPromptSubmit` hook does. `jekt-hook` does not depend on it: it exits 0 with a "not verified" context on any trouble, and stops itself after `JEKT_HOOK_BUDGET_MS` (default 9 seconds). Set `timeout` in the hooks file well above that and no lower; Codex's own default is 600 seconds, much too long for a prompt to wait.
- **Input.** Codex adds `turn_id`, `permission_mode` and `model` to the input; the hook ignores them.
- **It cannot change the prompt.** As with Claude Code, the hook can add context or block, nothing else. An unverified notice still reaches the agent, beside a line that says it is not verified.

## Settings

The same variables as the Claude Code hook: `JEKT_BIN`, `JEKT_HOOK_TIMEOUT_MS`, `JEKT_HOOK_BUDGET_MS`.

## Limits

- The hook checks the text of the prompt, not who sent it. It runs for whatever Codex treats as a prompt.
- Codex's documentation does not say whether the event runs for a subagent's prompt or for `codex exec`; do not assume it does. `--dangerously-bypass-hook-trust` skips the trust step for one run.
- Written from Codex's published hook description; the first run against a live Codex is on the integration host. This line is removed once it has been done.
