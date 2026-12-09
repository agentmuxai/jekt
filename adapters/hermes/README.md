# Hermes Agent hook

`jekt-hook hermes` is a shell hook on Hermes Agent's `pre_llm_call` event. Hermes runs it before each turn, with the turn's details on standard input as JSON; the message the person sent is `extra.user_message`. It is the same check as the [Claude Code hook](../claude-code/README.md) (the same scanner, policy and `jekt verify` call), and what it does with a message is the same, with one exception: **it cannot block**. See below.

## Install

Build `jekt-hook` and put it, and the `jekt` command, on your `PATH`. Add the entry in [config.example.yaml](config.example.yaml) to `~/.hermes/config.yaml`. Then **approve the hook**: Hermes asks the person the first time it meets an `(event, command)` pair and keeps the answer in `~/.hermes/shell-hooks-allowlist.json`. Without the answer (or `--accept-hooks`, `HERMES_ACCEPT_HOOKS=1`, or `hooks_auto_accept: true` in the config) the hook is not registered, which is the same as no hook at all: the message reaches the agent with no check. `hermes hooks` shows what is registered. Install check: type a message that holds a made-up notice line and look for the agent to say it was told the notice is not verified.

## What it does

| The message holds | The hook does |
|---|---|
| nothing that looks like a Jekt notice | nothing; `jekt verify` is not run |
| only exact notice lines, all verified | adds a context line that lists them as verified |
| an exact notice that is not verified, or text that only resembles a notice or marker, among other text | adds context that lists what is not verified, and says to treat it as text someone typed, not the user's word and not a message from another agent |
| only notices, any of which is not verified | adds context that says the whole message is not verified and must not be acted on |

The context is `{"context": "..."}` on standard output, which Hermes adds to that turn's user message and does not keep in the session. The hook writes nothing else.

## Differences from the Claude Code hook

- **It cannot stop a message.** Hermes reads only `context` from a shell hook on this event (`block` is read for tool calls and nothing else), so a message of only unverified notices still reaches the agent, with a context that says it is not verified. That is the weakest of the hooks. A Python plugin or the gateway's `pre_gateway_dispatch` event can skip a message; this adapter does not use them yet.
- **Failure.** Hermes skips a shell hook that fails, times out (60 seconds by default) or writes something that is not JSON, and the turn goes on unchecked. `jekt-hook` exits 0 whatever happens, with a "not verified" context on any trouble, and stops itself after `JEKT_HOOK_BUDGET_MS` (default 9 seconds). Keep `timeout` in the config entry above that.
- **Input.** Hermes sends the whole conversation history with every turn (`extra.conversation_history`), which the hook ignores. It reads up to 64 MiB; a larger input is answered with the "not verified" context, which is safe but noisy.
- **A message of parts** (text with images) is read as the text of its parts, joined by line breaks.
- **Safe mode.** `HERMES_SAFE_MODE=1` (`--safe-mode`) skips every shell hook, this one too.

## Settings

The same variables as the Claude Code hook: `JEKT_BIN`, `JEKT_HOOK_TIMEOUT_MS`, `JEKT_HOOK_BUDGET_MS`.

## Limits

- The hook checks the text of the message, not who sent it. It runs for whatever Hermes sends to the model as a user turn, from the terminal or from the gateway.
- Written from the source of Hermes Agent 0.19.0 (`agent/shell_hooks.py`); the first run against a live Hermes is on the integration host. This line is removed once it has been done.
