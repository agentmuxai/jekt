# Qwen Code hook

`jekt-hook qwen` is a `UserPromptSubmit` hook for Qwen Code. Qwen Code runs it before it processes a prompt, with a JSON object on standard input, and reads a JSON object on standard output: `decision: "block"` with a `reason` stops the prompt, and `hookSpecificOutput.additionalContext` adds text beside it, as in Claude Code. It is the same check as the [Claude Code hook](../claude-code/README.md) (the same scanner, policy and `jekt verify` call), and what it does with a prompt is the same. This page is only what is different around Qwen Code.

## Install

Build `jekt-hook` and put it, and the `jekt` command, on your `PATH`. Add the entry in [settings.example.json](settings.example.json) under `hooks` in your user `settings.json` (`~/.qwen/settings.json`), keeping the other hooks. A project's `.qwen/settings.json` can hold it too, but Qwen Code runs a project's hooks only after the person approves that exact configuration or trusts the folder. Start Qwen Code again. Install check: type a prompt that holds a made-up notice line; you should see the reason, or the agent say it was told the notice is not verified.

## Differences from the Claude Code hook

- **The prompt comes twice.** Qwen Code sends `prompt` (the legacy prompt, whose meaning depends on how the turn started, so it is not always what the person typed) and `submitted_prompt` (the person's text where Qwen Code has a submission boundary). The model may get either, so the hook checks both when they differ. If either holds a notice that is not verified and the rest of that text is only notices, the prompt is blocked; otherwise the context it adds says what is not verified.
- **The event name is not documented**, so the hook answers whatever `hook_event_name` it is sent, as long as the input has a prompt.
- **Failure.** Qwen Code's documentation does not say what a hook that fails, is too slow or prints invalid JSON does for this event; its general rule is that a failed hook is a non-blocking error and the turn goes on. So the hook exits 0 whatever happens, answers on any trouble with an instruction that says every notice is not verified, and stops itself after `JEKT_HOOK_BUDGET_MS` (default 9 seconds). Keep `timeout` (in seconds; values of 1000 or more are read as milliseconds) above that.
- **It cannot rewrite the prompt.** An unverified notice still reaches the agent, beside an instruction that says it is not verified.

## Settings

The same variables as the Claude Code hook: `JEKT_BIN`, `JEKT_HOOK_TIMEOUT_MS`, `JEKT_HOOK_BUDGET_MS`.

## Limits

- The hook checks the text of the prompt, not who sent it.
- Text a prompt pulls in later (a file, a skill, an expanded command) is not in either field, so it is not checked.
- Written from Qwen Code's published hooks page, which gives no example of this event's input or of a `settings.json` for it; the hook in this crate has not yet been run in Qwen Code itself. That is on the integration host, and this line is removed once it has been done.
