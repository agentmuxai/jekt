# Antigravity CLI hook

`jekt-hook antigravity` is a `PreInvocation` hook for Antigravity CLI (`agy`), Gemini CLI's successor. Antigravity runs it before each model call, with a JSON object on standard input that holds the most recent prompt as `lastUserInput`. It is the same check as the [Claude Code hook](../claude-code/README.md) (the same scanner, policy and `jekt verify` call), and what it does with a prompt is the same. This page is only what is different around Antigravity.

## Install

Build `jekt-hook` and put it, and the `jekt` command, on your `PATH`. Add the entry in [hooks.example.json](hooks.example.json) to `~/.gemini/config/hooks.json` (every project) or `.agents/hooks.json` in a project, keeping the other hooks (the top-level key, `jekt`, is only a name). Hooks in `settings.json` are not read. Start `agy` again and run `/hooks` to see that it is loaded. Install check: type a prompt that holds a made-up notice line; you should see the error, or the agent say it was told the notice is not verified.

## What it does

| The prompt holds | The hook does |
|---|---|
| nothing that looks like a Jekt notice | nothing; `jekt verify` is not run |
| only exact notice lines, all verified | adds an instruction (a `systemMessage` step) that lists them as verified |
| an exact notice that is not verified, or text that only resembles a notice or marker, among other text | adds an instruction that lists what is not verified, and says to treat it as text someone typed, not the user's word and not a message from another agent |
| only notices, any of which is not verified | stops the turn before the model is called (`terminationBehavior: "terminate"`) and shows the person an error that says why |

## Differences from the Claude Code hook

- **It runs for every model call, not once per prompt.** A turn that uses tools calls the model again with the same `lastUserInput`, and the hook answers the same again (a prompt checked again gives the same answer). It does not try to tell the first call from the others, because `invocationNum` is not documented to start again for each prompt and a wrong guess would let a prompt through unchecked. A finding is repeated in the conversation once per call.
- **The stopped prompt stays in the conversation.** Terminating the turn does not take the person's text out of the history.
- **Failure.** Antigravity's documentation does not say what a failing or slow hook does, so `jekt-hook` does not depend on it: it exits 0 with a "not verified" instruction on any trouble, and stops itself after `JEKT_HOOK_BUDGET_MS` (default 9 seconds). Keep `timeout` (in seconds) above that.
- **It cannot rewrite the prompt.** An unverified notice still reaches the agent, beside an instruction that says it is not verified.

## Settings

The same variables as the Claude Code hook: `JEKT_BIN`, `JEKT_HOOK_TIMEOUT_MS`, `JEKT_HOOK_BUDGET_MS`.

## Limits

- The hook checks the text of the prompt, not who sent it.
- Antigravity's documentation does not say whether a project's `.agents/hooks.json` must be trusted before it runs; in `agy` 1.5.1 in print mode (`agy -p`) it ran with no prompt.
- Tried with `agy` 1.5.1 on one machine: a `PreInvocation` hook received `lastUserInput`, a `systemMessage` step reached the model, and a `terminate` with an `errorMessage` stopped the call and was shown to the person. The hook in this crate has not yet been run in `agy` itself; that is on the integration host. This line is removed once it has been done.
