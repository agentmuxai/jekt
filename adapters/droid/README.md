# Factory Droid hook

Factory's Droid CLI runs a `UserPromptSubmit` hook before it processes a prompt, with the same exchange as Claude Code's: a JSON object on standard input that holds the text as `prompt` (as typed, before slash-command or skill expansion), and a JSON object on standard output, with `decision: "block"` and a `reason` to stop the prompt or `hookSpecificOutput.additionalContext` to add text beside it. So the hook for Droid is `jekt-hook claude-code`, unchanged: the same scanner, policy and `jekt verify` call, and what it does with a prompt is what the [Claude Code hook](../claude-code/README.md) does. This page is only what is different around Droid.

## Install

Build `jekt-hook` and put it, and the `jekt` command, on your `PATH`. Add the entry in [hooks.example.json](hooks.example.json) to `~/.factory/hooks.json` (every project) or `.factory/hooks.json` at the git root of a project (it also works under a `hooks` key in `settings.json`), keeping the other hooks. Keep `"onFailure": "block"`: by default Droid lets the prompt through when a hook fails, times out or prints invalid JSON. Check it in `/hooks`. Install check: type a prompt that holds a made-up notice line; you should see the reason, or the agent say it was told the notice is not verified.

## Differences from the Claude Code hook

- **Failure.** Droid's default for a failed or slow hook is to continue, which is why the example sets `onFailure: "block"`. The hook itself exits 0 whatever happens and answers with an instruction that says every notice is not verified on any trouble, and stops itself after `JEKT_HOOK_BUDGET_MS` (default 9 seconds). Keep `timeout` (in seconds; Droid's default is 60) above that.
- **`droid exec` runs project hooks without asking for folder trust**, unlike the terminal UI. A project's `.factory/hooks.json` can therefore run (or not run, if it is not there) in a folder nobody trusted; install the hook for the user, not the project, where that matters.
- **Changed hooks run without an approval step.** Review them in `/hooks`.
- **It cannot rewrite the prompt** (`updatedInput` is refused), like Claude Code: an unverified notice still reaches the agent, beside an instruction that says it is not verified.

## Settings

The same variables as the Claude Code hook: `JEKT_BIN`, `JEKT_HOOK_TIMEOUT_MS`, `JEKT_HOOK_BUDGET_MS`.

## Limits

- The hook checks the text of the prompt, not who sent it.
- The `hook_event_name` Droid sends for this event is not shown in its documentation. The hook answers when the name is missing or `UserPromptSubmit`, and stays silent for any other name; if Droid names it differently, the hook does nothing, which the install check above would show.
- Written from Factory's published hooks reference; the hook has not yet been run in Droid itself. That is on the integration host, and this line is removed once it has been done.
