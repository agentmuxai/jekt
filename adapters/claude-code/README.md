# Claude Code hook

`jekt-hook claude-code` is a `UserPromptSubmit` hook. Claude Code runs it before it processes a prompt, with the prompt on standard input as JSON.

## Install

Build `jekt-hook` and put it, and the `jekt` command, on your `PATH`. Then register the hook in a Claude Code settings file (`~/.claude/settings.json` for every project, or a project's `.claude/settings.json`); [settings.example.json](settings.example.json) is the whole entry. A `UserPromptSubmit` hook takes no matcher.

## What it does

| The prompt holds | The hook does |
|---|---|
| nothing that looks like a Jekt notice | nothing; `jekt verify` is not run |
| an exact notice line that `jekt verify` says is verified | adds the verified marker as context |
| a notice that is not verified, and other text | adds context that names it as NOT VERIFIED; the prompt goes on |
| only notices (or things that look like them), and at least one is not verified | blocks the prompt and tells the person why (part 2, section 4.2) |
| text that could be read as a notice but is not the exact form (a notice in the middle of a line, full-width brackets, a look-alike letter, an invisible character, a cut-short paste, a typed `[JEKT:` marker) | treats it as not verified, whatever `jekt verify` says |

Only an exact notice line at the start of a line is ever sent to `jekt verify`, and only a `verified` answer for that notice, in order, makes it verified. The same notice twice in one prompt is verified once.

## What it cannot do

- **It cannot change the prompt.** Claude Code lets a `UserPromptSubmit` hook add context or block, nothing else. The text of an unverified notice still reaches the agent, beside a context line that says it is not verified.
- **It cannot tell who typed the prompt.** The hook also runs for a prompt a subagent, a scheduled task or another session sends. It checks the text, not where it came from. A process of your own user that can write to the pane and read the install's keys can type a notice the hook accepts; that is stated in the specification and not claimed otherwise.
- **A hook that breaks lets the prompt through.** Claude Code treats a hook exit other than 0 or 2, and a hook that runs out of time, as a non-blocking failure. So `jekt-hook` never exits non-zero because something went wrong: if it cannot read its input, cannot run `jekt verify`, or `jekt verify` is slow or answers something it does not understand, it exits 0 with a context that says every notice in the prompt is not verified. Recent Claude Code versions also have `"onFailure": "block"`; use it only if you want every prompt blocked when the hook itself cannot run (for example, `jekt-hook` is not on the `PATH`).

## Settings

| Variable | Meaning | Default |
|---|---|---|
| `JEKT_BIN` | the command that answers `verify` | `jekt` |
| `JEKT_HOOK_TIMEOUT_MS` | how long `jekt verify` may take, 100 to 25000 | 5000 |
| `JEKT_HOOK_BUDGET_MS` | how long the whole hook may take (reading, scanning, verifying), 500 to 28000 | 9000 |

Keep the budget below the hook's own `timeout` in the settings file (the example sets 10 seconds), so `jekt-hook` answers for itself before Claude Code gives up on it. If the budget runs out, `jekt-hook` exits 0 with the "not verified" context. The scan is linear in the size of the prompt, so a long prompt full of look-alike notices cannot use the budget up.
