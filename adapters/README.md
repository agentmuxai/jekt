# Receiver hooks

A Jekt message that reaches an agent through a terminal pane is text, and text typed into a pane looks exactly like the person typing. So the receiving side has to check every Jekt notice before the agent acts on it. A hook does that: the harness runs it before it shows a prompt to the agent, it asks `jekt verify` about each notice line in the prompt, and it adds what it learned to the prompt or blocks the prompt. The rules are in part 2 of the Jekt v2 draft, section 4.

| Harness | Adapter | State |
|---|---|---|
| Claude Code | [claude-code/](claude-code/) (`jekt-hook claude-code`) | first version |
| Codex | [codex/](codex/) (`jekt-hook codex`) | first version |
| Antigravity CLI | [antigravity/](antigravity/) (`jekt-hook antigravity`) | first version |
| Qwen Code | [qwen-code/](qwen-code/) (`jekt-hook qwen`) | first version |
| Factory Droid | [droid/](droid/) (`jekt-hook claude-code`, Droid's hook is Claude Code's) | first version |
| Cursor | [cursor/](cursor/) (`jekt-hook cursor`; cannot add context, stops a prompt with anything unverified) | first version |
| Gemini CLI | [gemini-cli/](gemini-cli/) (`jekt-hook gemini`) | first version |
| Hermes Agent | [hermes/](hermes/) (`jekt-hook hermes`; cannot block) | first version |
| Pi | [pi/](pi/) (an extension and `jekt-hook pi`) | first version |
| OpenCode | [opencode/](opencode/) (a plugin; asks `jekt-hook pi`) | first version |
| A harness with no hook | [generic/](generic/) (`jekt-wrap`) | first version, Unix terminals |

No usable hook: Cline, Copilot CLI, Windsurf, Kiro, Aider; use `jekt-wrap`. (Cline's hooks run only inside its own process, Copilot CLI's prompt hook can neither block nor add context, Windsurf and Kiro do not document a prompt hook's input and output well enough to rely on, and Aider has no hook. Revisit when their documentation changes.)

A harness with no hook is not unprotected, only less protected: the command that types a notice into its pane labels it `[JEKT-UNVERIFIED-TRANSPORT`, and the instruction file the command installs tells the agent what that means.

The hook code is the `jekt-hook` crate (`crates/jekt-hook`). It depends on one thing from the rest of Jekt: the `jekt verify` contract (a prompt on standard input, one JSON object on standard output, exit status 0 when it answered).

Every hook must pass the shared hostile-prompt cases in [conformance/](conformance/).
