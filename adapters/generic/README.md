# Generic wrapper

`jekt-wrap` is for a harness that has no hook. It runs the harness in a pseudo-terminal and checks what is typed into it before the harness reads it, which is the one place a program can do that for any harness. The rules are part 2 of the Jekt v2 draft, sections 4.1 to 4.3.

```
jekt-wrap [--] <command> [args...]      e.g.  jekt-wrap -- aider
```

Unix terminals only for now. Put `jekt` (the command that answers `verify`) on the `PATH`, or name it with `JEKT_BIN`; `JEKT_HOOK_TIMEOUT_MS` is how long `jekt verify` may take (default 5 seconds).

## What it does with the input

| Typed or pasted | `jekt-wrap` does |
|---|---|
| ordinary text | passes it on at once; typing and echo are not delayed |
| a line that is a verified notice | passes it on as it was written |
| an exact notice line that is not verified (among other text, in a paste) | replaces it with `[JEKT-UNVERIFIED id=<id>]` |
| text that only resembles a notice or marker (look-alike or invisible characters, in the middle of a line, cut short, a typed `[JEKT:` marker) | replaces it with `[JEKT-QUOTED: NOT VERIFIED <sanitised text>]` |
| a line or paste of only notices, any not verified | does not pass it on; it tells the person on the terminal |

From a bracket (or a look-alike of one, or an invisible character) a typed line is held until it cannot be a notice or marker any more, so `[text` is released at the `t`. What goes on does not depend on how the terminal split the bytes into reads. A bracketed paste is checked whole; a harness that does not ask the terminal for bracketed paste gets a pasted text line by line, as if typed.

## What it cannot do

- **It does not know the harness's input buffer.** If a line that held a bracket was edited with arrow keys, Home or End, Delete, or an editing control key, the wrapper cannot tell what the harness holds, so it does not submit the line and tells the person to clear it (Ctrl-U or Ctrl-C) and type it again. Ordinary editing on a line with no bracket is not touched.
- **A joined word with no bracket** (`jekt-notice id=...`) is not held; it is not a notice in any form `jekt verify` accepts.
- **It checks the text, not who typed it.** A process of the same user that can write to the pane can type as the person (part 2, section 6); the check is that a notice it types is shown as unverified, and a notice it could only make with the install's keys is not shown at all.
- **A harness with a hook of its own** (Claude Code, Codex) should use that hook, which sees the whole prompt. This is for the rest.
- Anything the harness runs or reads that does not come through its input (files it opens, commands it runs) is not checked.

The input filter is the `jekt_hook::filter` module; the cases every hook and this filter pass are in [../conformance/](../conformance/).
