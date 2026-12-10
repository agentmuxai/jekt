# Jekt

Jekt is the way agents send each other messages that say who sent them and how far the receiving machine could prove it.

This repository will hold, in the open:

- the Jekt specification (a v2 draft is in [spec/](spec/JEKT_V2_DRAFT_P0_P3.md); part 2, on carriage, the mailbox profile, the tmux transport and receiver verification, is in [spec/](spec/JEKT_V2_PART2_CARRIAGE_MAILBOX_TMUX.md)),
- the reference Rust library (`jekt-core`: the canonical envelope, signing, verification),
- test vectors that any implementation can check itself against.

## The `jekt` command

Build it with `cargo build -p jekt-cli`. Every command works on `~/.agents/jekt` (or the directory `JEKT_HOME` names); directories are mode 0700 and key files 0600.

```text
jekt keygen [--agent NAME]       make this install's key, and an agent's key and certificate
jekt card [--name NAME]          show this install's identity card and its fingerprint
jekt peer add CARD               pin another install, after you type the fingerprint its computer shows
jekt peer list                   the pinned installs
jekt send --from A --to B ...    make and sign a message; prints text any carrier can move
jekt receive [FILE]              check a message that arrived and store it in the inbox
jekt inbox [--all]               list the messages, oldest first
jekt read ID                     show a message: the marker this install computes, what was proven, the text
jekt target set AGENT --tmux S:W.P [--submit] [--verifier]
                                 type a notice line into this pane when a message for AGENT arrives
jekt notice ID / jekt notify ID  print / type the notice line of a message in the inbox
jekt verify                      read a prompt on standard input; say which notice lines in it are real (JSON)
```

Pairing two installs: each runs `jekt card`, the card goes to the other computer by any means, and the person types the fingerprint the other computer shows into `jekt peer add`. A message from an install that is not pinned is stored and shown as `self-declared`; one whose certificate does not check is shown as `unverified`.

Nothing here is released yet, and nothing is published to a package registry.

### Install on Arch Linux

```sh
git clone https://github.com/agentmuxai/jekt.git
cd jekt/packaging/arch
makepkg -si
```

This builds the current main and installs `jekt`, `jekt-hook` and `jekt-wrap` in `/usr/bin`. The files each harness's hook needs are under `/usr/share/jekt/adapters`; see [adapters/](adapters/).

Jekt v1, as AgentMux uses it today, is described at <https://docs.agentmux.ai/internals/jekt-protocol/>.

## Licence

Code: MIT, see [LICENSE](LICENSE). The specification text is CC BY 4.0.

Copyright (c) 2026 AgentMux Corp
