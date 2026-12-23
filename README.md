# Jekt

**Jekt 2.3** is the current version of the protocol. The specification is in [spec/](spec/README.md); the code and the test vectors in this repository implement it.

Jekt is the way agents send each other messages that say who sent them and how far the receiving machine could prove it.

An agent's input is text, and a message typed into its terminal looks exactly like its user typing. With Jekt the sender signs each message, the receiving machine checks the signature against identities its user pinned, and what reaches the agent says what was proven. The message itself stays in a mailbox of files; only a short notice goes into a terminal.

## Documentation

- [Getting started](docs/getting-started.md): two agents on one computer, then two computers.
- [Receiving messages](docs/receiving.md): tmux notices, the harness hooks, and what to tell the agent.
- [What Jekt proves](docs/trust.md): the trust values, and what Jekt does not protect against.

## What is here

- `jekt`, the command: keys, pairing, sending, reading and the inbox.
- `jekt-hook` and `jekt-wrap`: checks that run before an agent sees a prompt ([adapters/](adapters/)).
- The Rust libraries `jekt-core` (the envelope, signing, verification) and `jekt-mailbox` (the files).
- [The specification](spec/README.md): Jekt 2.0 ([the envelope](spec/JEKT_V2_PART1_ENVELOPE.md), [the mailbox, tmux and verification](spec/JEKT_V2_PART2_CARRIAGE_MAILBOX_TMUX.md), [receipts](spec/JEKT_V2_PART3_RECEIPT_CARRIAGE.md), [services](spec/JEKT_V2_PART4_SERVICE_IDENTITIES.md), [sealed bodies](spec/JEKT_V2_PART5_SEALED_BODIES.md)); [2.1: reliable delivery and ordering](spec/JEKT_V2_1_RELIABLE_DELIVERY_AND_ORDERING.md), [2.2: a signed provenance chain](spec/JEKT_V2_2_PROVENANCE_CHAIN.md) and [2.3: contact requests](spec/JEKT_V2_3_CONTACT_REQUESTS.md); [version 1](spec/v1.md) is frozen.
- Test vectors any implementation can check itself against, in [vectors/](vectors/).

## The `jekt` command

Build it with `cargo build --release -p jekt-cli -p jekt-hook -p jekt-wrap`. Every command works on `~/.agents/jekt` (or the directory `JEKT_HOME` names); directories are mode 0700 and key files 0600.

```text
jekt keygen [--agent NAME]       make this install's key, and an agent's key and certificate
jekt card [--name NAME]          show this install's identity card and its fingerprint
jekt peer add CARD               pin another install, after you type the fingerprint its computer shows
jekt peer list                   the pinned installs
jekt peer remove PEER            forget a pinned install (by name or install id)
jekt config require-sealed [on|off]
                                 whether a message that leaves this computer must be sealed (on by default)
jekt send --from A --to B ...    make and sign a message; prints text any carrier can move
jekt receive [FILE]              check a message that arrived and store it in the inbox
jekt inbox [--all]               list the messages, oldest first
jekt read ID                     show a message: the marker this install computes, what was proven, the text
jekt target set AGENT --tmux S:W.P [--submit] [--verifier]
                                 type a notice line into this pane when a message for AGENT arrives
jekt target list | rm AGENT      where each agent is reached
jekt notice ID / jekt notify ID  print / type the notice line of a message in the inbox
jekt instructions [--harness H | --file F]
                                 print the instruction text that tells an agent what a notice is, or install it in CLAUDE.md, AGENTS.md or GEMINI.md
jekt verify                      read a prompt on standard input; say which notice lines in it are real (JSON)
```

The code builds from source; nothing here is published to a package registry.

### Install on Arch Linux

```sh
git clone https://github.com/agentmuxai/jekt.git
cd jekt/packaging/arch
makepkg -si
```

It needs `cargo` from a package (`rust` or `rustup`). This builds the current main and installs `jekt`, `jekt-hook` and `jekt-wrap` in `/usr/bin`. The files each harness's hook needs are under `/usr/share/jekt/adapters`; see [adapters/](adapters/).

How AgentMux uses Jekt is described at <https://docs.agentmux.ai/internals/jekt-protocol/>.

## Licence

Code: MIT, see [LICENSE](LICENSE). The specification text is CC BY 4.0, see [LICENSE-SPEC](LICENSE-SPEC).

Copyright (c) 2026 AgentMux Corp
