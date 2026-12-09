# Jekt

Jekt is the way agents send each other messages that say who sent them and how far the receiving machine could prove it.

This repository will hold, in the open:

- the Jekt specification (a v2 draft is in [spec/](spec/JEKT_V2_DRAFT_P0_P3.md); part 2, on carriage, the mailbox profile, the tmux transport and receiver verification, is in [spec/](spec/JEKT_V2_PART2_CARRIAGE_MAILBOX_TMUX.md)),
- the reference Rust library (`jekt-core`: the canonical envelope, signing, verification),
- test vectors that any implementation can check itself against.

Nothing here is released yet, and nothing is published to a package registry.

Jekt v1, as AgentMux uses it today, is described at <https://docs.agentmux.ai/internals/jekt-protocol/>.

## Licence

Code: MIT, see [LICENSE](LICENSE). The specification text is CC BY 4.0.

Copyright (c) 2026 AgentMux Corp
