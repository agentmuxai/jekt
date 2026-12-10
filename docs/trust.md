# What Jekt proves

## The trust values

`jekt read` shows a `TRUST` value that your install computed. The sender cannot set it.

| `TRUST` | Meaning |
|---|---|
| `peer-verified` | The signature checks out against an install you pinned (or your own). |
| `unverified` | The message names an install you pinned, but that install's certificate for the sender's key is missing or does not check. |
| `self-declared` | The sender's install is not pinned here, so nothing could be checked: the sender is only who the message says. |

A message whose signature fails is refused and never reaches the inbox.

A message read after a notice was typed into a pane with no verifier is never shown above `self-declared`.

`TIER` is also computed by your install: `coord`, or `sensitive` when the sender marked the message so. A sender can raise the care a message gets, not lower it. A `sensitive` message that is not proven also carries `ESCALATE=required` and a warning to ask the user before acting.

## What this gives you

- A message from a pinned install cannot be changed on the way without the check failing, whatever carried it.
- A message body, a web page or another computer's output cannot produce a notice line that `jekt verify` accepts.
- A message delivered once is refused if it arrives again.

## What it does not

- **It does not make a message safe to obey.** A verified sender can still be wrong, or have been talked into sending something.
- **It does not protect you from programs running as your own user.** They can read the keys in the Jekt directory and type into your terminals.
- **It does not hide a message.** The text is signed, not encrypted. Use a carrier that keeps it private.
- **It does not prove a person.** A signature shows which install and agent sent a message, never that a human wrote it.
- **A harness without a hook is less protected.** It has the labelled notice and the instructions in [Receiving messages](receiving.md), and relies on the agent following them.

The full rules are in the [specification](../spec/JEKT_V2_PART2_CARRIAGE_MAILBOX_TMUX.md).
