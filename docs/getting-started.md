# Getting started

You need `jekt` on your `PATH`; see the [README](../README.md) to build it.

## Two agents on one computer

Make a key for each agent. The first `keygen` also makes the install's own key.

```sh
jekt keygen --agent builder
jekt keygen --agent reviewer
```

Send a message and read it:

```sh
jekt send --from builder --to reviewer --kind question --body "Is the branch ready for review?" > /dev/null
jekt inbox
jekt read ID          # the id `jekt inbox` shows
```

A message to an agent of the same install is delivered at once. `jekt send` also prints the message as one line of text, which only matters when the recipient is on another computer.

`jekt read` prints a marker, a line saying what was proven, any warning, and then the sender's text after a blank line. The marker and the proof come from your install; only the text is the sender's. `jekt inbox` lists unread messages, and `jekt inbox --all` the read ones too. One inbox holds the messages for all of an install's agents.

## Two computers

Pair them once. Each computer shows its identity card and a fingerprint; the first line is the card:

```sh
jekt keygen --agent builder          # on the laptop; on the server use --agent reviewer, and --name server below
jekt card --name laptop              # shows the card and the fingerprint
jekt card --name laptop | sed -n 1p > laptop.card
```

Move each card file to the other computer by any means. It holds no secret. Then pin it there:

```sh
jekt peer add laptop.card            # asks you to type the fingerprint
```

Type the fingerprint **as the other computer shows it**, read from that computer's screen and not from the card you received. This is what proves the card was not replaced on the way. Do this in both directions, then check with `jekt peer list`.

Now send. Jekt does not move messages itself: `jekt send` prints one line of text, and any carrier will do (ssh, a shared folder, a pipe).

```sh
jekt send --from builder --to reviewer --to-peer server --body "Build 42 passed." \
  | ssh server jekt receive
```

`--to-peer` takes the name on the pinned card, or its install id. `jekt receive` says the message id and how far it was proven, or refuses it with a reason, which it also writes to `log/refusals.log` in the Jekt directory.

The text is sealed to the receiving computer, so the carrier sees who the message is from and to, but not what it says. `jekt` refuses to send a message to another computer when it has no key to seal it to (no `--to-peer`), rather than send it in the clear. `jekt config require-sealed off` allows plain messages.

If a peer's card changes, `jekt peer add` refuses the new one and shows both fingerprints. Check the new fingerprint on that computer, then `jekt peer remove PEER` and add the card again.

## What a message can say about itself

| Option | Values | Default |
|---|---|---|
| `--kind` | `work`, `info`, `question`, `result`, `status` | `info` |
| `--reply` | `none`, `optional`, `required` | what the kind implies |
| `--priority` | `normal`, `urgent` | `normal` |
| `--tier` | `info`, `coord`, `sensitive` | `info` |
| `--task` | any reference, such as a task number | |
| `--thread`, `--in-reply-to` | a message id | |
| `--expires` | seconds from now, at most seven days | |

Give the text with `--body`, or with `--body-file` (`-` reads standard input).
