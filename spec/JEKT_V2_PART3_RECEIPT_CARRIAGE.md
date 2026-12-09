# Jekt v2, part 3: how a receipt travels

Status: draft, for review. Part 1 (`JEKT_V2_DRAFT_P0_P3.md`) defines a receipt (section 7.4): what it says, who signs it, how a sender checks it. This part says how one is carried back, on the transports that carry a message as text (part 2, section 1). It changes nothing in section 7.4.

## 1. Carriage

A receipt is carried as the text of an ordinary message from the receiving agent to the sending agent:

```
amx-jekt-v2-receipt:<the signed receipt, as one line of JSON>
```

- The prefix is followed at once by the receipt object of section 7.4 (`{"receipt": {...}, "sig": {...}}`), with no space and no line break. A message that has the prefix and anything else after the object is not a receipt.
- The message is made and signed by the transport as any other message is, from the agent the original message was for to the agent that sent it. The transport's signature covers the receipt text. The receipt's own signature is the instance key's, over the receipt (section 7.4), and it is the only thing that makes it a receipt.
- A receipt is never a message to a person or an agent. The sending machine takes it before delivery, checks it (section 2) and does not inject it into any conversation, whether or not it verifies.

## 2. What the sending machine does

1. It finds a text that starts with the prefix. It does not treat it as a receipt unless the transport proved the message's sender (the same condition as for an envelope, part 2, section 1.2).
2. It reads the receipt object. It looks up the message the receipt names (`msg`) among the messages it sent and the hash it recorded for it (`env`). A receipt for a message it did not send is dropped, as section 7.4 says.
3. It checks the receipt in the order of section 7.4: shape and bounds, then `by` and the signature against the key of the instance the message went to, then `msg` and `env`.
4. It keeps the state for the message. A later `accepted` never replaces a terminal state. A second terminal receipt for the same message is dropped.
5. Whatever the result, nothing is delivered to an agent and no receipt is sent for a receipt.

The key of the instance a message went to is the one the transport knows for it: the paired peer's key on a LAN, the key the directory publishes for the install on the cloud route. A machine that has no key for that instance drops the receipt and shows the message as unconfirmed.

## 3. When the receiving machine sends one

Only for a message whose envelope has `receipt: true` (part 1, section 5.1 and 7.4). A sender sets it only when its machine does what section 2 says, so a machine that does not take receipts is never sent one. Then:

- `refused`: for a message that carried an envelope and was refused, with the code of part 1, section 9, as `reason`. A message that could not be read as an envelope has no id or hash to name and gets no receipt.
- `delivered`: when the message was injected into the agent's conversation.
- `expired`: when a message it accepted passed `expires` before it could be delivered.
- `accepted`: only for a message it held (an agent that was not running, a session it did not wake). A message delivered at once gets `delivered` and no `accepted`.

At most one `accepted` and one terminal receipt are sent for a message. A receiving machine may send none to a sender it does not know (section 7.4).

## 4. Limits

A receipt tells the sending agent what the receiving machine did, not what the receiving agent did with it: `delivered` is not "read". A hop that is not the receiving machine does not make a receipt and does not pass one off as its own (section 7.4); on a route with a hop, the receipt reaches the sender as an ordinary message from the receiving agent over the same hop.
