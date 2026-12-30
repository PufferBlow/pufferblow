# Federation vocabulary

What Pufferblow sends to other servers and what it accepts from them. Standard terms are
[ActivityStreams 2.0](https://www.w3.org/TR/activitystreams-vocabulary/).

## Activities

| Activity | Object | Sent | Accepted | Meaning |
|---|---|---|---|---|
| `Follow` | actor | yes | yes | follow a person |
| `Accept` | the `Follow` | yes | yes | the follow is accepted |
| `Reject` | the `Follow` | no | yes | the follow is refused |
| `Create` | `Note` | yes | yes | a direct message |
| `Update` | `Note` | yes | yes | a direct message was edited |
| `Delete` | the message's ID | yes | yes | a direct message was deleted |
| `Like` | the message | yes | yes | a reaction; the emoji is in `content` |
| `Undo` | `Follow` or `Like` | yes | yes | unfollow, or take a reaction back |
| `Ping` | none | yes | yes | ask for someone's attention (extension) |
| `PingAck` | the `Ping`'s ID | yes | yes | the ping was seen (extension) |

Other types are stored and otherwise ignored.

Actors are `Person` for people and `Application` for the server itself (`/ap/actor`).

## Extensions

The namespace is `https://pufferblow.space/ns/v1#`, written `pufferblow:`. It is the same on every server. `v1` changes
only if the meaning of an existing term changes.

```json
"@context": [
  "https://www.w3.org/ns/activitystreams",
  {
    "pufferblow": "https://pufferblow.space/ns/v1#",
    "Ping": "pufferblow:Ping",
    "PingAck": "pufferblow:PingAck"
  }
]
```

The two types, `pufferblow:Ping` and `pufferblow:PingAck`, are written `Ping` and `PingAck` on the wire.

| Term | On | Value |
|---|---|---|
| `pufferblow:visibility` | `Note` | `"direct"` |
| `pufferblow:kind` | `Note`, `Ping`, `PingAck` | `"dm"`, `"user_ping"`, `"user_ping_ack"` |
| `pufferblow:forwardedFrom` | `Note` | ID of the message that was forwarded |
| `pufferblow:pingId` | `Ping` | the sending server's ID for the ping |
| `pufferblow:message` | `Ping` | short text, may be empty |
| `pufferblow:expiresAt` | `Ping` | ISO 8601 time after which the ping no longer matters |
| `pufferblow:latencyMs` | `PingAck` | milliseconds from sending to being seen |
| `pufferblow:originalPingId` | `PingAck` | the `pufferblow:pingId` being answered |

## Compatibility

- Servers that have not updated send a namespace built from their own address. Their activities are still understood,
  because Pufferblow reads the `pufferblow:` keys without expanding the JSON-LD context.
- For the same reason, other software must use the `pufferblow:` prefix as written.
- `Note` also carries `conversation` and `sensitive`, which other ActivityPub software uses but ActivityStreams does
  not define.

## Publishing as FEPs

Not for now. Only Pufferblow uses these terms, and the pings are still likely to change. It is worth revisiting when
another project wants to support them.
