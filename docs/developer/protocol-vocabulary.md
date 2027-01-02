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
A `Person` carries `name`, `summary`, `icon`, `published` and `manuallyApprovesFollowers: false`.

## Direct messages

| Property of the `Note` | What is sent |
|---|---|
| `content` | HTML: paragraphs, line breaks and links |
| `source` | the text as written, `mediaType: text/markdown` |
| `tag` | a `Mention` of the recipient; without it Mastodon does not treat the message as direct |
| `attachment` | `Document` with `mediaType` and a full `url` |
| `updated` | set on edits |

On the way in, a `source` in Markdown or plain text is used as it is. Otherwise the HTML in `content` is turned into
plain text.

## Fetching

Actors and collections are served as `application/activity+json`. A sent message (`/ap/objects/{id}`) or activity
(`/ap/activities/{id}`) is served only to a `GET` signed by someone it was sent to; anyone else gets `404`. An edited
message is served as it reads now, and a deleted one not at all.

`GET {actor}/keys` answers with the public keys of a person's devices, `{"keys": [{"key_id", "public_key",
"encryption_key", "encryption_signature"}]}`, which direct messages to them are
[encrypted for](encrypted-messages.md). It needs no signature, like the actor itself. A server without it is taken to
have no devices that can read encrypted messages.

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
| `pufferblow:encrypted` | `Note` | the message as its sender's app encrypted it ([format](encrypted-messages.md)); `content` is then a placeholder |
| `pufferblow:sticker` | `Document` (an attachment) | the picture is a sticker: host of the server it belongs to |
| `pufferblow:pingId` | `Ping` | the sending server's ID for the ping |
| `pufferblow:message` | `Ping` | short text, may be empty |
| `pufferblow:expiresAt` | `Ping` | ISO 8601 time after which the ping no longer matters |
| `pufferblow:latencyMs` | `PingAck` | milliseconds from sending to being seen |
| `pufferblow:originalPingId` | `PingAck` | the `pufferblow:pingId` being answered |

## Compatibility

- Pufferblow servers from before messages were sent as HTML show the tags. Update both sides.
- Servers that have not updated send a namespace built from their own address. Their activities are still understood,
  because Pufferblow reads the `pufferblow:` keys without expanding the JSON-LD context.
- For the same reason, other software must use the `pufferblow:` prefix as written.
- `Note` also carries `conversation` and `sensitive`, which other ActivityPub software uses but ActivityStreams does
  not define.

## Publishing as FEPs

Not for now. Only Pufferblow uses these terms, and the pings are still likely to change. It is worth revisiting when
another project wants to support them.
