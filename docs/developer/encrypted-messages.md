# End-to-end encrypted direct messages

Direct messages, and the files in them, are encrypted by the sender's app and opened by the recipient's. The servers
in between store and pass on what they cannot read. This page is the format, for anyone writing an app or a server.
The client's side of it is in `src/features/dms/crypto/` of the client repository.
The Python SDK's is `pypufferblow/encryption.py`.

## What the servers still know

- who writes to whom, when, from which device, and how big a message and its files are
- replies (which message is answered), forwards, pins, reactions and stickers
- messages to someone whose app has no keys, which are only sent if the sender agrees to send them unencrypted

Messages from before this existed stay as they were: encrypted at rest with keys the server holds.

A server can withhold, delay or repeat messages. It can also hand out a key of its own as if it were a new device of
one of the two people. The apps cannot prevent that, but they make it show: see [Trust](#trust).

There is no forward secrecy. Whoever gets a device's private key can read every message that was sealed for that
device. Apps keep the key where it cannot be exported.

## Keys

Each device has two P-256 key pairs, made on the device:

- the **identity key** (ECDSA) signs. Calls use the same one. Its id is the first 32 hex digits of
  `SHA-256(x || y)`, over the raw coordinates.
- the **encryption key** (ECDH) is what messages to the device are encrypted for. The identity key signs this text:

```text
pufferblow-dm-device-v1
{key id of the identity key}
{x of the encryption key, base64url}
{y of the encryption key, base64url}
```

Signatures are ECDSA with SHA-256, as raw `r || s`, in base64url. No base64url here has padding.

An app registers both with `PUT /api/v1/identity-keys`. A person can have ten devices. Before sending, it asks
`GET /api/v1/dms/keys?peer=` for the devices of both people. For someone elsewhere the server asks theirs at
`GET {actor}/keys`. An app must check each device it is given: the key id, and the signature over the encryption key.

`502` from `dms/keys` means the other server could not be asked. Never treat that as "has no keys".

## A message

```json
{
  "v": 1,
  "conversation": "dm-…",
  "from": "key id of the sender's identity key",
  "ephemeral": { "x": "…", "y": "…" },
  "keys": { "key id of a device": "the message's key, encrypted for it" },
  "iv": "…",
  "body": "…",
  "signature": "…"
}
```

To seal one:

1. Make a random 32-byte message key, a random 12-byte `iv`, and an ephemeral P-256 key pair.
2. Encrypt the body with AES-256-GCM under the message key and `iv`. The additional data is
   `pufferblow-dm-body-v1\n{conversation}\n{from}`.
3. For each device of both people, the sending one included: take the ECDH secret of the ephemeral key and the
   device's encryption key, and derive an AES-256 key from it with HKDF-SHA-256, a salt of 32 zero bytes and the info
   `pufferblow-dm-key-v1\n{conversation}\n{key id}`. Encrypt the message key with that by AES-256-GCM, with a nonce of
   12 zero bytes (each of these keys is used once).
4. Sign these lines, joined by `\n`, with the identity key: `pufferblow-dm-v1`, `conversation`, `from`, `ephemeral.x`,
   `ephemeral.y`, then `{key id}:{encrypted key}` for each entry of `keys` in the order of the ids, `iv`, `body`.

The body is JSON, filled up with spaces to a multiple of 256 bytes:

```json
{
  "v": 1,
  "id": "made by the sender; an edit keeps it",
  "sent_at": "2027-01-02T10:00:00.000Z",
  "text": "…",
  "files": [
    { "ref": "…", "name": "reef.jpg", "type": "image/avif", "size": 48213, "key": "…", "preview": "data:image/webp;base64,…", "description": "…" }
  ]
}
```

To open one, an app checks that:

- `conversation` is the conversation it was found in
- `from` is a device of the person the server names as its author, and the signature is that device's
- no other message had the same `id` in its body, and an edit has the `id` of what it edits

If one of these fails, the text must not be shown as that person's.

## Files

Each file has a random AES-256 key of its own, which is in the message. It is encrypted in pieces of 1 MiB with
AES-256-GCM. The nonce is the number of the piece (from 0) as 12 bytes, big-endian. The additional data is `last` for
the last piece and `more` for the others, so nothing can be cut off or moved.

It is uploaded with `encrypted=true`, and the message's `attachments` name it by its `ref`. The server cannot do for
it what it does for other files, so the sender's app does: it checks the type and the limits, takes the metadata
(place, device, dates) out of pictures and videos, and makes the small preview. The server only applies the largest
of its size limits. A moderator cannot see what is in such a file.

## Trust

Keys come from servers, so an app remembers every device it has seen for a person, and for its own account:

- the first devices of a person are trusted as they come
- a device that turns up later can read messages from then on, and the app says so to both people
- once two people have compared safety numbers, nothing is sent after a device was added until the sender agrees
- someone who had keys before is never written to unencrypted because a server now says they have none

The **safety number** is the first 60 bytes of `SHA-512` over `pufferblow-dm-safety-v1\n{conversation}\n{A}\n{B}`, where
A and B are the sorted key ids of each person joined by commas, in alphabetical order. Every 5 bytes, as a big-endian
number modulo 100000, give one of 12 groups of 5 digits.

A new device cannot read what was sent before it was signed in. A server remembers the devices of people on other
servers for 30 seconds, so a message sent just after a sign-in there can miss the new device.

## What a server does

`services/messages/sealed.py` checks the shape and size (256 KB, 20 devices). The message is stored in
`messages.encrypted`, and its ordinary text is a fixed notice that older apps show. It is not indexed, so the apps
search direct messages themselves. An edit of an encrypted message must be encrypted too. A forward of one, or to an
encrypted conversation, is sent again by the app.

Between servers it travels on the `Note` as `pufferblow:encrypted` (see the
[protocol vocabulary](protocol-vocabulary.md)).
