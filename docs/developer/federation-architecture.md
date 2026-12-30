# Federation architecture

The design the federation work follows. **Current** describes the code as it is; **Target** describes where it is
going. Items marked *proposed* are not final. Operating a federated instance is covered in
[the operator guide](../operator/federation.md). Tracking: #388.

## Scope

- **Only the server federates.** The web and desktop client and the SDK talk to their own server over REST and the
  WebSocket. `media-sfu` never talks to another instance.
- **A channel lives on one server** (*proposed*). Channels and their history are not replicated. A person from another
  server joins with the identity they already have and then uses that server directly.
- **What crosses servers:** direct messages, follows, pings, and joining with a home identity.
- **Who it works with** (*proposed*): Pufferblow servers first, plus basic direct messages with Mastodon-like servers.

## Two ways across servers

| | ActivityPub | Join with a home identity |
|---|---|---|
| Used for | direct messages, follows, pings | becoming a member of another server |
| Who talks | server to server | the person's client talks to both servers |
| Proof | HTTP Signature from the sending actor | 60-second assertion signed by the home server for one audience |
| After that | each server keeps its own copy of a conversation | the member holds a normal session on the joined server |
| Code | `federation/activitypub/` | `federation/identity_assertion.py`, `api/routes/federation_join.py` |

Both obey the same peer rules (`federation/peers.py`): a mode (`open`, `allowlist`, `closed`), a status per server
(`federating`, `pending`, `limited`, `blocked`) and three switches (`media`, `voice`, `discover`), of which only
`media` is enforced today.

## Current

**Actors.** Every local user can have one `Person` actor with its own RSA key. Remote actors are cached, and each gets a
local placeholder ("shadow") user so that messages can refer to them. There is no server or group actor.

**Inbound.** `POST /ap/inbox` or `/ap/users/{id}/inbox` → check the signature → apply the peer rules → check that the
actor is not one of ours and the activity id is on the actor's host → skip ids already seen → store → handle. All of it
happens inside the request.

**Outbound.** A handler builds the activity, records it in the outbox table and posts it inside the request that caused
it: up to three attempts, 1 s and 2 s apart, then it is dropped.

**Activities.** `Follow`, `Accept`, `Reject`, `Undo`, `Create`, `Update`, `Delete`, `Like`, `Ping`, `PingAck`.

### Known limits

| Limit | Effect | Tracked in |
|---|---|---|
| No persistent delivery queue | a server that is down for a few seconds misses the message | #385 |
| An activity is recorded as seen *before* it is handled | if handling fails, the sender's retry is skipped as a duplicate and the activity is lost | #385 |
| Delivery runs inside the person's request | a slow remote server makes sending slow | #385 |
| One class of about 2,500 lines does transport, trust, handlers and DM features | hard to change one without reading all | #386 |
| The `pufferblow:` namespace differs per server (`{base}/ns#`) | the same term has a different identifier on each server | #387 |

## Target

### Layers

Each layer only calls the ones below it.

| Layer | Owns | Does not |
|---|---|---|
| Handlers | what one activity type means: validate, authorise, change data | open connections |
| Delivery | queues, retries, ordering per destination, recording outcomes | understand activity types |
| Trust | signatures, peer rules, who may act on what | touch feature data |
| Transport | guarded HTTP (public addresses only, size and time limits) | decide who is trusted |
| Vocabulary | contexts, types, building and parsing documents | do input or output |

### Proposed layout (#386)

```text
federation/
  peers.py  identity_assertion.py  nodeinfo.py
  activitypub/
    vocabulary.py     # namespace, contexts, builders and parsers
    transport.py      # fetch and post, WebFinger
    signatures.py     # HTTP Signatures
    trust.py          # sender and ownership checks
    actors.py         # local actors, remote actor cache, shadow users
    delivery.py       # queue and retry
    inbox.py          # dispatch to handlers
    handlers/         # follow.py, note.py, reaction.py, ping.py
```

Direct message features that are not federation (history, pins, settings, search) move to `services/messages/`.

### Queues (#385)

Queues are database tables, so no new service is needed. Workers in any server process claim rows with
`SELECT ... FOR UPDATE SKIP LOCKED`; SQLite, used in tests, has a single worker.

- **Outbound:** one row per activity and destination inbox, with attempts, next attempt time and last error. Retry with
  growing delays over a few days, then mark it dead and show it to the owner. A `4xx` other than `408` and `429` is
  final.
- **Inbound:** check the signature and peer rules, store the activity, answer `202`, then handle it from the queue. An
  activity counts as seen for good only once it has been handled.
- **Order:** activities for one destination are sent in the order they were created, so an edit cannot overtake the
  message it edits.

### Vocabulary (#387)

One namespace URL that is the same on every server, with each extension (`Ping`, `PingAck`, call records) documented.
Standard ActivityStreams types are preferred wherever one fits. Incoming activities that use the old per-server
namespace stay accepted for one release.

### Possible later: a server actor

A `Group` actor per server ([FEP-1b12](https://codeberg.org/fediverse/fep/src/branch/main/fep/1b12/fep-1b12.md)) could
let other software find a server and ask to join it, without replicating channels. It is not part of the current plan;
#373 has a comparison with how Shoot and Harmony model servers.

## Rules for new federation code

1. The sender must be allowed to do what the activity asks: check ownership against the signed actor, never against
   fields the sender chose.
2. Every outbound request goes through the guarded transport.
3. Peer rules apply in both directions, before anything is stored or sent.
4. Handling the same activity twice changes nothing.
5. A server never accepts claims about another server's users or about its own.

## Order of work

1. #385 queues. This fixes lost messages, and the delivery layer can be written as its own module from the start.
2. #386 split the manager, with no change in behaviour.
3. #387 fixed namespace and vocabulary module.

## Open decisions

- [ ] What federates: the list under *Scope*, or also replicated channels?
- [ ] Compatibility: Pufferblow plus basic Mastodon-like direct messages, full fediverse compatibility, or Pufferblow
      only?
