# Federation architecture

How Pufferblow talks to other servers: what it does today, and what it is meant to do. **Today** describes the code as
it is. **Target** is the plan; what has been decided is listed [at the end](#decisions). Operating a federated instance
is covered in [the operator guide](../operator/federation.md), and the exact wire format in
[the vocabulary](protocol-vocabulary.md).

## Issues

| Issue | State | What it covers |
|---|---|---|
| [#388](https://github.com/PufferBlow/pufferblow/issues/388) ActivityPub architecture: tracking | open | the overall work |
| [#384](https://github.com/PufferBlow/pufferblow/issues/384) Write the ActivityPub architecture document | done | this document |
| [#373](https://github.com/PufferBlow/pufferblow/issues/373) Cooperate with other ActivityPub Discord projects | open | interoperability, and the comparison this design starts from |
| [#385](https://github.com/PufferBlow/pufferblow/issues/385) Persistent delivery and inbox queues | done | [Delivery](#delivery) |
| [#386](https://github.com/PufferBlow/pufferblow/issues/386) Split `ActivityPubManager` into modules | done | [Code](#code) |
| [#387](https://github.com/PufferBlow/pufferblow/issues/387) Vocabulary and a fixed namespace | done | [the vocabulary](protocol-vocabulary.md) |

## In one page

- **A server is a community.** It gets one `Group` actor, following
  [FEP-1b12](https://codeberg.org/fediverse/fep/src/branch/main/fep/1b12/fep-1b12.md). Channels are not actors.
- **The server that owns a channel decides everything about it.** Others send requests; the host checks them and relays
  what it accepts.
- **The core speaks one language, adapters speak the others.** Feature code never sees ActivityPub. Differences between
  other software live in small *dialect* adapters that change the shape of documents and never the rules.
- **Standard shapes first.** A peer we know nothing about gets plain ActivityStreams and FEPs. Of the FEPs used here,
  only 1b12 is final; 7888, bebd and 5219 are drafts and may change. FEP-1b12 was written for forums, so using it for
  chat goes beyond what it describes.
- **Off by default.** No channel leaves the server unless its owner turns that on.
- **Only the server federates.** The web and desktop client and the SDK talk to their own server over REST and the
  WebSocket. `media-sfu` never talks to another instance today; [that is planned to change](#voice-across-servers).

# Part 1: today

## What crosses servers

| Feature | State | How |
|---|---|---|
| Finding a person | works | WebFinger `acct:name@host`, then the actor document |
| Describing a server | works | NodeInfo 2.0, and `/ap/actor` |
| Follow and unfollow | works, accepted automatically unless the person chooses to approve | `Follow`, `Accept`, `Undo`; an incoming `Reject` is honoured |
| Direct messages: send, edit, delete | works | `Create`, `Update`, `Delete` of a `Note` |
| Replies, forwards, attachments | works | `inReplyTo`, `pufferblow:forwardedFrom`, `Document` |
| Reactions on direct messages | works | `Like` with the emoji in `content`, and `Undo` |
| Pings | works, Pufferblow only | `Ping`, `PingAck` |
| The community: find it, follow it, leave it, member list | works | `Group` at `/ap/community`, [below](#the-community); off until the owner turns it on |
| Joining a server with a home identity | works, Pufferblow only | signed assertion, [below](#joining-with-a-home-identity) |
| Channels and channel messages | not federated | |
| Voice and calls | not federated | calls work between people on one server |
| Profile changes and account deletion | works | `Update` and `Delete` of the `Person` |
| Account move | not handled | no `Move` |
| Block and report between servers | not implemented | no `Block` or `Flag` |

## Actors, discovery and endpoints

| Actor | Type | Address | Key |
|---|---|---|---|
| A user | `Person` | `/ap/users/{user_id}` | RSA 2048, made when first needed |
| The server | `Application` | `/ap/actor` | its own; signs what the server fetches |
| The community | `Group` | `/ap/community` | its own |

A person from elsewhere is cached as a remote actor and gets a local placeholder ("shadow") user, so that messages,
reactions and membership can refer to them like anyone else.
Until they join, that account is only a record: it has no actor here and WebFinger does not answer for it.
Its bio and picture are copied from their server and follow their changes. The name stays `fedi_…`: there is no
separate display name. The picture is linked, not copied, like attachments, so a client fetches it from their server.
When they delete their account the record is erased, unless they are a member who signs in here.

A person who chooses to approve followers (`PUT /api/v1/federation/followers/approval`) answers them under
`/api/v1/federation/followers/requests`. In the app this is under Settings, Privacy.

Changes and deletions go to followers, the people they follow and those they have exchanged messages with. A deletion
is sent once, at once: a server that is down then does not hear of it.

| Endpoint | Purpose | Who may read |
|---|---|---|
| `/.well-known/webfinger`, `/.well-known/nodeinfo`, `/nodeinfo/2.0` | discovery | anyone |
| `/ap/users/{id}`, `/followers`, `/following`, `/outbox` | actor and collections; the outbox is always empty | anyone |
| `/ap/actor`, `/ap/actor/outbox` | the server's actor | anyone |
| `/ap/community`, `/outbox` | the community; the outbox is empty | anyone, once it is on |
| `/ap/community/followers`, `/moderators` | members and moderators | anyone sees how many; names need a signed `GET` from a member's server |
| `/ap/objects/{id}`, `/ap/activities/{id}` | what was sent | a signed `GET` by someone it was sent to |
| `/ap/inbox`, `/ap/users/{id}/inbox`, `/ap/community/inbox` | delivery | signed `POST` |

The public address comes from the instance's own name (`public_host`, `public_scheme`), never from a request.

## Receiving

```text
POST inbox ▸ signature ▸ peer rules ▸ actor is not ours, activity id is on the actor's host
           ▸ claim the id (a repeat stops here) ▸ handler for the type ▸ record the outcome
```

An activity counts as seen only once it has been handled. A refusal is passed back to the sender. If handling fails on
this server, the sender gets `202` and the activity is retried from the database. Types without a handler are stored and
ignored.

## Delivery

A handler records the activity in the outbox table and queues one delivery per inbox, using the shared inbox when there
is one. A worker signs and posts it. Order is kept per sender and inbox. Failures are retried after 30 s, 2 min,
10 min, 1 h, 6 h, 12 h and twice more a day apart, about three days in all; a `4xx` other than `408` and `429` is
final. A claimed row has a two-minute lease, so several server processes can run workers. Finished rows are removed
after 30 days.

## Trust and privacy

- **Signatures:** draft-cavage, `rsa-sha256`. A delivery must cover `(request-target)`, `host`, `date` and `digest`,
  within 12 hours. Fetches of actors and WebFinger are signed by the server's actor; NodeInfo is asked for unsigned.
  `[activitypub] require_http_signatures` can turn off the inbox check; fetching sent messages always requires a
  signature.
- **Peer rules:** a mode (`open`, `allowlist`, `closed`), a status per server (`federating`, `pending`, `limited`,
  `blocked`) and three switches (`media`, `voice`, `discover`), of which only `media` is enforced. They apply in both
  directions. The server owner manages them under `/api/v1/federation/peers`.
- **Outgoing requests** go only to public addresses over `https`, with limits on time and size. Deliveries do not
  follow redirects. `PUFFERBLOW_ALLOW_PRIVATE_FEDERATION=1` lifts this for local testing.
- **Ownership:** a sender may only edit, delete or react to what is theirs or was sent to them, and a conversation is
  derived from its two people, never taken from the sender.
- **Storage:** stored activities and messages are encrypted with keys the server holds.
- **Direct messages** are end-to-end encrypted by the apps when both support it, so neither server can read them. See
  [encrypted messages](encrypted-messages.md).

## Joining with a home identity

Membership across Pufferblow servers does not use ActivityPub activities. The person's client asks their home server for
an assertion (60 seconds, one use, one audience), signed with their actor's key, and presents it to the server being
joined, which checks it against the actor document. The join policy (open, invite or approval) applies, and the person
then holds a normal session there. Code: `federation/identity_assertion.py`, `api/routes/federation_join.py`.

## The community

The owner turns it on and picks its name (`PUT /api/v1/federation/community`; `community@host` unless changed). The
name is one no person has, and nobody can sign up with it or rename to it. There is no client screen for this yet.

A `Follow` sent to it is answered by the join mode:

| Join mode | Answer |
|---|---|
| open | `Accept` |
| request | waits in the same list of join requests as everyone else; `Accept` or `Reject` when a moderator decides |
| invite only | `Reject`, until a `Follow` can carry an invite (step 5) |

A banned or removed person gets `Reject`. `Undo` of the `Follow` ends the membership. Kicking or banning sends a
`Reject` from the community; lifting it does not add them back, they follow again. Switching the community off stops
new members and leaves the existing ones.

Someone here only by following has the membership status `federated`: they are listed with the other members and can
be removed or banned, but cannot sign in, and get no actor here. Channels are not federated yet, so following gets them
nothing but a place in the member list.

The member list holds everyone who is a member, however they joined. Code: `federation/activitypub/community.py`.

## Code

| Where | What |
|---|---|
| `federation/peers.py`, `federation/nodeinfo.py` | peer rules; guarded requests and NodeInfo |
| `federation/activitypub/activitypub_manager.py` | `ActivityPubManager`, assembled from the modules below |
| `addresses`, `actors`, `remote`, `peer` | our addresses and actors; other people's |
| `inbox`, `delivery`, `http_signatures` | receiving, sending, signing |
| `follows`, `community`, `profiles`, `direct_messages`, `conversations`, `reactions`, `calls`, `pings` | the rules, one module per feature |
| `events`, `dialects/` | what happened and what is asked for; how each kind of server writes and reads it |
| `content`, `vocabulary`, `published` | text as HTML and back; the namespace; serving what was sent |
| `database/tables/activitypub.py`, `community.py` | actors, follows, inbox, outbox, deliveries; the community |

**Tests:** `pufferblow/tests/federation/` for each rule, and `scripts/run_federation_test.py`, which runs two real
servers and is part of CI. Nothing has yet been tested against other software running live.

## Known gaps

| Gap | Effect | Step |
|---|---|---|
| People from elsewhere have no display name | they appear as `fedi_name_…` | later |
| `Move` is not handled | someone who moves their account is a stranger at the new address | later |
| Mentions of others inside a message are not turned into `Mention` tags | they are plain text to the receiver | 4 |
| Only draft-cavage with RSA | newer signature schemes are refused | 6 |
| No group direct messages between servers | a direct message has two people | later |
| Peer switches `voice` and `discover` do nothing | they are only recorded | 4 |
| No `Block` or `Flag` | moderation stops at each server's edge | 4 |

# Part 2: target

## Ways to take part

| | Who | How | Gets | Copy of messages on their server |
|---|---|---|---|---|
| **Member** | Pufferblow users | join with their home identity; the client talks to the host | everything, including voice | no |
| **Federated member** | users of other software | follow or join the `Group`; their server talks to ours | the channels marked for federation | yes |
| **Correspondent** | anyone | follow a person, send a direct message | direct messages | yes |

Pufferblow servers never replicate channels between each other: the first row is better in every way. Replication
exists only for software that has no other way in. A person who is both is one member, matched by actor ID.

## Actors and objects

| Thing | ActivityPub form | ID |
|---|---|---|
| Person | `Person` | `/ap/users/{user_id}` |
| Server software | `Application` | `/ap/actor` |
| Community | `Group` | `/ap/community` |
| Channel | `OrderedCollection` with `name`, `attributedTo` the community | `/ap/community/channels/{channel_id}` |
| Message | `Note`; `audience` = community, `context` = channel ([FEP-7888](https://codeberg.org/fediverse/fep/src/branch/main/fep/7888/fep-7888.md)) | `{author's server}/ap/objects/{message_id}` |
| Members | `followers` collection of the community | `/ap/community/followers` |
| Moderators | `attributedTo` collection of the community (FEP-1b12) | `/ap/community/moderators` |
| Invite | [FEP-bebd](https://codeberg.org/fediverse/fep/src/branch/main/fep/bebd/fep-bebd.md), an `InviteCode` object, found by `invite:{code}@host` over WebFinger | `/ap/community/invites/{code}` |
| Roles and permissions | [FEP-5219](https://codeberg.org/fediverse/fep/src/branch/main/fep/5219/fep-5219.md) `affiliations`: owner is `admin`, `moderator`, user is `member`, banned is `outcast` | `/ap/community/affiliations` |

FEP-5219 describes permissions for a whole group (`canView`, `canCreate`), not per channel. Per-channel rules stay on
the host, which simply refuses what is not allowed.

**Why channels are not actors.** One actor per server means one key, one inbox, one membership list and one follow. It
is what FEP-1b12 software and Harmony do. Shoot makes each channel a `Group` and the server an `Organization`; see
*Compatibility*.

## Layers

```text
 services/          messages, channels, roles, members        knows nothing about ActivityPub
     │  events (message posted, member joined)     ▲  requests (post, edit, react, join)
     ▼                                             │
 federation/
   community/       what the rules are: who may post, who receives, what is relayed
   dialects/        what it looks like: standard | mastodon | harmony; no input or output
   vocabulary       the namespace and the pieces every dialect shares
   delivery         queue, retries, ordering
   trust            signatures, peer rules, ownership checks
   transport        guarded HTTP
```

Each layer calls only the ones below it. Two interfaces make it adaptable:

```python
class Dialect:
    name: str
    def outbound(self, event) -> list[dict]: ...        # one event, as activities this server understands
    def inbound(self, activity) -> Inbound: ...         # an activity, as a request the core understands
    def note(self, message, author, to) -> dict: ...    # a message as served at its own address
```

The events and requests are in `events.py`. So far only direct messages, follows, reactions and pings go through them,
and only `standard` exists. A dialect that needs extra properties on an actor or object (Harmony's channel list on the
`Group`) adds a method for that when there is one.

- **Choosing.** The dialect for a server comes from the software name in its NodeInfo, already cached per peer.
  Unknown software gets `standard`.
- **Reading is liberal, writing is specific.** Inbound parsing goes by the shape of the activity, so a wrong or missing
  software name does not lose messages.
- **Dialects cannot grant anything.** They return a request; the same trust and permission checks then run for all.
- **Extra properties are additive.** Harmony's channel list on the `Group` document would be ignored by everyone else.
- **Signatures are pluggable** in `trust`: draft-cavage RSA now, RFC 9421 next, Ed25519 when a target needs it (also what
  FEP-8b32 object proofs use, which would let a relayed activity be verified on its own).

**Mentions** become `Mention` tags when channels federate (step 4), not in direct messages: other software shows a
direct message to everyone it mentions, so tagging a third person would let them read it.

## Flows

**Join.** `Follow` or `Join` sent to the community becomes one *join request*. An invite arrives in `instrument` as the
ID of an `InviteCode` (FEP-bebd) or as `harmony:inviteCode`; Shoot puts `code@host` there, which its adapter would
translate. The existing join policy answers: `Accept`, `Reject`, or wait for a moderator. `Undo` or `Leave` ends the
membership. A community that needs approval says so (`manuallyApprovesFollowers`, and FEP-5219 `canView` when private).

**Post from outside.**

```text
their server ── Create<Note> ──▶ community inbox
                                   signature ▸ peer rules ▸ author owns the note ▸ member ▸ may post in channel
                                   store ▸ deliver to local clients
community ── Announce ──▶ every other server with a member who can see the channel
```

**Post from inside** follows the last line only. **Edit, delete, reaction** follow the same path, with an ownership
check in place of the posting check. A moderator's deletion is a `Delete` announced by the community.

FEP-1b12 requires the activity inside an `Announce` to be exactly what was received. The host therefore keeps the
original document (encrypted, as stored activities are now) and relays it untouched; it does not rebuild it.

**What is announced** depends on the dialect:

| Peer | Relay shape |
|---|---|
| `standard`, `harmony` | `Announce` with the whole activity inside (FEP-1b12) |
| `mastodon` | `Announce` of the message ID, public channels only; edits and deletions are sent by the author's actor |

Delivery is one request per server through the shared inbox. The community is the sender, so the queue already keeps
each server's relays in order.

## Membership, moderation and history

| Event | What happens | What members on other servers receive |
|---|---|---|
| Join | the join policy answers the request | `Accept`, then the channels they may see |
| Leave | `Undo` of the `Follow`, or `Leave` | nothing more |
| Kick or ban | membership ends; a banned actor cannot rejoin | `Reject` of their follow, or `Block`, from the community |
| Removed message | deleted on the host | `Delete`, announced by the community |
| Report | a `Flag` sent to the community reaches its moderators | a `Flag` from here goes to the author's server without naming the reporter |
| Role change | enforced on the host at once | `affiliations` updated, with `Grant` or `Revoke` |
| Channel added, changed or removed | the channel collection changes | `Add`, `Update`, `Remove` from the community |
| History | served to a signed fetch by a member's server, only from when the channel was federated | nothing is pushed |

Members from other servers have the same roles and rate limits as anyone, plus a limit per server, so one server cannot
flood a community. Blocking a server removes its members' access as well as its deliveries.

## Scale and failure

- A channel message costs one delivery per *server* with a member who may see it, not per member.
- A server that is down gets its relays later, in order, for about three days. After that it has missed them and can
  read them from the channel collection.
- If the host is down, its channels are unavailable to everyone, as today. Other servers hold copies but cannot accept
  messages for it.
- Relays are queued, so a slow server never delays a person's own message.

## Channel visibility

| Setting | Meaning |
|---|---|
| `local` (default) | never leaves the server |
| `federated` | relayed to servers of federated members who may view it; fetched only with their signature |
| `public` | also addressed to the public collection, so Mastodon-like software can show it |

A channel is `public` only if its owner chooses that for it; no channel starts that way. Private channels are always
`local` in the first version. Turning federation on sends nothing from before. Turning it
off stops relays but cannot recall copies, and a `Delete` is only a request that other servers may ignore. The setting
and each federated member must be visible in the client, so people know who can read what they write. This is not
end-to-end encryption.

## Compatibility

From each project's documentation and source, read in December 2026; the comparison started in [#373](https://github.com/PufferBlow/pufferblow/issues/373). **Nothing here has been tested against a live
server.**

| Software | Their model | What we aim for | Adapter work |
|---|---|---|---|
| Mitra, Friendica, Hubzilla, [Matrix bridge](https://github.com/Haven-Organization/matrix-appservice-activitypub) | flat `Group` chat: `Note`, join by `Follow` | full text chat in one channel at a time | `standard` |
| Mastodon and relatives | follows accounts, boosts | direct messages; read and reply in `public` channels | `mastodon` |
| [Harmony](https://github.com/y4my4my4m/harmony) | server is a `Group` with `harmony:channels`; join by `Join` | full text chat | `harmony`, **to be proven**: its docs say only Harmony can join its servers |
| [Shoot](https://github.com/MaddyUnderstars/shoot) | server `Organization`, channel `Group` | direct messages and invites only | not planned until a FEP settles the server model |
| [Pīna'i](https://github.com/Pina-i/pinai) | federates identity; Ed25519; encrypted DMs | none yet | needs Ed25519 and MLS; revisit with our own encryption |

Lemmy-style communities are forums of titled posts, not chat, and are not a target. Voice is not part of ActivityPub; what is
planned for it is under [Voice across servers](#voice-across-servers).

## Security rules

1. Check ownership against the signed sender, never against fields the sender chose.
2. The host is the only authority on membership and permissions. A remote role claim means nothing.
3. A relayed activity is trusted from the community only for its own channels, and only if the author is on the
   author's server. This applies when we follow other communities.
4. Every outbound request goes through the guarded transport, and peer rules apply both ways.
5. Handling the same activity twice changes nothing.
6. A channel message is served only to a signed fetch from a server that may see it, unless the channel is `public`.
7. Remote content is sanitised before it is stored or shown.
8. Federated members have their own rate limits and can be removed or banned like anyone.

## Data

Existing tables carry most of it. A federated member is the shadow user that already stands for a remote person, with
the ordinary membership status and roles, so permissions need no second system.

| Change | For |
|---|---|
| community actor row (local, no user); `community_settings` | the `Group`, its key and the owner's switch (done) |
| `channels.federation`: `local`, `federated`, `public` | visibility |
| `community_followers`, and the `federated` membership status | who joined by `Follow`: leaving, removal, and later relaying (done) |
| `peer_instances.software` picks the dialect | already stored |

## Bans across servers

Decided, not built. It comes after step 3 and before step 4.

1. **A home server's ban** marks the person's actor `suspended` (as Mastodon does) and tells the servers that know
   them, which means recording which servers a person has joined. **A visited server's ban** is reported to the home
   server, which passes it on to the others.
2. Each server records a **flag**: who banned, and when. One person can have several, one per server.
3. Moderators are told, see the flags in the member list, and can ban here or dismiss.
4. **Nothing happens by itself.**
5. An unban clears that server's flag. A ban made here stays until it is lifted here.
6. A message missed from the home server is caught by rereading the profile when a session is renewed, at most hourly.

The banning moderator may attach a note to share; nothing is shared otherwise. A passed-on ban reads "reported by their
home server". The person does not see flags. A dishonest server can send false ones, which is why nothing is automatic,
and other software understands only the suspension from home.

## Voice across servers

Planned, not built. Today each room lives on one `media-sfu` of the host's own, and everyone connects to it. On a
server in Europe, two people in the US hear each other after their audio has crossed the Atlantic twice. Text does not
suffer the same way.

It is built in three stages, each useful on its own:

| Stage | Work | What it gains |
|---|---|---|
| A | The owner picks a region for each voice channel, among their own SFUs | a room of mostly US members runs in the US |
| B | An owner's SFUs forward a room's media to each other; each person connects to the nearest | audio between two people in one region stays there; between regions it crosses once |
| C | A server borrows the SFUs of another server, placed by region | the same, without running machines on every continent |

- **Today** the control plane can prefer an SFU by region, but nothing gives it one: a new room goes to the least busy
  SFU wherever it is. Stage A closes that.
- **Stage B** is mostly work in `media-sfu`: forwarding between SFUs, participant events from several of them for one
  room, and what happens when one drops out.
- **Stage C** needs trust that A and B do not. An SFU can read the media passing through it (this is not end-to-end
  encryption), and sees the address of everyone connected. So:
  - both owners turn it on, per server, with the peer `voice` switch that is recorded today and does nothing;
  - people in a voice channel can see whose SFU carries it;
  - a borrowed SFU accepts join tokens from the borrowing server, where today it answers to one server only;
  - the lender limits how much it carries, since it pays the bandwidth.

A and B are done first. Members still sign in to the host, and the host still decides who may speak.

## Beyond ActivityPub

- **Voice** does not go over ActivityPub. See [Voice across servers](#voice-across-servers).
- **End-to-end encryption** is on the [roadmap](../roadmap.md), not built. When it is, encrypted channels stay `local`
  until there is an agreed way to share keys between servers.
- **Versioning:** the namespace is `https://pufferblow.space/ns/v1#` and changes only if a term changes meaning. New
  behaviour toward a given peer goes in its dialect.

## Order of work

Each step is useful on its own and ends with something that can be shown.

| Step | Work | Done when | State |
|---|---|---|---|
| 1 | Direct messages that other software reads: HTML, mentions, attachments, fetchable IDs, profiles, content type | a round trip with Mastodon looks right both ways | code merged; **not yet tried against a live Mastodon** |
| 2 | Split into core and dialects, no behaviour change | the two-server test passes unchanged | done |
| 3 | `Group` actor, discovery, join, leave, member list, and the account gaps above | Mitra or the Matrix bridge can join | done, apart from `Move` and display names; **not yet tried against either** |
| 4 | Channel visibility, posting, relays, edits, deletions, reactions, moderation | the five checks from [#373](https://github.com/PufferBlow/pufferblow/issues/373): join, post, receive, member list, leave | |
| 5 | Invites (FEP-bebd), permissions (FEP-5219), public channels, `mastodon` dialect | a Mastodon user reads and replies in a public channel | |
| 6 | `harmony` dialect, newer signatures; propose a FEP for chat channels | a Harmony user joins and chats | |

## Decisions

Made:

- **People who join from another server can use the channels.** Pufferblow users do so directly, as today. For people on
  other software, copies of a channel's messages go to their server, only for channels the owner turns this on for. The
  channel itself stays on its own server.
- **One community per server.**
- **Group-chat software comes first** (Mitra, the Matrix bridge and others with flat `Group` chat).
- **A channel may be `public`,** readable by anyone on the fediverse without joining. The owner turns it on for each
  channel; it is never the default. Only Mastodon-like software needs it, so it is built at step 5.
