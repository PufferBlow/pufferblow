# Federation architecture

The design the federation work follows. **Today** describes the code as it is. Everything else is a **proposal** until
the decisions at the end are made. Operating a federated instance is covered in
[the operator guide](../operator/federation.md). Tracking: #384, #388.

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

## Today

| Part | State |
|---|---|
| Actors | one `Person` per user, one `Application` for the server (`/ap/actor`). No `Group` |
| Across servers | direct messages, follows, pings. Channel messages never leave |
| Joining with a home identity | works between Pufferblow servers, including invites and approval |
| Trust | draft-cavage HTTP Signatures, signed fetches, `open` / `allowlist` / `closed`, per-server statuses |
| Delivery | persistent queue, ordered per sender and inbox, retries for about three days |
| Storage | stored activities are encrypted with a server-held key |

### Gaps that already affect compatibility

These matter for direct messages with other software today, before any community work.

1. **Incoming HTML is kept as markup.** Only `<br>` is converted, so a message from Mastodon shows its `<p>` and
   `<span>` tags.
2. **Outgoing text is not HTML.** Software that reads `content` as HTML loses line breaks and may read `<` as markup.
3. **Direct messages carry no `Mention` tag.** Mastodon then files them as limited-audience posts, not direct messages.
4. **Attachments are sent as `Link`.** Mastodon treats a link attachment as a link preview, not as a file.
5. **Object and activity IDs cannot be fetched.** Nothing serves `/ap/objects/{id}` or `/ap/activities/{id}`.
6. **The actor document is bare:** no display name, summary, avatar or `url`.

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
   dialects/        what it looks like: standard | mastodon | harmony
   vocabulary       building and parsing documents, no input or output
   delivery         queue, retries, ordering
   trust            signatures, peer rules, ownership checks
   transport        guarded HTTP
```

Each layer calls only the ones below it. Two interfaces make it adaptable:

```python
class Dialect:
    name: str
    def outbound(self, event, peer) -> list[dict]: ...   # one event, as activities this peer understands
    def inbound(self, activity, peer) -> Request | None: ...   # an activity, as a request the core understands
    def decorate(self, document) -> dict: ...            # extra properties on an actor or object
```

- **Choosing.** The dialect for a server comes from the software name in its NodeInfo, already cached per peer.
  Unknown software gets `standard`.
- **Reading is liberal, writing is specific.** Inbound parsing goes by the shape of the activity, so a wrong or missing
  software name does not lose messages.
- **Dialects cannot grant anything.** They return a request; the same trust and permission checks then run for all.
- **Extra properties are additive.** Harmony's channel list on the `Group` document is ignored by everyone else.
- **Signatures are pluggable** in `trust`: draft-cavage RSA now, RFC 9421 next, Ed25519 when a target needs it (also what
  FEP-8b32 object proofs use, which would let a relayed activity be verified on its own).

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

## Channel visibility

| Setting | Meaning |
|---|---|
| `local` (default) | never leaves the server |
| `federated` | relayed to servers of federated members who may view it; fetched only with their signature |
| `public` | also addressed to the public collection, so Mastodon-like software can show it |

Private channels are always `local` in the first version. Turning federation on sends nothing from before. Turning it
off stops relays but cannot recall copies, and a `Delete` is only a request that other servers may ignore. The setting
and each federated member must be visible in the client, so people know who can read what they write. This is not
end-to-end encryption.

## Compatibility

From each project's documentation and source, read in December 2026. **Nothing here has been tested against a live
server.**

| Software | Their model | What we aim for | Adapter work |
|---|---|---|---|
| Mitra, Friendica, Hubzilla, [Matrix bridge](https://github.com/Haven-Organization/matrix-appservice-activitypub) | flat `Group` chat: `Note`, join by `Follow` | full text chat in one channel at a time | `standard` |
| Mastodon and relatives | follows accounts, boosts | direct messages; read and reply in `public` channels | `mastodon` |
| [Harmony](https://github.com/y4my4my4m/harmony) | server is a `Group` with `harmony:channels`; join by `Join` | full text chat | `harmony`, **to be proven**: its docs say only Harmony can join its servers |
| [Shoot](https://github.com/MaddyUnderstars/shoot) | server `Organization`, channel `Group` | direct messages and invites only | not planned until a FEP settles the server model |
| [Pīna'i](https://github.com/Pina-i/pinai) | federates identity; Ed25519; encrypted DMs | none yet | needs Ed25519 and MLS; revisit with our own encryption |

Lemmy-style communities are forums of titled posts, not chat, and are not a target. Voice does not federate: members
use the host directly.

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
| community actor row (local, no user) | the `Group` and its key |
| `channels.federation`: `local`, `federated`, `public` | visibility |
| membership records how it was made (identity, `Follow`, `Join`) | leaving and relaying |
| `peer_instances.software` picks the dialect | already stored |

## Order of work

Each step is useful on its own and ends with something that can be shown.

| Step | Work | Done when |
|---|---|---|
| 1 | Fix the six gaps above | a direct message round trip with Mastodon looks right both ways |
| 2 | Split into core and dialects, no behaviour change | the two-server test passes unchanged |
| 3 | `Group` actor, discovery, join, leave, member list | Mitra or the Matrix bridge can join |
| 4 | Channel visibility, posting, relays, edits, deletions, reactions | the five checks: join, post, receive, member list, leave |
| 5 | Invites (FEP-bebd), permissions (FEP-5219), public channels, `mastodon` dialect | a Mastodon user reads and replies in a public channel |
| 6 | `harmony` dialect; propose a FEP for chat channels | a Harmony user joins and chats |

## Decisions

Made:

- **One community per server.**
- **Group-chat software comes first** (Mitra, the Matrix bridge and others with flat `Group` chat).

Open:

1. **May copies of a channel's messages go to other servers?** The channel stays on its own server either way. Without
   copies, people on other software cannot take part in channels at all, including the group-chat software above, and
   steps 3 to 6 reduce to nothing useful. Proposed: yes, only for channels the owner marks.
2. **Public channels,** readable by anyone on the fediverse? Only Mastodon-like software needs this, so it can wait
   until step 5. Proposed: allowed then, never the default.
