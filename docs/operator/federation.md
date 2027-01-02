# Pufferblow — Federation Operator Guide

What federates today, how to debug it when it stops working, and what
to tell users about latency. Pufferblow speaks ActivityPub for
cross-instance DMs and the follow/accept social graph. It does NOT do
real-time channel federation at scale — see "Latency expectations"
below for the honest version of what users will see.

For what is and is not implemented see the [roadmap](../roadmap.md).
For deployment basics see [Docker](docker.md).

---

## What's federated today

| Capability                                     | Status | Notes                                                      |
| ---------------------------------------------- | ------ | ---------------------------------------------------------- |
| WebFinger discovery (`@user@instance.tld`)     | ✅      | Standard `acct:` resource.                                 |
| Actor document (`/ap/users/{user_id}`)         | ✅      | Person type with public key, inbox, outbox.                |
| Inbox / shared inbox                           | ✅      | `/ap/users/{id}/inbox` + `/ap/inbox`.                      |
| Follow / Accept flow                           | ✅      | Accepted automatically unless the person chooses to approve (API only). |
| Profile changes and account deletion           | ✅      | Sent and applied. Account moves are not handled.           |
| Community other software can follow            | ✅      | Off by default; the owner turns it on with `PUT /api/v1/federation/community`. See [the design](../developer/federation-architecture.md#the-community). |
| Direct messages across instances               | ✅      | Wraps DM payloads as ActivityPub Create+Note.              |
| Encrypted direct messages                      | ✅      | End-to-end encrypted by the apps when both support it. See [the format](../developer/encrypted-messages.md). |
| Outbound delivery queue                        | ✅      | Stored in the database and retried for about three days, then marked failed. |
| Inbound replay dedup                           | ✅      | UNIQUE constraint on remote activity URIs.                 |
| HTTP Signatures (inbound verification)         | ✅      | Enforced by default. `[activitypub] require_http_signatures = false` disables it (escape hatch for a misbehaving peer). |
| HTTP Signatures (outbound signing)             | ✅      | Activities are signed with the sending actor's RSA key.    |
| Instance mode + per-peer status                | 🟡      | `open` / `allowlist` / `closed` mode and `federating` / `pending` / `limited` / `blocked` per peer, via `/api/v1/federation/peers`. Only the `media` switch is enforced; `voice` and `discover` are recorded only. |
| Cross-instance moderation (Flag, Block)        | ⬜      | Not implemented.                                           |
| Real-time channel federation                   | ⬜      | Not attempted — see "Latency expectations."                |

If the `🟡` / `⬜` items are blockers for your threat model, defer
running a publicly-federated instance until the work in the [roadmap](../roadmap.md) lands.

---

## Which addresses this instance will contact

Everything fetched from or delivered to another server goes to a **public address over https**. The name is
resolved once and the connection goes to the address that was checked, deliveries do not follow redirects, and a
redirected actor document must stay on its host.

An instance on a private network, or one that speaks plain `http` (the local test harness), is refused unless
the server is started with `PUFFERBLOW_ALLOW_PRIVATE_FEDERATION=1`. That switches the protection off, so use it
only where every peer is yours.

Inbound signatures must cover `(request-target)`, `host`, `date` and `digest`.

---

## Latency expectations

ActivityPub-over-HTTP is asynchronous. Every cross-instance message delivery is:

```
local user → local API → delivery queue → HTTP POST to remote inbox
                                          → remote API processes → remote user
```

The request returns as soon as the activity is queued, and the queue sends it at once. Rough numbers an operator
should plan for (typical expectations, not measured guarantees):

- **Same continent, both instances healthy:** 1–4 seconds end-to-end.
- **Different continents:** 2–8 seconds.
- **Remote instance slow or offline:** tried again after 30 s, 2 min, 10 min, 1 h, 6 h, 12 h and twice more a day
  apart, about three days in all. Then the delivery is marked `failed`.
- **Remote instance refuses it** (a `4xx` other than `408` and `429`): marked `failed` at once.

Activities from one person to one inbox are sent in order, so a waiting one holds back the ones behind it.

This is qualitatively different from local channel chat (which goes through the WebSocket gateway and lands in
milliseconds). Users will notice. Document the difference in your community's onboarding.

---

## TURN — required for voice

WebRTC peer connections need a TURN relay to traverse symmetric NAT.
Bundled `coturn` works for most cases; substitute your own if you
prefer.

```bash
# .env
PUFFERBLOW_TURN_HOST=turn.your-instance.tld
PUFFERBLOW_TURN_PORT=3478
PUFFERBLOW_TURN_USERNAME=changeme-username
PUFFERBLOW_TURN_PASSWORD=$(openssl rand -base64 24)
```

Make those values match `config.toml`'s `[voice]` section — the API
hands them to clients in the `ice_servers` bootstrap response, and a
mismatch produces silent join failures (the WS connects, the offer is
sent, ICE candidates never pair).

Quick test from outside your network:

```bash
# Replace host/user/pass:
turnutils_uclient -u changeme-username -w 'the-password' -y turn.your-instance.tld
```

A working TURN replies within a second. A `401` means the credentials
don't match. A timeout means port 3478 isn't open at your firewall.

---

## Healthchecks for federation

Both endpoints return JSON; both are safe to hit unauthenticated.

| Endpoint    | Tells you                                                              |
| ----------- | ---------------------------------------------------------------------- |
| `/healthz`  | Overall status, database, loaded managers and media-sfu health.       |
| `/readyz`   | Alias of `/healthz` — same payload.                                   |

There is no dedicated `/federation/healthz` (and `/readyz` is
an alias of `/healthz`: both return the same payload). To get a "remote
peer reachable" signal:

```bash
# Resolve and fetch a remote actor:
curl -s https://your-instance.tld/api/v1/federation/resolve?handle=test@mastodon.social

# Expected: actor URI + display name + avatar. A 504 means your
# instance couldn't reach mastodon.social — DNS, firewall, or
# outbound HTTPS is broken.
```

---

## Local two-instance test harness

`devp.federation.toml` (repo root, run with [devp](https://github.com/thefr0gg/devp))
brings up two fully isolated Pufferblow instances — own Postgres, own
memcached, own `~/.pufferblow` config dir — federating with each other over
plain HTTP on `127.0.0.1:7001` and `127.0.0.1:7002`. This is the thing to
reach for when changing anything in `pufferblow/federation/activitypub/`: it
exercises HTTP Signatures, WebFinger, NodeInfo, Follow/Accept/Undo/Reject,
and DM Create/Update/Delete against a genuinely separate process and RSA
keypair, not a mock — the gap unit tests can't close (see
`tests/federation/test_activitypub_reliability.py`'s and `tests/federation/test_activitypub_signatures_and_collections.py`'s
own docstrings on why they stop short of that).

```bash
devp -c devp.federation.toml
# once both pufferblow-a and pufferblow-b show ready:
devp ctl start federation-driver
```

Without devp, `poetry run python scripts/run_federation_test.py` starts both instances, runs every scenario and stops
them. It needs a PostgreSQL server it may create databases on (`FEDERATION_TEST_POSTGRES`). CI runs this on every push
to `main` and on pull requests.

### Layout

```
pufferblow/tests/federation_test/
  bootstrap_instance.py   -- one-shot: server row, owner-privileged admin
                             account, a seed channel+message (used by the
                             channel-to-DM forwarding scenario)
  common.py               -- Reporter (PASS/FAIL accumulation), HTTP
                             helpers (signup/signin, health wait, JWT decode)
  topology.py             -- the user roster: ALICE/BOB (cross-instance
                             pair), CAROL/DAVE (second pair, + CAROL shares
                             an instance with ALICE for local-delivery
                             coverage), ADMIN_A/ADMIN_B
  scenarios/
    identity.py            -- NodeInfo + WebFinger
    follow.py               -- Follow/Accept/collections/Undo, two pairs
    dm_basic.py              -- send/edit/delete, federated AND local-delivery
    dm_attachments.py       -- DM with an attachment, federated
    dm_encrypted.py          -- end-to-end encrypted DM with a file
    dm_replies.py            -- reply threading, federated both directions
    dm_reactions.py          -- Like/Undo(Like) reactions on a DM message
    forwarding.py            -- DM-to-DM and channel-to-DM forwarding
    voice_channel.py         -- channel voice join/leave/participants/
                                mute, same-instance only (not federated)
    voice_calls_p2p.py       -- 1:1 DM call invite/accept/reject/signal/
                                end + SFU fallback, same-instance only
  run_all.py               -- entry point: runs every scenario in order
                               against a shared Reporter, exits non-zero
                               on any failure
```

Each scenario module is a plain `run(reporter)` function and can be run on
its own for faster iteration while working on one feature — add a `sys.path`
entry for `pufferblow/tests/federation_test/` (same as `run_all.py` does) and call
`scenarios.dm_reactions.run(Reporter())` directly after `topology.sign_in_all()`.

One thing this harness deliberately does NOT assert: `voice_channel.py`/`voice_calls_p2p.py` only exercise the
control-plane REST surface. No real WebRTC/SFU connection or WebSocket client is opened, so signal relay is checked by
the control plane accepting the request, not by independently verified delivery.

Forwarding and replies both work end-to-end — including the trickier
"reply to something the peer sent you" direction, now that
`remote_object_uri` is tracked on inbound Creates.

To point the harness at a real third-party server instead of your own
second instance, skip `devp.federation.toml` and follow the "resolve a
remote actor" smoke test above against that server's handle directly.

---

## What is stored, and how fetches are signed

The `payload_json` of the inbox, outbox and delivery tables is encrypted (AES-256-GCM), because it holds the text of
direct messages. As with messages, the key is kept by the server in the `keys` table: this protects what is read off
those tables, not against someone who has the whole database. End-to-end encrypted messages are encrypted in there as
well, with keys no server has.

A direct message to someone on another server needs that server to answer `GET /ap/users/{id}/keys`. While it can't be
reached, the sender's app does not send the message unencrypted; it asks to try again.

Every ActivityPub `GET` is signed by the server's own actor, `/ap/actor`, so that servers which require signed fetches
(Mastodon's secure mode, for one) answer. That actor and its WebFinger entry must stay readable without signing.

---

## Debugging a failed outbound delivery

The server owner can list deliveries, with counts by status, the number of attempts and the last error:

```
GET /api/v1/federation/deliveries?auth_token=…&status=failed
```

The same rows are in `activitypub_deliveries`:

```sql
SELECT activity_type, inbox_url, status, attempts, next_attempt_at, last_error
FROM activitypub_deliveries
WHERE status <> 'delivered'
ORDER BY delivery_id DESC LIMIT 20;
```

A delivery that is over (`delivered` or `failed`) no longer holds the message, and its row is removed after 30 days.
A failed one is not sent again: repeat the action (the message, the follow) once the other server is back.

---

## Debugging a rejected inbound activity

Inbound activities arrive at `/ap/users/{user_id}/inbox` or `/ap/inbox` and are stored in
`activitypub_inbox_activities` with a `status`:

| Status | Meaning |
|---|---|
| `processed` | handled; a resend is ignored |
| `pending` | being handled, or handling failed on this server and it will be tried again |
| `rejected` | refused; the sender got an error and may send it again |
| `failed` | every retry failed |

```sql
SELECT activity_uri, activity_type, actor_uri, status, attempts, last_error, received_at
FROM activitypub_inbox_activities
ORDER BY received_at DESC LIMIT 20;
```

A `401` in the logs means the HTTP Signature did not verify, and nothing is stored.

If a remote keeps re-sending a `Follow` and we keep accepting: remember every follow is auto-accepted. An approval
flow is planned (see the [roadmap](../roadmap.md)). To block a specific follower today, delete their row from
`activitypub_follows` AND set their instance to `blocked` (see below).

---

## Blocking an instance

The instance owner manages federation policy under
`/api/v1/federation`:

| Endpoint | Purpose |
| --- | --- |
| `GET /peers` | List known peers and their status |
| `PUT /mode` | `open`, `allowlist` or `closed` |
| `PUT /blocklist-sharing` | Who may read your block list: `private`, `federating` or `public` |
| `POST /peers` | Add a peer |
| `PUT /peers/{host}/status` | `federating`, `pending`, `limited` or `blocked` |
| `PUT /peers/{host}/policy` | Set the `media`, `voice`, `discover` switches |
| `DELETE /peers/{host}` | Forget a peer (not while it is blocked) |
| `POST /peers/import` | Import a list of hosts with one status (up to 500) |
| `GET /peers/{host}/blocklist` | Whom another instance blocks, if it shares that with you |
| `POST /peers/adopt` | Block entries you picked from another instance's list |

Blocking (by status, adding or importing) needs `reasons`, at least one of: `spam`, `harassment`, `hate_speech`,
`illegal_content`, `malware_or_phishing`, `impersonation`, `ban_evasion`, `suspicious_activity`, `other`. An optional
`note` of up to 500 characters is for the owner only; `other` requires one. Blocks made before this show no reason.

Your block list is private until you share it. Shared, it is served at `GET /ap/blocklist` with each host, its reasons
and the date, never your notes. `federating` answers only requests signed by an instance you federate with (`federating`
or `limited`); `public` answers anyone, including those you block.

To take blocks from someone else's list, view it, then send the entries you picked to `POST /peers/adopt` as
`{source, blocks: [{host, reasons, note?}]}`. They are blocked like any other block, members included, and remember
where they came from. Hosts you already block keep your own reasons. Nothing is fetched or applied by itself, and a
list is only one instance's opinion: check what you pick.

A `blocked` peer (or any peer in `closed` mode, or an unapproved one in
`allowlist` mode) is refused. Only the `media` switch changes behaviour
today: attachments from a peer with it off are dropped on the way in.
`voice` and `discover` are stored for later use. Firewall or
reverse-proxy rules remain a valid extra layer.

Blocking also cuts off the members who joined from that instance, at once: their open connections are closed and they
are refused until the block is lifted. Their accounts and messages are kept, so unblocking restores them. They are
also dropped from voice rooms within a few seconds: `media-sfu` asks the server who may stay (the same goes for
removing or banning a member). Nobody is dropped while `media-sfu` cannot reach the server.

### Files and pictures from other servers

Attachments and profile pictures of people on other servers stay there. Your members get them through your instance
(`/api/v1/remote-file`), so that server sees your instance's address and not theirs. They are passed through as they
arrive and not stored, so they use your bandwidth each time, up to the video size limit per file. Addresses stored
by an earlier release are rewritten when the server starts.

---

## Cache invalidation

Remote actor records are cached for 1 hour and refreshed on first
access after that. If a remote rotates their RSA key (some Mastodon
instances do this), you'll see signature-verification failures for the
duration of the cache TTL.

Force a refresh:

```sql
UPDATE activitypub_actors
SET fetched_at = NOW() - INTERVAL '2 hours'
WHERE actor_uri = 'https://mastodon.social/users/them';
```

The next federated activity from that actor re-fetches the actor doc
and pulls the new key.

---

## Things that look broken but are by design

- **Federated DM appears with a 5-second delay vs local DM.** Yes.
  ActivityPub is async. See "Latency expectations."
- **A remote user's avatar / display name takes a minute to update on
  your instance.** The remote actor doc is cached for an hour. Refresh
  forcibly with the SQL above if you need it sooner.
- **Following someone on a Pleroma instance shows them as followed
  but no posts appear.** Pleroma doesn't push outbox items to
  followers automatically — that's a Pleroma config choice on the
  remote side, not a Pufferblow bug.
- **An old followee's profile shows "deleted account."** The remote
  actor returned 410 Gone on our last fetch. Their server marked them
  deleted. Pufferblow honors that and keeps the marker.


## Naming an instance that is not where it listens

An instance is known by `host:port` (the host in every `name@host`), and by default that is the address it listens
on. Behind a container or a proxy those differ. Set the public name separately:

```toml
[server]
api_host = "0.0.0.0"
api_port = 7575
public_host = "chat.example.org:443"   # or PUFFERBLOW_PUBLIC_HOST
public_scheme = "https"                # or PUFFERBLOW_PUBLIC_SCHEME (http for local test setups)
```

The public name is fixed when the instance is first set up, as the listening address always was.
