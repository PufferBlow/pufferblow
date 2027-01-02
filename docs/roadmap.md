# Roadmap

Pufferblow is at version `0.0.1-beta`. This page says what is built today, what is only partly built, and what
we want finished before the first minor release, **v0.1.0**. Until then breaking changes can happen at any time:
if you run a beta build, pin to a specific commit and read the commit log before upgrading.

What is listed under "Implemented" has code and tests in this repository. Anything not listed there is not
implemented, whatever an older document, screenshot or README said. The desktop and web client live in the
`client` repo and are tracked there; this page covers the server, the SDK and the media server.

---

## Implemented

### Accounts and access

- Username and password accounts. Passwords are stored as salted scrypt digests. Sign-in is by username
  or verified email address.
- Account recovery: recovery codes given at sign-up, a reset code from the server owner, and `pufferblow recover`.
- Email through the operator's SMTP server. Once set up, registering needs a unique, verified address; there are
  allowed and blocked domain lists, and password reset by email.
- Access and refresh tokens, token reset, and node sessions for bots and servers (challenge, signed response,
  session token, introspection, revocation).
- Three built-in roles, `owner`, `moderator` and `user`, over 31 privileges granted server-wide, plus custom roles
  and role badges.
- Moderation: kick, ban, timeout, reinstate, and user and message reports with a resolve flow.
- Server access controls: invite links and join requests, blocked IP addresses with validation.
- An audit log of privileged actions.

### Messaging and community

- Channels (text, voice or mixed) with categories, pins, private channels with an explicit member list, and
  ordering. Message replies point at their parent; there is no separate thread channel.
- Sending, loading, searching and marking messages read over HTTP. Editing, deleting and reactions go through the
  real-time WebSocket protocol (`message.edit`, `message.delete`, `reaction.add`, `reaction.remove`).
- Search of channels and direct messages: whole words, newest first, no stemming or prefix matching. The index
  holds keyed hashes of words, with the key outside the database. It does show which messages share a word.
- 1:1 direct messages with edit, delete, reactions, pins, per-conversation settings and search.
- Friends: requests, accept, cancel, unfriend and request blocks.
- Notifications for mentions, with per-channel preferences, mark-as-read and unread counts.
- Pings between people on one instance.
- Custom stickers and emoji with their own catalog and management routes. Members can send a sticker from one server in
  a channel or direct message of another. A role permission, a switch on each channel and the federation rules of the
  servers involved can stop that.
- Bots over the API, with slash commands, which the app offers when someone types `/`.
- Real-time WebSocket protocol v1 (`/ws?protocol=1`) with sequence numbers, resync and command rate limits.

### Voice

- Server voice channels through the Go `media-sfu` (Pion). The Python server issues one-time join tokens and keeps
  session state; the SFU forwards the media. Public routes are `/api/v1/voice/*`.
- Per-session quality profiles (`low`, `balanced`, `high`), Opus with DTX, and VP8/VP9 video.
- PLI and FIR keyframe forwarding, and REMB aggregation (the lowest receiver estimate goes to the publisher).
- Screen share signalling through the SFU.
- Several SFU instances can register with one server; new sessions go to the least loaded instance, with a
  region hint. Instances that stop sending heartbeats are skipped.
- 1:1 DM calls: peer-to-peer first, with an SFU fallback.
- Default caps of 1000 peers per instance and 100 per room. These are limits, not measured capacity: the stress
  and soak tests exercise signalling only, not sustained media.

### Federation

- ActivityPub for cross-instance DMs, follows and accepts. A community other software can follow to become a member (off by default; channels are not federated). Federation moves messages, not logins.
- HTTP Signatures: outbound activities are signed and inbound activities must be, unless
  `[activitypub] require_http_signatures = false`.
- Peer policy: a federation mode (`open`, `allowlist`, `closed`) and per-peer status (`federating`, `pending`,
  `limited`, `blocked`) through `/api/v1/federation/peers`. Blocking needs a reason from a fixed list and cuts off
  members from that instance. Owners can share their block list and pick blocks from others' (no screens in the
  desktop app yet).
- Deliveries are queued in the database and retried for about three days. Inbox replays are de-duplicated.

### Storage and security

- Local or S3-compatible file storage, content-type detection from file signatures, and the
  `pufferblow storage` commands (`setup`, `test`, `migrate`).
- Uploaded pictures and videos are stripped of metadata; large pictures are scaled down and saved as AVIF where
  smaller. Audio metadata is not removed.
- Optional server-side encryption of stored files (AES-256-GCM, off unless `sse_enabled` is set). The server
  holds the key.
- Direct messages and their files are end-to-end encrypted between people whose apps support it, also across two
  servers. The servers still see who writes to whom and when, sizes, reactions, pins and stickers, and there is no
  forward secrecy. Messages from before this stay as they were. See [the format](developer/encrypted-messages.md).
- Channel messages, and direct messages sent unencrypted, are AES-encrypted in the database. This is encryption at
  rest with server-held keys, **not end-to-end encryption**: anyone with database access can read them.
- Sliding-window rate limiting with separate tiers, and SQL-injection signature detection with progressive IP
  blocking.

### Operations

- CLI: `setup`, `serve`, `migrate`, `doctor`, `backup`, `storage`.
- Docker Compose stack: API, media-sfu, coturn, Postgres and memcached, with health-checked start order.
- Migrations run automatically at boot (Alembic revisions on top of the older hand-written ones).
- `/healthz` and `/readyz`, instance health incidents, and background tasks for cleanup, stats and backups.
- A Python SDK and bot framework (`pypufferblow`).
- About 1300 server tests, grouped by area under `pufferblow/tests/`.

---

## Partly implemented, or with known gaps

- **Transport security.** The server speaks plain HTTP and WebSocket and does not terminate TLS itself. Run it
  behind a reverse proxy that does. The Compose stack does not include one.
- **Recovery in the SDK.** The server and the client have recovery codes and email; the SDK does not offer them yet.
- **Federation switches.** Of the per-peer switches only `media` is enforced. `voice` and `discover` are
  recorded but nothing acts on them.
- **Federation delivery.** A delivery that still fails after about three days is marked `failed` and not sent
  again. Chat across instances is slower than local chat.
- **Federation keys.** No key rotation for actors.
- **Voice adaptation.** The SFU forwards the publisher's single stream. There is no TWCC and no simulcast or SVC,
  so one slow receiver can pull everyone's video bitrate down. Opus does not negotiate REMB, so this is video only.
- **SFU media testing.** The tests do not carry real RTP media, so a media-forwarding regression would not be
  caught by them.
- **TURN.** STUN alone fails for people behind carrier-grade NAT or strict firewalls. The bundled coturn needs
  credentials set.
- **Search.** No stemming or prefix matching.
- **SDK.** The SDK has no voice support yet and lags the server in other areas; see `SDK_ROADMAP.md` in the SDK repo.
- **Test coverage.** Weakest areas: the interactive `setup` command, `migrate`, the background-task manager, the
  ping manager's federated path and parts of ActivityPub.

---

## Planned before v0.1.0

This is the proposed scope for the first minor release. Edit it as priorities change.

1. **Documented TLS setup.** Ship a reverse-proxy example (Caddy or nginx) in the Compose stack and document it.
2. **Move the client to `/api/v1/voice`.** The old per-channel `join-audio` routes and the `/api/v2/voice` path are
   gone.
3. **Enforce the federation `voice` and `discover` switches**, or remove them from the API until they do something.
4. **Close the test gaps** listed above, and test the SFU with real RTP.
5. **Keep CI green.** Lint (ruff, black, isort) and the test suite must pass on every pull request.
6. **SDK parity for voice, reactions and moderation**, with the SDK's own CI.
7. **Release notes and a changelog** for 0.1.0, listing breaking changes since `0.0.1-beta`.

## After v0.1.0

- End-to-end encryption for channels, and forward secrecy for DMs.
- Group DMs.
- TWCC and simulcast or SVC in the SFU.
- Per-actor key rotation.
- Public instance discovery.
- OAuth login.
- A Helm chart. Docker Compose is the only supported deployment today.
- Native mobile clients.
