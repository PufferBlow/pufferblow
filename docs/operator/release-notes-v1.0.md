# What v1.0 Does and Doesn't Do

A plain-English contract with everyone running, evaluating, or
auditing a Pufferblow server. The point of this doc is to spare you
the trial-and-error of figuring out which marketing-page bullet points
are real today and which are roadmap.

If this file says "deferred to v1.1," it doesn't ship in v1.0. Don't
plan on it; don't tell users they have it.

---

## What v1.0 ships

### Messaging & community

- ✅ Email/password accounts.
- ✅ A server with channels (text, voice, or mixed), channel
  categories, pins, invite links and join requests. Message replies are
  threaded to their parent message; there is no separate "thread
  channel" type.
- ✅ Roles with 31 granular privileges, granted server-wide. Built-in
  roles are `owner`, `moderator` and `user` (the old `admin` role was
  retired and its holders became moderators). Private channels use an
  explicit member list rather than per-channel privilege overrides.
- ✅ 1:1 direct messages. Group DMs are not supported — see below.
- ✅ Message edit, delete, reply, reactions (emoji), markdown, file
  uploads (images, video, generic files; S3-compatible or local
  storage backends).
- ✅ Server-side search in channels and DMs, with filters (sender,
  mentions, has-link/file/image, date range). On Postgres it is ranked
  full-text search over an indexed token column; see Search below for
  what that does and doesn't cover.
- ✅ First-class notification rows for mentions, persisted server-
  side, with mark-as-read and badge counts.

### Voice / video

- ✅ Voice channels via a separate Pion-based Go SFU
  (`media-sfu`). The default caps are 1000 peers per instance and 100
  per room. These are limits, not measured capacity: the bundled stress
  and soak tests exercise signaling only, not sustained media.
- ✅ Opus audio, VP8/VP9 video at a configurable default profile
  (720p target). The publisher's bitrate is configured, with only
  limited feedback from receivers — see below.
- ✅ Screen share — picks a screen via the browser's native chooser
  (single screen, no per-window selection). Includes system audio if
  the user opts in at the picker. Track-to-user binding goes through
  the SFU's screen_share_started/stopped broadcasts; other peers'
  shared screens render as video tiles above the participant grid.
- ✅ PLI / FIR forwarding so receivers can ask the publisher for a
  fresh keyframe after packet loss.
- ✅ REMB aggregation: the SFU takes the lowest bandwidth estimate
  reported by a track's receivers and forwards it to the publisher.
- ✅ 1:1 DM calls are peer-to-peer first, with an SFU fallback. The
  clients sign the call's key material with a device identity key and
  show a safety number. This does not make messages end-to-end
  encrypted; see below.

### Federation

- 🟡 ActivityPub for cross-instance DMs and follow / accept flows.
  Works for typical loads. Outbound delivery makes up to 3 attempts
  with exponential backoff (1s, 2s) on 5xx/network errors, in-process;
  there is no persistent retry queue, so an activity that fails all 3
  attempts is not retried later. Inbox replays are de-duplicated.
- ✅ HTTP Signatures: outbound activities are signed, and inbound
  activities must carry a valid signature (set
  `[activitypub] require_http_signatures = false` to turn that off).
- ✅ Instance policy: a federation mode (`open`, `allowlist`,
  `closed`) and per-peer status (`federating`, `pending`, `limited`,
  `blocked`), managed through `/api/v1/federation/peers`. Of the
  per-peer switches only `media` is enforced today; `voice` and
  `discover` are recorded but not acted on.
- ⚠️ Real-time chat across instances has noticeable extra latency
  vs. local. This is a property of ActivityPub-over-HTTP, not a bug
  on our end.
- 🟡 Identity portability — `username@instance.tld` works.
- ⬜ Public instance discovery directory is not shipped; expect to
  hand-list known instances yourself for v1.0.

### Self-hosting

- ✅ One-command Docker Compose stack
  (`docker-compose.prod.server.yml`) covering API + SFU + coturn +
  Postgres + memcached. See [Docker](docker.md) for the
  flow and `.env.server.example` for the variables you must set.
- ✅ Healthchecked startup order: media-sfu waits on the API's
  `/readyz` so the bootstrap handshake doesn't race.
- ✅ CLI admin tool (`setup`, `serve`, `migrate`, `doctor`,
  `backup`, `storage`; see [Operations](operations.md)).
- ⚠️ Bring-your-own TURN. STUN-only works for users on home/office
  NAT; users behind carrier-grade NAT or strict corporate firewalls
  will fail to join voice without TURN. The bundled coturn service
  in the Compose stack handles this if you set the credentials.

### Desktop / web client

- ✅ Electron + React desktop client for Windows, Linux (AppImage,
  deb, rpm), and macOS-pending-CI-verification.
- ✅ Tray badge with real OS-native unread count (Windows overlay
  icon, macOS dock badge, Linux tooltip).
- ✅ Tray menu: open/hide, unread row, mute/unmute notifications
  (persisted across launches), quit.
- ✅ Single-instance lock — launching a second copy foregrounds the
  first instead of corrupting storage state.
- ✅ Multi-account / multi-instance switcher.
- ✅ Auto-update via electron-updater + GitHub Releases.
- ✅ Web client at parity from the same React Router codebase.

### Security

- ✅ SQL-injection signature detection on privileged query
  parameters with progressive IP blocking.
- ✅ Sliding-window rate limiting with auth / upload / message
  endpoint tiers.
- ✅ Optional server-side encryption of stored files (AES-256-GCM),
  for the local and S3 backends alike. It is off unless `sse_enabled`
  is set, and the server holds the key.
- ✅ Transport: TLS-only (see "What v1.0 deliberately doesn't do"
  below for what "TLS-only" excludes).

---

## What v1.0 deliberately doesn't do

These are real gaps. They're either v1.1 work or out-of-scope. If
your threat model or product hinge on any of them, v1.0 is not for
you yet.

### E2EE is not in v1.0

The pufferblow API currently writes message ciphertext to disk
keyed against per-message keys stored in the same database. **That
is at-rest encryption, not end-to-end.** Anyone with database
access (you, your DBA, a stolen backup) can decrypt every message
by joining the messages and keys tables. We don't ship this as
"E2EE" because doing so would lie to users about who can read
their messages.

Real E2EE for DMs (Signal Double Ratchet + key verification +
multi-device sync + encrypted backup) is the headline v1.1 feature; see
[the design proposal](../E2EE_DESIGN.md), which is not implemented.
The architecture changes required mean we cannot ship a halfway
version in v1.0.

For channels (group chat), E2EE is even harder. Matrix took years
to ship Megolm; we are not pretending we have something equivalent.
v1.0 channel messages are TLS-in-transit + at-rest cipher only.

**If you tell users their messages are E2EE today, you are
misleading them.**

### Search: Postgres full-text, with caveats

On Postgres, each message is indexed at write time into a
`search_tokens` column (a `tsvector` of the message text plus
attachment file names) and searched with a ranked
`plainto_tsquery('simple', ...)` query. That index holds the message
words **in plaintext inside the database**, so it is a deliberate
exception to "messages are encrypted at rest": anyone with database
access can read the search index. Only the matching rows are decrypted.

- ✅ Cost scales with the number of matches, not channel size.
- ✅ Results are ranked, and files are findable by file name.
- ❌ It is a `simple` text configuration: no stemming, and no
  substring or prefix matching (searching `pass` won't find `password`).
- ❌ Messages written before the index existed need
  `migrate --backfill-search` to become searchable.
- ❌ On SQLite (the test harness only) search falls back to
  decrypt-and-substring over a scan window (default 1000 newest
  messages, max 5000), and the response sets `truncated_scan: true`
  when that window is exceeded. Production Postgres never takes this
  path.

### Group DMs are not supported

Direct messages are strictly 1:1; the DM routes only admit the two
participants. A multi-user DM surface does not exist yet.

### Voice: limited bitrate adaptation

The SFU forwards the publisher's single stream to every receiver; it
does not re-encode or pick between layers. What it does do:

- PLI / FIR keyframe requests are forwarded to the publisher, so
  receivers recover after packet loss.
- REMB estimates from a track's receivers are aggregated (minimum
  wins) and sent to the publisher, so one slow receiver can throttle
  the publisher's encoder for everyone.
- Opus audio does not negotiate REMB, so this applies to video only.

Not in v1.0: TWCC, and per-receiver simulcast / SVC, which would let a
slow receiver get a lower layer without affecting the others. That is
a v1.1+ architecture item.

### Other v1.1+ items

These are deliberately out of scope. Tracking them, not building
them, in v1.0:

- OAuth login.
- Native mobile apps (the web client is mobile-responsive; React
  Native / native Swift / Kotlin clients are post-v1).
- Helm chart for Kubernetes (Docker Compose is the only supported
  prod deployment for v1.0).
- Animated avatars, server themes, custom badges, animated banners,
  sound packs.
- Public instance discovery directory.
- Per-actor RSA key rotation for federation, and an admin UI for
  approving follows (follows are auto-accepted).
- Persistent, resumable ActivityPub delivery retries.

---

## Versioning and the v1.0 ship line

v1.0 is the first numbered, stability-committed release. Up to that
point, breaking changes can happen at any time.

After v1.0:

- Database migrations will be reversible and committed under a
  migration tool.
- HTTP API surface changes follow semver — breaking changes go
  through a deprecation window.
- The Compose stack `.env.server.example` is part of the API
  contract; renaming a variable counts as a breaking change.

Until v1.0, none of those guarantees apply. If you're running a beta
build in production, pin to a specific commit and read the release
notes before upgrading.

---

## How to verify what your instance has

```bash
# Overall status, database, and media-sfu health as the API sees them.
# /healthz and /readyz return the same payload.
curl -s http://localhost:7575/readyz | python -m json.tool

# Config/schema health from the CLI:
pufferblow doctor

# Are ICE servers configured?
docker compose logs pufferblow-media-sfu | grep "ICE server configured"
```

If any of those fail, the v1.0 ship caveats above don't apply
because the deployment isn't actually serving v1.0 yet.
