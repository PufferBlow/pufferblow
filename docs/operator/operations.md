# Pufferblow — Administrator Guide

Day-to-day operations for someone running a Pufferblow instance. Covers the
CLI tool, runtime config, secret rotation, the IP blocklist, audit logs, and
the storage backend. For first-time setup see
[Docker](docker.md); for what is
implemented see [the roadmap](../roadmap.md).

---

## CLI quick reference

The `pufferblow` command is the operator entry point. It lives inside the
`pufferblow-server` container — shell in with
`docker compose exec pufferblow-server bash` if you're running the
Compose stack.

| Command                                | What it does                                                              |
| -------------------------------------- | ------------------------------------------------------------------------- |
| `pufferblow version`                   | Print the installed version.                                              |
| `pufferblow setup`                     | Interactive first-time setup (server metadata, secrets, SFU bootstrap).   |
| `pufferblow setup --setup-server`      | Only (re)create the initial server row (name, description, welcome).      |
| `pufferblow setup --update-server`     | Update an existing server's name/description/welcome.                     |
| `pufferblow setup --setup-media-sfu`   | Write a fresh `[media-sfu]` section to `config.toml` (rotates the secret).|
| `pufferblow setup --backup`            | Configure scheduled backups (file dump or mirror). Writes `config.toml`.  |
| `pufferblow setup --setup-memcache`    | Set the `[memcache]` host/port the server connects to.                    |
| `pufferblow recover <username>`        | Print a one-time password reset code (for an owner who is locked out).    |
| `pufferblow serve`                     | Run the API. Same entry point the container uses.                         |
| `pufferblow serve --log-level 1`       | Verbose (DEBUG). `--log-level 0=INFO 1=DEBUG 2=ERROR 3=CRITICAL`.         |
| `pufferblow serve --debug`             | Include tracebacks in error responses. Don't enable in production.        |
| `pufferblow serve --dev`               | Uvicorn auto-reload. Local development only.                              |
| `pufferblow migrate`                   | Apply pending schema changes (idempotent). Safe to run on a live instance.|
| `pufferblow migrate --check`           | Report schema drift without applying it. Exits 1 if anything is missing.  |
| `pufferblow doctor`                    | Read-only health check: running server, DB, schema, cache, storage, secrets, media-sfu. |
| `pufferblow backup now`                | Run `pg_dump` against the configured database immediately.                |
| `pufferblow backup mirror`             | Mirror the database to `BACKUP_MIRROR_DSN` immediately.                   |
| `pufferblow storage setup`             | Interactive wizard for the storage backend (local FS vs S3).              |
| `pufferblow storage test`              | Round-trip a small upload against the configured backend.                 |
| `pufferblow storage migrate ...`       | Move file objects between backends. See `--help` for flags.               |

> **`migrate` vs `storage migrate`** — `migrate` is the *database schema*
> migration (table / column shape on Postgres). `storage migrate` moves
> uploaded *files* between backends (local FS ↔ S3). They're independent
> tools that just happen to share a verb.

---

## Schema migrations

Pufferblow does not use Alembic. The declarative SQLAlchemy tables plus
a small set of idempotent `ALTER TABLE ADD COLUMN IF NOT EXISTS`
scripts inside `database_handler.setup_tables()` are the whole story.
Every `pufferblow serve` boot runs them, so a single-box restart-on-
upgrade picks up schema changes automatically.

You only need `migrate` when boot-time application isn't what you want:

- **Multi-replica deploys** — one box applies schema before the others
  accept traffic, instead of every worker racing the same DDL.
- **Maintenance-window upgrades** — apply schema, verify with `doctor`,
  *then* start the server. No production traffic during the rough
  window.
- **CI gates** — `pufferblow migrate --check` exits non-zero on drift,
  so a deploy script can refuse to proceed against a divergent DB.

```bash
# Apply pending schema changes. Idempotent — safe to re-run.
docker compose exec pufferblow-server pufferblow migrate

# Report drift without applying. Exits 1 if there's anything missing.
docker compose exec pufferblow-server pufferblow migrate --check
```

The `--check` report lists every missing table and every missing
column (`table.column` form). Columns present on the live DB but
absent from the model are **not** flagged — those are leftover state
from earlier versions and the server doesn't care about them.

---

## Health check (`doctor`)

`pufferblow doctor` runs a read-only inspection that surfaces the
common post-upgrade failure modes in one pass:

```bash
docker compose exec pufferblow-server pufferblow doctor
```

Seven rows, in checklist order. Each runs even when an earlier one fails:

| Check     | What it verifies                                                                   |
| --------- | ---------------------------------------------------------------------------------- |
| Server    | Asks the server running here for `/healthz`. WARN `offline` if none is listening.  |
| Database  | Bootstrap URI is reachable and the DB exists.                                      |
| Schema    | Declarative metadata matches the live DB. (Same logic as `migrate --check`.)       |
| Memcache  | memcached answers. WARN if not: the server runs without it, more slowly.           |
| Storage   | Upload → download → delete a small test file against the configured backend.       |
| Secrets   | `JWT_SECRET` / `RTC_*_SECRET` are no longer the `change-this-*` placeholders.      |
| Media SFU | `RTC_BOOTSTRAP_SECRET` and `RTC_BOOTSTRAP_CONFIG_URL` are populated. WARN-level.   |

It does not load the server, so it starts no background tasks and creates nothing in the database.

WARN rows leave the exit code at 0 (an instance that doesn't run voice
is still "healthy"); FAIL rows force exit 1. The storage row is the
only step that touches state — bounded to one small upload + delete
under `cli-healthcheck/`, safe on production.

---

## On-demand backups

`pufferblow backup now` triggers the same `pg_dump` the scheduler
runs, just on demand:

```bash
# Dump to BACKUP_PATH (default: ~/.pufferblow/backups).
docker compose exec pufferblow-server pufferblow backup now

# Mirror to BACKUP_MIRROR_DSN (set up via `pufferblow setup --backup`).
docker compose exec pufferblow-server pufferblow backup mirror
```

Both commands shell out to `pg_dump` / `psql`. The most common failure
mode in lean containers is a missing client — the command translates
`pg_dump not found` into an install hint (`apt install postgresql-client`)
rather than a raw stack trace.

For policy on what to back up, frequency, and disaster-recovery
restore paths, see [Backup & Restore](backup.md).

---

## Configuration files

| Path                         | Purpose                                                  |
| ---------------------------- | -------------------------------------------------------- |
| `~/.pufferblow/config.toml`  | The runtime config the server reads on every boot.       |
| `.env` (Compose deploy)      | Compose-level env: DB URI, SFU bootstrap secret, TURN.   |

`config.toml` holds what the server needs before it can reach the database. Most other settings, the JWT secret
among them, are kept in the database. The container mounts the `pufferblow_data` volume at `/root/.pufferblow`, so
the file persists.

```toml
[server]
api_host = "0.0.0.0"
api_port = 7575
workers  = 4

[database]
host     = "localhost"
port     = 5432
username = "pufferblow"
password = "change-me"
database = "pufferblow"

[security]
cors_origins           = ["http://localhost:5173"]
cors_allow_credentials = true
# The desktop app (app://pufferblow) is always let in when cors_origins or cors_origin_regex is set.

[media-sfu]
bootstrap_secret     = "change-this"
bootstrap_config_url = "http://localhost:7575/api/internal/v1/voice/bootstrap-config"
bind_addr            = "0.0.0.0:8787"
```

Restart the server after a change.

> **Replace the default secrets.** The server starts even while `JWT_SECRET` or an `RTC_*_SECRET` is still a
> `change-this-*` placeholder, so run `pufferblow doctor`, which fails if one is. Generate new ones with
> `openssl rand -hex 32`.

## Email

Optional. With it, people can verify an address and reset their own password by email. In `config.toml`:

```toml
[email]
smtp_host            = "smtp.example.com"
smtp_port            = 587
smtp_security        = "starttls"   # "tls" for port 465, "none" for a relay on the same machine
smtp_username        = "pufferblow@example.com"
smtp_password        = "..."
from_address         = "pufferblow@example.com"
require_verification = true        # the default
allowed_domains      = []          # e.g. ["example.org"]; empty allows any
blocked_domains      = []
blocked_domains_file = ""          # one domain to a line, e.g. a list of disposable mail domains
```

The Compose stack takes the same from `.env` as `PUFFERBLOW_SMTP_HOST`, `_PORT`, `_SECURITY`, `_USERNAME`,
`_PASSWORD`, `_FROM`, `PUFFERBLOW_EMAIL_REQUIRE_VERIFICATION`, `_ALLOWED_DOMAINS` and `_BLOCKED_DOMAINS`.

**Once mail is set up, nobody can register without an address**, and (unless `require_verification = false`) a new
account cannot sign in until it enters the code sent to it. People then sign in with their username or their
verified address. Accounts that already exist, and the owner made by `setup`, are not affected. If mail cannot be
delivered, new people cannot get in, so try it with an account of your own first; failures are logged as
`Could not send mail`.

An address belongs to one account. A claim on it that is never verified lapses after 24 hours. Domain rules apply
when registering or changing an address, and cover subdomains. No list of disposable domains is shipped; point
`blocked_domains_file` at one you trust.

---

## Security model

- **Passwords** are stored as salted scrypt digests and cannot be read back. An instance from before this
  converts its stored passwords the first time it starts; take a new backup afterwards and delete the old ones,
  which still hold passwords that can be decrypted.
- **Losing a password:** ten recovery codes from sign-up, a reset code from the owner, or an emailed code. Only
  hashes of codes are stored. The owner can take over any account with a reset code; it is logged and the person
  is notified.
- **Email addresses** are encrypted with a key derived from the search key below, so a database leak does not show
  them. Losing that key loses the stored addresses.
- **Messages** are AES-256-GCM encrypted in the database. The server holds the keys, which are in the database
  too, so this protects a leaked `messages` table but not a leak of the whole database, and it is **not**
  end-to-end encryption.
- **Direct messages** and their files are end-to-end encrypted by the apps on top of that, so you cannot read them,
  search them, or look at what was reported or stored. You still see who writes to whom and when, sizes, reactions
  and stickers. Messages from before this, and ones sent to apps without it, are like channel messages.
- **Search index:** each word is stored as a keyed hash. The key is `~/.pufferblow/search.key`, made on first
  start, or `PUFFERBLOW_SEARCH_KEY`. Servers that share a database must share the key. The index still shows which
  messages have a word in common. If the key is lost, run `pufferblow migrate --backfill-search`. An instance
  from before this rebuilds its index on first start; then run `VACUUM FULL messages;` to clear the old words
  from disk, take a new backup and delete the old ones.
- **Auth tokens** are JWTs: access tokens last 15 minutes and refresh tokens 30 days by default.
- **Rate limiting** is applied per IP address before a request reaches its handler.
- **CORS** allows only the origins listed in `config.toml`.
- **Calls between the server and media-sfu** are signed with HMAC-SHA256.
- **TLS** is not terminated by the server. Put a reverse proxy in front of it.

---

## Secret rotation

Stop the stack first; the running server caches secrets in memory.

```bash
docker compose -f docker-compose.prod.server.yml down

# Edit config.toml inside the volume:
docker run --rm -it -v pufferblow_data:/data alpine sh -c '\
  apk add nano && nano /data/config.toml'

# Restart:
docker compose -f docker-compose.prod.server.yml up -d
```

| Secret                  | What rotating it invalidates                                        |
| ----------------------- | ------------------------------------------------------------------- |
| `JWT_SECRET`            | Every issued access token. All users get bounced to login.          |
| `RTC_JOIN_SECRET`       | In-flight voice join tokens. Users in calls disconnect; re-joins OK.|
| `RTC_INTERNAL_SECRET`   | The SFU's HMAC for callbacks. Rotate on both sides together.        |
| `RTC_BOOTSTRAP_SECRET`  | The SFU's config fetch. Rerun `pufferblow setup --setup-media-sfu`. |
| TURN long-term password | Existing TURN allocations. Voice mid-call drops briefly.            |

There is no per-actor RSA key rotation today (federation). It is listed
under "after v0.1.0" in [the roadmap](../roadmap.md).

---

## Server metadata (name / description / welcome message)

```bash
docker compose exec pufferblow-server pufferblow setup --update-server
```

This walks you through changing the user-visible fields without touching
secrets. Safe to run on a live instance.

---

## Storage backend

Pufferblow ships with two backends: a local filesystem (default) and an
S3-compatible API (MinIO, R2, AWS S3).

The largest uploads, in MB, are server settings: pictures 15, video 150, GIF 30, sticker-category files 15,
documents and other files 50, audio 50, and 200 for all the files of one message. Videos, audio and documents are processed and served a piece at a time, so their size costs disk space rather than
memory; uploads need room in the temporary directory (about three times the file while an encrypted video is stored).
Pictures and animations are worked on in memory. Uploads over the socket are capped at 512 MB in total.
A server set up by an earlier release gets these values too, once, for any limit still at its old default (pictures 5,
video 50, GIF 10, stickers 5). A limit you changed is kept.

Uploaded pictures lose their metadata (including where a photo was taken), are scaled to at most 2048 px on a side
and are saved as AVIF where that is clearly smaller. The client does this before uploading, which spares the server
most of the work; the server checks the result, and does it itself for bots and older clients. Animations and videos lose theirs too, without being
re-encoded (videos with the ffmpeg that comes with the `imageio-ffmpeg` package). A video ffmpeg cannot read is
refused. Audio files are kept as sent, and files stored before this are not rewritten.

```bash
# Interactive picker:
docker compose exec pufferblow-server pufferblow storage setup

# Round-trip test the configured backend:
docker compose exec pufferblow-server pufferblow storage test

# Move existing files local → s3 in 50-object batches, dry run first:
docker compose exec pufferblow-server pufferblow storage migrate \
  --source-provider local --target-provider s3 \
  --batch-size 50 --dry-run

# Real run (no --dry-run):
docker compose exec pufferblow-server pufferblow storage migrate \
  --source-provider local --target-provider s3 --batch-size 50
```

Migration is non-destructive on success: source files are kept until you
explicitly remove them. Failed objects stay on the source so a re-run
picks them up.

When server-side encryption is enabled (`sse_enabled`; it is off by
default), stored files are encrypted with AES-256-GCM on both the local
and S3 backends. The key lives in `config.toml`, NOT in the bucket —
losing the toml means the stored ciphertext is unrecoverable. Back it up (see
[Backup & Restore](backup.md)).

New files are written in the `PBSE2` format (see
[the format](../developer/architecture.md#encrypted-file-format-pbse2)). Files encrypted by earlier releases still
open and are left as they are. **An earlier release cannot read `PBSE2` files**, so going back to one after files
have been uploaded loses access to them there.

`sse_enabled` can be turned on or off at any time. It decides how new files are written; existing ones are not
converted, and each is read the way it was stored. Keep `sse_key` in `config.toml` after turning encryption off, or
the files encrypted until then cannot be opened.

---

## Audit log + activity metrics

`activity_audit` rows record privileged operations: roles, channels and
categories, moderation, invitations, settings, emoji, blocked addresses,
storage and federation, with the old and new value of what changed. Secrets
are recorded as changed, never with their value. `activity_metrics` rows record aggregate
counts (messages, sign-ups, voice minutes) for the admin dashboard.

Both tables live in Postgres and grow over time. There's no automatic
trimming — operators on a long-running instance should periodically
either truncate (lose history) or archive to cold storage:

```sql
-- Archive everything older than 90 days into a sibling table:
CREATE TABLE activity_audit_archive (LIKE activity_audit);
INSERT INTO activity_audit_archive
  SELECT * FROM activity_audit WHERE created_at < NOW() - INTERVAL '90 days';
DELETE FROM activity_audit WHERE created_at < NOW() - INTERVAL '90 days';
```

In-app view: control panel → "Audit log", filtered by person, kind of action
and date. Sign-ins are left out of it unless you pick them.

---

## IP blocklist + abuse handling

The `blocked_ips` table is populated two ways:

1. **Automatic** — the rate-limit middleware promotes a repeatedly-warned
   IP from "in cooldown" to "blocked." Watch for
   `blocked_ip_promoted` in the API logs.
2. **Manual** — Admin Control Panel → "Blocked IPs" tab → "Block IP."

Manual unblock from the same tab, or directly:

```sql
DELETE FROM blocked_ips WHERE ip_address = '1.2.3.4';
```

If you run behind a reverse proxy and rate-limit hits are firing on
`127.0.0.1`, set `TRUSTED_PROXIES` in `config.toml` so
`X-Forwarded-For` is honored only when the connecting IP matches.

---

## Healthchecks for monitoring

Both endpoints return JSON and are safe to hit unauthenticated.

| Endpoint    | Status                                                            |
| ----------- | ----------------------------------------------------------------- |
| `/healthz`  | API process is up. Liveness probe.                                |
| `/readyz`   | DB connected, managers wired, runtime config loaded. Readiness.   |

Compose uses `/readyz` so the SFU's `depends_on` waits for a real
bootstrap.

External monitoring (Uptime Kuma, statping, etc.) should hit `/healthz`
on a 30-second interval. Alert on three consecutive failures, not one —
brief restarts during deploys are normal.
