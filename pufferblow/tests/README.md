# Tests

Run everything with `poetry run pytest`, one area with
`poetry run pytest pufferblow/tests/messages`, or one file by path.

The tests need PostgreSQL and memcached. Each test gets a new database (the `client` and `database_uri` fixtures
in `conftest.py`), so tests do not depend on each other or on run order. To start both with Docker:

```bash
docker run -d --rm -p 5432:5432 -e POSTGRES_PASSWORD=postgres postgres:16-alpine
docker run -d --rm -p 11211:11211 memcached:1.6-alpine
```

`PUFFERBLOW_TEST_DATABASE_URI` points the tests at another server. Its user must be able to create databases.
Without memcached the tests still run, but nothing is cached, so they miss stale-cache mistakes.

| Folder | Covers |
|---|---|
| `auth/` | Sign-up, sign-in, tokens, header auth, password handling |
| `users/` | Profiles, customization, pictures/emoji, default art |
| `roles_and_access/` | Roles, privileges, moderation, join/invite flow, kicks, channel access |
| `channels/` | Channel listing, organization (categories), defaults |
| `messages/` | Sending, replies, reactions, mentions, search, read history, forwarding, attachments |
| `dms/` | Direct messages, DM search/pins, calls, identity keys |
| `realtime/` | Command/event protocol, typing, socket limits, event sequence, realtime bus |
| `voice/` | Voice media quality, multi-instance routing |
| `federation/` | ActivityPub delivery, HTTP Signatures, federation peers |
| `storage/` | Uploads and storage path handling |
| `security/` | SQL-injection detection, log redaction, CORS, private-network access |
| `instance/` | Health, analytics, server look, bots, seed data |
| `stickers/` | The sticker and custom-emoji catalog: permissions, rename, deactivate, delete |
| `friends/` | Friend requests, friendships and request blocks |
| `admin/` | Blocked IPs and background-task controls |
| `pings/` | Pings between people on this instance |
| `core/` | Database/session rules, caching, request plumbing |
| `cli/` | CLI commands and logging |

`federation_test/` is not part of the pytest suite: it is the two-instance
harness described in `docs/operator/federation.md`.

Put a new test in the folder for the area it exercises. Test file names must
be unique across folders (there are no `__init__.py` files).
