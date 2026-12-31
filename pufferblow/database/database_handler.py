import base64
import datetime
import time
import uuid
from collections.abc import Callable
from datetime import UTC
from datetime import datetime as _datetime
from types import SimpleNamespace
from typing import Any, TypeVar

import sqlalchemy
from loguru import logger
from sqlalchemy import and_, delete, func, or_, select, text, update
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from pufferblow.core.config.config_model import Config
from pufferblow.core.logger.msgs import debug, info
from pufferblow.core.security.encrypt import Encrypt
from pufferblow.core.utils.current_date import date_in_gmt
from pufferblow.database.mixins.audit_mixin import DatabaseAuditMixin
from pufferblow.database.mixins.channel_org_mixin import DatabaseChannelOrgMixin
from pufferblow.database.mixins.community_mixin import DatabaseCommunityMixin
from pufferblow.database.mixins.delivery_mixin import DatabaseDeliveryMixin
from pufferblow.database.mixins.dm_members_mixin import DatabaseDmMembersMixin
from pufferblow.database.mixins.federation_mixin import DatabaseFederationMixin
from pufferblow.database.mixins.health_mixin import DatabaseHealthMixin
from pufferblow.database.mixins.identity_keys_mixin import DatabaseIdentityKeysMixin
from pufferblow.database.mixins.members_mixin import DatabaseMembersMixin, holds_role
from pufferblow.database.mixins.metrics_files_mixin import DatabaseMetricsFilesMixin
from pufferblow.database.mixins.payload_mixin import DatabasePayloadMixin
from pufferblow.database.mixins.protocol_mixin import DatabaseProtocolMixin
from pufferblow.database.mixins.realtime_bus_mixin import DatabaseRealtimeBusMixin
from pufferblow.database.mixins.runtime_config_mixin import DatabaseRuntimeConfigMixin
from pufferblow.database.mixins.server_access_mixin import DatabaseServerAccessMixin
from pufferblow.database.tables.activitypub import (
    ActivityPubActor,
    ActivityPubFollow,
    ActivityPubOutboxActivity,
)
from pufferblow.database.tables.auth_tokens import AuthTokens
from pufferblow.database.tables.blocked_ips import BlockedIPS
from pufferblow.database.tables.bots import (  # noqa: F401  (registers the table)
    Bots,
)
from pufferblow.database.tables.channel_organization import PinnedMessages
from pufferblow.database.tables.channels import Channels
from pufferblow.database.tables.command_idempotency import (  # noqa: F401  (registers the table)
    CommandIdempotency,
)
from pufferblow.database.tables.decentralized_sessions import (
    DecentralizedAuthChallenge,
    DecentralizedNodeSession,
)
from pufferblow.database.tables.declarative_base import Base
from pufferblow.database.tables.dm_conversation_settings import (
    DmConversationSettings,
)
from pufferblow.database.tables.keys import Keys
from pufferblow.database.tables.media_sfu_instances import (  # noqa: F401  (registers the table)
    MediaSFUInstance,
)
from pufferblow.database.tables.message_reactions import (
    BotMessageReactions,
    MessageReactions,
)
from pufferblow.database.tables.message_read_history import MessageReadHistory
from pufferblow.database.tables.messages import Messages
from pufferblow.database.tables.notification_preferences import (
    NotificationPreferences,
)
from pufferblow.database.tables.notifications import Notifications
from pufferblow.database.tables.pings import Pings
from pufferblow.database.tables.privileges import Privileges
from pufferblow.database.tables.roles import Roles
from pufferblow.database.tables.security_ledger import (  # noqa: F401  (so create_all makes the table)
    SecurityLedger,
)
from pufferblow.database.tables.server import Server
from pufferblow.database.tables.server_settings import ServerSettings
from pufferblow.database.tables.sticker_catalog import ServerGIFs, ServerStickers
from pufferblow.database.tables.users import Users
from pufferblow.services.roles.constants import DEFAULT_ROLE_ID, IMMUTABLE_ROLE_IDS

_T = TypeVar("_T")


def _retry_on_disconnect(
    fn: Callable[[], _T],
    *,
    retries: int = 2,
    base_backoff_seconds: float = 0.5,
) -> _T:
    """
    Run ``fn`` and retry on transient Postgres disconnects.

    Catches ``OperationalError`` (e.g. 'SSL SYSCALL error: EOF detected',
    'server closed the connection unexpectedly') and retries up to
    ``retries`` times with exponential backoff. SQLAlchemy auto-invalidates
    the broken pooled connection, so each retry pulls a fresh one.

    Only safe to wrap idempotent operations; do not use for non-idempotent
    multi-statement transactions.
    """
    last_exc: OperationalError | None = None
    for attempt in range(retries + 1):
        try:
            return fn()
        except OperationalError as exc:
            last_exc = exc
            if attempt >= retries:
                break
            backoff = base_backoff_seconds * (2**attempt)
            logger.warning(
                f"DB disconnect on attempt {attempt + 1}/{retries + 1}, "
                f"retrying in {backoff:.2f}s: {exc}"
            )
            time.sleep(backoff)
    assert last_exc is not None
    raise last_exc


def _as_uuid(value):
    """``value`` as a ``uuid.UUID``: the ``users.user_id`` column is a UUID, and SQLite will not bind a plain string to it."""
    import uuid as _uuid

    return value if isinstance(value, _uuid.UUID) else _uuid.UUID(str(value))


class DatabaseHandler(
    DatabaseRealtimeBusMixin,
    DatabaseRuntimeConfigMixin,
    DatabaseMetricsFilesMixin,
    DatabaseAuditMixin,
    DatabaseProtocolMixin,
    DatabaseHealthMixin,
    DatabaseChannelOrgMixin,
    DatabaseFederationMixin,
    DatabaseIdentityKeysMixin,
    DatabaseDeliveryMixin,
    DatabasePayloadMixin,
    DatabaseDmMembersMixin,
    DatabaseServerAccessMixin,
    DatabaseCommunityMixin,
    DatabaseMembersMixin,
):
    """Database handler for PufferBlow's API"""

    def __init__(
        self,
        database_engine: sqlalchemy.create_engine,
        encrypt_manager: Encrypt,
        config: Config,
    ) -> None:
        """Initialize the instance."""
        self.database_engine = database_engine
        self.database_session = sessionmaker(
            bind=self.database_engine, expire_on_commit=False
        )
        self.encrypt_manager = encrypt_manager
        self.config = config

        self.setup_tables(base=Base)

    def _is_sqlite(self) -> bool:
        """Return True when the active engine is SQLite."""
        return str(self.database_engine.url).startswith("sqlite://")

    def check_connection(self) -> tuple[bool, str | None]:
        """Live connectivity probe: can we actually reach the database right now?

        Unlike `is_ready("database_handler")` (which only checks that this
        object was constructed at boot), this opens a real connection and
        runs `SELECT 1` — so it correctly reports a DB that went down
        *after* a successful boot (crash, network partition, connection
        drop). Used by `/healthz` and `/readyz` so an offline database is
        actually surfaced instead of masked by a non-None object.

        Never raises: returns `(False, "<reason>")` on any failure so a
        health-check route can report it rather than 500.
        """
        try:
            with self.database_engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return True, None
        except Exception as exc:
            return False, str(exc)

    def _invalidate_user_cache(self, user_id: str) -> None:
        """Drop a cached `Users` row after a mutation.

        Cache TTL is 60s, so without invalidation a fresh write
        wouldn't be visible to other workers (or this worker, post-
        commit) for up to a minute. Hot mutations (status,
        appearance, username) call this so the next `get_user` reads
        the fresh row from Postgres and re-caches it.

        Cold mutations (admin actions, federated rewrites) rely on
        the TTL alone — calling invalidate everywhere would be
        defensive but the staleness window is bounded and harmless.

        No-op on SQLite to match the get_user fast-path skip.
        """
        if self._is_sqlite():
            return
        from pufferblow.core.cache.memcache import get_cache, user_key

        get_cache(self.config).delete(user_key(str(user_id)))

    def _invalidate_server_cache(self) -> None:
        """Drop the cached singleton Server row after a mutation."""
        if self._is_sqlite():
            return
        from pufferblow.core.cache.memcache import get_cache, server_key

        get_cache(self.config).delete(server_key())

    def _invalidate_server_settings_cache(self) -> None:
        """Drop the cached ServerSettings row in both tiers.

        Called from `update_server_settings`. The in-process LRU in
        this worker is dropped synchronously; other workers' local
        tiers fall through to memcache (which we just emptied) on
        their next read, within their 5-second TTL.
        """
        if self._is_sqlite():
            return
        from pufferblow.core.cache.memcache import (
            get_cache,
            get_local_cache,
            server_settings_key,
        )

        key = server_settings_key()
        get_cache(self.config).delete(key)
        get_local_cache().delete(key)

    def _invalidate_blocked_ip_cache(self, ip: str) -> None:
        """Drop the per-IP blocked-IP cache sentinel.

        Called from every mutation site that flips an IP's blocked
        state (`save_blocked_ip_to_blocked_ips`, `delete_blocked_ip`)
        so a manual unblock takes effect on the next request, not
        after the 60s TTL.
        """
        if self._is_sqlite():
            return
        from pufferblow.core.cache.memcache import blocked_ip_key, get_cache

        get_cache(self.config).delete(blocked_ip_key(ip))

    def _invalidate_channel_cache(self, channel_id: str) -> None:
        """Drop the cached `Channels` row after a mutation."""
        if self._is_sqlite():
            return
        from pufferblow.core.cache.memcache import channel_key, get_cache

        get_cache(self.config).delete(channel_key(str(channel_id)))

    def _invalidate_role_cache(self, role_id: str) -> None:
        """Drop the cached `Roles` row after a mutation.

        Unlike the derived per-user privilege cache (which deliberately
        accepts a TTL-bound staleness window rather than scanning every
        user — see `update_role`), the role_id here is already known
        exactly, so invalidating it is a single cheap delete.
        """
        if self._is_sqlite():
            return
        from pufferblow.core.cache.memcache import get_cache, role_key

        get_cache(self.config).delete(role_key(str(role_id)))

    def _invalidate_user_privileges_cache(self, user_id: str) -> None:
        """Drop the cached privilege set for a user.

        Called from anything that mutates the user's `roles_ids` or
        the privilege catalog inside one of those roles.
        """
        if self._is_sqlite():
            return
        from pufferblow.core.cache.memcache import get_cache, user_privileges_key

        get_cache(self.config).delete(user_privileges_key(str(user_id)))

    def setup_tables(self, base: DeclarativeBase) -> None:
        """
        Setup the needed database tables

        Args:
            `base` (DeclarativeBase): A `DeclarativeBase` sub-class.

        Returns:
            `None`.
        """
        is_sqlite = self._is_sqlite()

        # Test the connection first
        try:
            with self.database_engine.connect() as conn:
                logger.debug("Database connection successful")
        except Exception as e:
            logger.error(f"Database connection failed: {e}")
            raise

        if is_sqlite:
            logger.debug("Setting up SQLite tables for testing")
            # For SQLite tests, exclude PostgreSQL-specific tables and tables with unsupported features.
            postgresql_only_tables = {
                ServerSettings.__tablename__,
                # Chart data table uses advanced date functions that SQLite doesn't handle well
                "chart_data",
                # Tables with UUID columns that SQLite doesn't handle properly for tests
                "server_stickers",
                "server_gifs",
                "activitypub_actors",
                "activitypub_follows",
                "activitypub_inbox_activities",
                "activitypub_outbox_activities",
                # Note: 'users' table is now included for basic user operations with datetime compatibility
                # Note: 'blocked_ips' table is included for basic functionality
            }
            tables_to_create = [
                table
                for table in base.metadata.sorted_tables
                if table.name not in postgresql_only_tables
            ]
            logger.debug(
                f"Creating {len(tables_to_create)} tables: {[t.name for t in tables_to_create]}"
            )

            try:
                base.metadata.create_all(self.database_engine, tables=tables_to_create)
                logger.debug("SQLite table creation completed successfully")
            except Exception as e:
                logger.error(f"SQLite table creation failed: {e}")
                raise
        else:
            logger.debug("Setting up PostgreSQL tables for production")
            try:
                # Use migration-safe approach for PostgreSQL
                self._create_tables_safely(base)
                # Ensure default server settings are created
                self._ensure_default_server_settings()
                # Ensure runtime config keys exist
                self._ensure_default_runtime_config()
            except Exception as e:
                logger.error(f"PostgreSQL table creation failed: {e}")
                raise

        # Add appearance columns to pre-existing Users / Server tables.
        # SQLAlchemy's create_all() only creates missing TABLES — it does
        # NOT alter existing tables, so a long-running instance that
        # upgrades to the appearance feature would otherwise be left
        # with the OLD schema and crash on every query like:
        #   psycopg2.errors.UndefinedColumn: column users.avatar_kind
        #   does not exist
        # This runs an idempotent ALTER TABLE ADD COLUMN IF NOT EXISTS
        # per column on Postgres, and the equivalent best-effort path
        # on SQLite. Skipped silently when the column already exists.
        try:
            self._apply_appearance_column_migration()
        except Exception as exc:
            logger.error("Appearance column migration failed: {err}", err=str(exc))
            raise

        # Same pattern for the blocked_ips attempt-counter columns.
        # Pre-existing rows backfill to 0 attempts (no observed traffic
        # yet) and NULL last_attempt_at (unknown) so the operator UI can
        # show "0" instead of crashing on a missing column.
        try:
            self._apply_blocked_ips_counter_migration()
        except Exception as exc:
            logger.error("Blocked IPs counter migration failed: {err}", err=str(exc))
            raise

        # Add lqip_path to file_objects for the LQIP (low-quality
        # image placeholder) pipeline. SQLite test path skips the
        # file_objects table entirely (see postgresql_only_tables
        # above), so this is a Postgres-only no-op there. On
        # production Postgres an existing fleet upgrading to LQIP
        # gets the column added in place; freshly-set-up instances
        # already have it via create_all.
        try:
            self._apply_lqip_column_migration()
        except Exception as exc:
            # Best-effort: a missing lqip_path column just means
            # clients won't get a placeholder URL until the next
            # upload regenerates the row. Don't block boot.
            logger.warning(
                "LQIP column migration skipped due to error: {err}", err=str(exc)
            )

        # Backfill appearance defaults for any rows that pre-date the
        # appearance feature. Idempotent — only touches rows where the
        # derived columns are still NULL. Runs on both SQLite (tests /
        # local dev) and Postgres (prod) so a long-lived dev DB doesn't
        # render with broken banners after the schema upgrade.
        try:
            self._backfill_appearance_defaults()
        except Exception as exc:
            # Backfill is best-effort. A failure here shouldn't block
            # boot — the column-level server_default for the kind
            # fields still gives a sane fallback at the SQL layer, and
            # the API resolves missing accent_color/avatar_seed on the
            # fly client-side.
            logger.warning(
                "Appearance backfill skipped due to error: {err}", err=str(exc)
            )

        # Rewrite `server_id` from the legacy random UUID to the
        # instance's `host_port`, propagating the change everywhere the
        # old id was referenced (joined_servers_ids, voice_sessions). An
        # instance running v0.x with a uuid4 server_id transparently
        # upgrades on next boot; freshly-set-up instances already write
        # the host_port form and this is a no-op for them.
        try:
            self._apply_server_id_domain_migration()
        except Exception as exc:
            # If the rewrite fails halfway, the server still works — the
            # old UUID is still a unique string and existing rows can
            # still join it back together. Don't block boot.
            logger.warning(
                "server_id → host_port migration skipped due to error: {err}",
                err=str(exc),
            )

        # Adds the (channel_id, sent_at, message_id) composite + the
        # search_tokens TSVECTOR column with its GIN index. Necessary on
        # upgrading instances — `create_all` builds new tables but never
        # mutates existing ones. Idempotent on Postgres, no-op on SQLite.
        try:
            self._apply_messages_scaleout_migration()
        except Exception as exc:
            logger.warning(
                "messages scale-out migration skipped due to error: {err}",
                err=str(exc),
            )

        # Stickers v1: add display_name + alias columns to
        # server_stickers, and widen message_reactions.emoji from
        # VARCHAR(32) to VARCHAR(64) so sticker-reaction keys
        # (``sticker:<uuid>``, 43 chars) fit. Idempotent — skipped
        # cleanly on instances that already have the new shape.
        try:
            self._apply_stickers_migration()
        except Exception as exc:
            logger.warning(
                "stickers migration skipped due to error: {err}",
                err=str(exc),
            )

        # Message-edit columns: edit_count + last_edited_at on
        # messages. Idempotent — skipped when the columns already
        # exist.
        try:
            self._apply_message_edit_columns_migration()
        except Exception as exc:
            logger.warning(
                "message-edit columns migration skipped due to error: {err}",
                err=str(exc),
            )

        # Bot message authoring: adds messages.sender_bot_id.
        # Idempotent — skipped when the column already exists.
        try:
            self._apply_bot_message_authoring_migration()
        except Exception as exc:
            logger.warning(
                "bot-authoring column migration skipped due to error: {err}",
                err=str(exc),
            )

        # Join access: users.membership_status and the privileges for invitation codes and join requests.
        try:
            from pufferblow.database.schema import join_access

            with self.database_engine.begin() as conn:
                join_access.apply(conn)
        except Exception as exc:
            logger.warning(
                "join-access migration skipped due to error: {err}",
                err=str(exc),
            )

        # Triggers that tell every worker when something it may have cached has changed (PostgreSQL only).
        try:
            from pufferblow.database.schema import bus_setup

            with self.database_engine.begin() as conn:
                bus_setup.apply(conn)
        except Exception as exc:
            logger.warning(
                "realtime-bus triggers skipped due to error: {err}", err=str(exc)
            )

        # Rules the database enforces itself, and the append-only ledger of who-may-do-what changes (PostgreSQL only).
        try:
            from pufferblow.database.schema import db_rules

            with self.database_engine.begin() as conn:
                db_rules.apply(conn)
        except Exception as exc:
            logger.warning("database rules skipped due to error: {err}", err=str(exc))

        # There is no Admin role: its holders become moderators and the role is removed.
        try:
            from pufferblow.database.schema import retire_admin

            with self.database_engine.begin() as conn:
                retire_admin.apply(conn)
        except Exception as exc:
            logger.warning(
                "retire-admin migration skipped due to error: {err}", err=str(exc)
            )

        # Privileges nothing checks leave the catalog (once).
        try:
            from pufferblow.database.schema import live_privileges

            with self.database_engine.begin() as conn:
                live_privileges.apply(conn)
        except Exception as exc:
            logger.warning(
                "privilege clean-up skipped due to error: {err}", err=str(exc)
            )

        # Bans and timeouts move from the audit log to a table of their own.
        try:
            from pufferblow.database.schema import member_restrictions

            with self.database_engine.begin() as conn:
                member_restrictions.apply(conn)
        except Exception as exc:
            logger.error(
                "Bans and timeouts could not be read from the audit log, so earlier ones may not hold: {err}",
                err=str(exc),
            )

        # Disappearing-DMs migration: adds messages.expires_at and
        # ensures the dm_conversation_settings table is in place
        # (the SQLAlchemy create_all run above handles fresh
        # installs; this helper is the upgrade-in-place path).
        try:
            self._apply_disappearing_dms_migration()
        except Exception as exc:
            logger.warning(
                "disappearing-DMs migration skipped due to error: {err}",
                err=str(exc),
            )

    def _create_tables_safely(self, base: DeclarativeBase) -> None:
        """
        Create all declared tables in a single idempotent call.
        """
        try:
            base.metadata.create_all(self.database_engine)
            logger.debug("Table creation completed successfully")
        except Exception as e:
            logger.error(f"Table creation failed: {str(e)}")
            raise

    def _apply_appearance_column_migration(self) -> None:
        """Add appearance columns to users + server if missing.

        SQLAlchemy ``create_all`` only creates missing TABLES. When the
        appearance feature shipped, the new columns were never added to
        long-running instances' existing ``users`` / ``server`` tables,
        which broke every query that touches those tables.

        This walks both tables, inspects the live column list, and
        issues ``ALTER TABLE ... ADD COLUMN`` for any column that's
        absent. The DEFAULT clause on the NOT NULL columns
        (``avatar_kind``, ``banner_kind``) backfills every existing
        row in the same statement, so the ALTER doesn't leave the new
        column with NULLs that would violate the constraint.

        Idempotent: a column that already exists is skipped, so this
        is safe to run on every boot. Works on both Postgres and
        SQLite — both dialects accept ``ALTER TABLE ADD COLUMN``.
        """
        from sqlalchemy import inspect, text

        # (column_name, column_type_clause). Order matters: the NOT
        # NULL columns must include DEFAULT so the ALTER can backfill
        # existing rows in one statement.
        appearance_columns: list[tuple[str, str]] = [
            ("avatar_kind", "VARCHAR(16) NOT NULL DEFAULT 'identicon'"),
            ("banner_kind", "VARCHAR(16) NOT NULL DEFAULT 'solid'"),
            ("accent_color", "VARCHAR(7)"),
            ("avatar_seed", "VARCHAR(64)"),
        ]

        inspector = inspect(self.database_engine)
        added: list[str] = []

        for table_name in ("users", "server"):
            try:
                existing = {col["name"] for col in inspector.get_columns(table_name)}
            except Exception as exc:
                # Table doesn't exist yet — create_all should have made
                # it. Log and skip; the outer setup_tables catch will
                # surface real failures.
                logger.warning(
                    "Could not inspect table {table}: {err}",
                    table=table_name,
                    err=str(exc),
                )
                continue

            for col_name, col_clause in appearance_columns:
                if col_name in existing:
                    continue
                ddl = f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_clause}"
                try:
                    with self.database_engine.begin() as conn:
                        conn.execute(text(ddl))
                except Exception as exc:
                    # Re-raise: a failed ALTER is a real problem.
                    # Subsequent queries will fail too.
                    logger.error(
                        "Failed to add column {table}.{col}: {err}",
                        table=table_name,
                        col=col_name,
                        err=str(exc),
                    )
                    raise
                added.append(f"{table_name}.{col_name}")

        if added:
            logger.info(
                "Appearance columns added to live schema: {cols}",
                cols=", ".join(added),
            )

    def _apply_blocked_ips_counter_migration(self) -> None:
        """Add block_attempts_count + last_attempt_at if missing.

        These columns power the operator-facing "how many times has
        this blocked IP knocked on the door" metric in the Blocked IPs
        admin tab. Adding them mid-life on a running instance, like
        the appearance migration above, has to be an ALTER -- SQLAlchemy
        ``create_all`` won't touch existing tables. Idempotent: a
        column that already exists is skipped, so this can run on
        every boot.

        Both columns get safe defaults so backfill happens in a single
        statement and existing rows don't break NOT NULL on the
        counter.
        """
        from sqlalchemy import inspect, text

        blocked_columns: list[tuple[str, str]] = [
            ("block_attempts_count", "INTEGER NOT NULL DEFAULT 0"),
            ("last_attempt_at", "TIMESTAMP WITH TIME ZONE"),
        ]

        inspector = inspect(self.database_engine)
        try:
            existing = {col["name"] for col in inspector.get_columns("blocked_ips")}
        except Exception as exc:
            # Table not yet created — create_all should make it next
            # boot. Nothing to do here.
            logger.warning(
                "Could not inspect blocked_ips for counter migration: {err}",
                err=str(exc),
            )
            return

        added: list[str] = []
        for col_name, col_clause in blocked_columns:
            if col_name in existing:
                continue
            # SQLite doesn't understand TIMESTAMP WITH TIME ZONE; fall
            # back to DATETIME there. Detected via dialect name to avoid
            # hard-coding driver versions.
            clause = col_clause
            if self.database_engine.dialect.name == "sqlite" and "TIMESTAMP" in clause:
                clause = clause.replace("TIMESTAMP WITH TIME ZONE", "DATETIME")
            ddl = f"ALTER TABLE blocked_ips ADD COLUMN {col_name} {clause}"
            try:
                with self.database_engine.begin() as conn:
                    conn.execute(text(ddl))
            except Exception as exc:
                logger.error(
                    "Failed to add column blocked_ips.{col}: {err}",
                    col=col_name,
                    err=str(exc),
                )
                raise
            added.append(f"blocked_ips.{col_name}")

        if added:
            logger.info(
                "Blocked IP counter columns added to live schema: {cols}",
                cols=", ".join(added),
            )

    def _apply_stickers_migration(self) -> None:
        """Bring stickers + sticker-reactions tables to v1 shape.

        Three jobs, all idempotent so this is safe on every boot:

          1. ``server_stickers.display_name`` (VARCHAR(64), NOT NULL,
             default empty string). The picker shows this as the
             user-facing label; legacy rows backfill to the filename
             (stripped of its extension) so existing instances don't
             render with empty labels.
          2. ``server_stickers.alias`` (VARCHAR(48), nullable, unique).
             Optional shortcode for type-to-send. NULL on legacy rows
             — admins assign aliases later via the management UI.
             Unique index is created separately so the migration can
             survive existing duplicate NULLs (Postgres treats NULLs
             as distinct under a UNIQUE constraint, so this is fine).
          3. ``message_reactions.emoji`` widened from VARCHAR(32) to
             VARCHAR(64). Sticker-reaction keys ``sticker:<uuid>``
             are 43 chars — they DON'T fit in 32. The ALTER uses
             ``TYPE`` which Postgres handles in-place for VARCHAR
             length expansions (no table rewrite). SQLite ignores
             the length entirely, so this is a Postgres-targeted
             change; SQLite is already wide enough by accident.

        Skipped silently on instances that don't have the tables yet
        (test path with ``postgresql_only_tables``).
        """
        from sqlalchemy import inspect, text

        inspector = inspect(self.database_engine)
        dialect = self.database_engine.dialect.name

        # --- server_stickers column adds ---------------------------------
        try:
            existing = {col["name"] for col in inspector.get_columns("server_stickers")}
        except Exception as exc:
            logger.debug(
                "server_stickers table not present, skipping stickers migration: {err}",
                err=str(exc),
            )
            return

        added: list[str] = []
        sticker_columns: list[tuple[str, str]] = [
            # display_name is NOT NULL with an empty-string default so
            # the ALTER backfills cleanly in one statement.
            ("display_name", "VARCHAR(64) NOT NULL DEFAULT ''"),
            # alias is nullable; the unique index is added below.
            ("alias", "VARCHAR(48)"),
        ]
        for col_name, col_clause in sticker_columns:
            if col_name in existing:
                continue
            ddl = f"ALTER TABLE server_stickers ADD COLUMN {col_name} {col_clause}"
            try:
                with self.database_engine.begin() as conn:
                    conn.execute(text(ddl))
            except Exception as exc:
                logger.error(
                    "Failed to add column server_stickers.{col}: {err}",
                    col=col_name,
                    err=str(exc),
                )
                raise
            added.append(f"server_stickers.{col_name}")

        # Backfill display_name from filename for rows that pre-date
        # the column. Strip the extension so "happy_cat.png" becomes
        # "happy_cat". Idempotent — only touches rows still at the
        # empty default.
        if "display_name" in existing or any(
            a == "server_stickers.display_name" for a in added
        ):
            try:
                with self.database_engine.begin() as conn:
                    # The regex strips the LAST extension only; multi-dot
                    # filenames like "foo.bar.png" keep "foo.bar".
                    if dialect == "postgresql":
                        conn.execute(
                            text(
                                "UPDATE server_stickers "
                                "SET display_name = regexp_replace(filename, '\\.[^.]+$', '') "
                                "WHERE display_name = '' OR display_name IS NULL"
                            )
                        )
                    else:
                        # SQLite fallback — just copy the filename.
                        conn.execute(
                            text(
                                "UPDATE server_stickers SET display_name = filename "
                                "WHERE display_name = '' OR display_name IS NULL"
                            )
                        )
            except Exception as exc:
                logger.warning(
                    "Sticker display_name backfill skipped: {err}", err=str(exc)
                )

        # Unique index on alias. Has to be separate from the column
        # add because the column may be created with NULLs in many
        # rows — adding the index in a second step keeps the column
        # add atomic. ``IF NOT EXISTS`` keeps it idempotent.
        if dialect == "postgresql":
            try:
                with self.database_engine.begin() as conn:
                    conn.execute(
                        text(
                            "CREATE UNIQUE INDEX IF NOT EXISTS "
                            "ix_server_stickers_alias_unique "
                            "ON server_stickers (alias) WHERE alias IS NOT NULL"
                        )
                    )
            except Exception as exc:
                logger.warning(
                    "Sticker alias unique index creation skipped: {err}",
                    err=str(exc),
                )

        # --- message_reactions.emoji width ------------------------------
        # Postgres-only — SQLite ignores VARCHAR lengths entirely so
        # nothing to do there. We don't bother inspecting the current
        # width; ALTER ... TYPE VARCHAR(64) is a no-op when the column
        # is already that wide, and a non-locking metadata-only change
        # when it's narrower (Postgres special-cases VARCHAR length
        # expansions since 9.2).
        if dialect == "postgresql":
            try:
                with self.database_engine.begin() as conn:
                    conn.execute(
                        text(
                            "ALTER TABLE message_reactions "
                            "ALTER COLUMN emoji TYPE VARCHAR(64)"
                        )
                    )
            except Exception as exc:
                # Non-fatal — if the widen fails the reaction code
                # path just truncates / fails on sticker keys, which
                # is recoverable. Emoji reactions still work.
                logger.warning(
                    "Reaction emoji column widen skipped: {err}", err=str(exc)
                )

        if added:
            logger.info(
                "Sticker columns added to live schema: {cols}",
                cols=", ".join(added),
            )

    def _apply_message_edit_columns_migration(self) -> None:
        """Add ``edit_count`` + ``last_edited_at`` to messages.

        Powers the "edited" / "edited N times" tag the client
        renders next to edited messages. Idempotent on every boot:
        a column that already exists is skipped. Works on Postgres
        and SQLite — both accept ``ALTER TABLE ADD COLUMN``.

        ``edit_count`` defaults to 0 so legacy rows backfill in a
        single statement with no NULLs to worry about; the client
        treats ``0`` as "never edited."
        """
        from sqlalchemy import inspect, text

        inspector = inspect(self.database_engine)
        try:
            existing = {col["name"] for col in inspector.get_columns("messages")}
        except Exception as exc:
            logger.debug(
                "messages table not present, skipping edit columns migration: {err}",
                err=str(exc),
            )
            return

        columns: list[tuple[str, str]] = [
            ("edit_count", "INTEGER NOT NULL DEFAULT 0"),
            ("last_edited_at", "TIMESTAMP WITH TIME ZONE"),
        ]
        added: list[str] = []
        dialect = self.database_engine.dialect.name
        for col_name, col_clause in columns:
            if col_name in existing:
                continue
            clause = col_clause
            if dialect == "sqlite" and "TIMESTAMP" in clause:
                clause = clause.replace("TIMESTAMP WITH TIME ZONE", "DATETIME")
            ddl = f"ALTER TABLE messages ADD COLUMN {col_name} {clause}"
            try:
                with self.database_engine.begin() as conn:
                    conn.execute(text(ddl))
            except Exception as exc:
                logger.error(
                    "Failed to add column messages.{col}: {err}",
                    col=col_name,
                    err=str(exc),
                )
                raise
            added.append(f"messages.{col_name}")

        if added:
            logger.info(
                "Message edit columns added to live schema: {cols}",
                cols=", ".join(added),
            )

    def _apply_bot_message_authoring_migration(self) -> None:
        """Add ``sender_bot_id`` to messages.

        Lets a message be attributed to the bot that sent it, on top of the
        existing ``sender_id`` (which keeps pointing at the bot's owner — bots
        have no row that `sender_id`'s FK could target). Idempotent: skipped
        when the column already exists.
        """
        from sqlalchemy import inspect, text

        inspector = inspect(self.database_engine)
        try:
            existing = {col["name"] for col in inspector.get_columns("messages")}
        except Exception as exc:
            logger.debug(
                "messages table not present, skipping bot-authoring migration: {err}",
                err=str(exc),
            )
            return

        if "sender_bot_id" in existing:
            return
        try:
            with self.database_engine.begin() as conn:
                conn.execute(
                    text("ALTER TABLE messages ADD COLUMN sender_bot_id VARCHAR")
                )
        except Exception as exc:
            logger.error(
                "Failed to add column messages.sender_bot_id: {err}", err=str(exc)
            )
            raise
        logger.info("Bot-authoring column added to live schema: messages.sender_bot_id")

    def _apply_disappearing_dms_migration(self) -> None:
        """Add the ``expires_at`` column to messages.

        The companion ``dm_conversation_settings`` table is created
        via ``create_all`` so we only need to handle the column
        add here. Indexed for the background sweep query.
        """
        from sqlalchemy import inspect, text

        inspector = inspect(self.database_engine)
        try:
            existing = {col["name"] for col in inspector.get_columns("messages")}
        except Exception as exc:
            logger.debug(
                "messages table not present, skipping disappearing-DMs migration: {err}",
                err=str(exc),
            )
            return

        if "expires_at" in existing:
            return

        dialect = self.database_engine.dialect.name
        col_type = "TIMESTAMP WITH TIME ZONE" if dialect == "postgresql" else "DATETIME"
        ddl = f"ALTER TABLE messages ADD COLUMN expires_at {col_type}"
        try:
            with self.database_engine.begin() as conn:
                conn.execute(text(ddl))
                if dialect == "postgresql":
                    conn.execute(
                        text(
                            "CREATE INDEX IF NOT EXISTS ix_messages_expires_at "
                            "ON messages (expires_at) WHERE expires_at IS NOT NULL"
                        )
                    )
        except Exception as exc:
            logger.error("Failed to add messages.expires_at: {err}", err=str(exc))
            raise

        logger.info("Disappearing-DMs column added to messages")

    def get_dm_conversation_settings(
        self, conversation_id: str
    ) -> DmConversationSettings | None:
        """Fetch a conversation's settings row, or None when not set."""
        with self.database_session() as session:
            stmt = select(DmConversationSettings).where(
                DmConversationSettings.conversation_id == conversation_id
            )
            row = session.execute(stmt).first()
            return row[0] if row else None

    def upsert_dm_conversation_settings(
        self, conversation_id: str, *, disappear_after_seconds: int | None
    ) -> DmConversationSettings:
        """Create or update the per-conversation settings row."""
        import datetime

        with self.database_session() as session:
            row = session.get(DmConversationSettings, conversation_id)
            now = datetime.datetime.now(datetime.UTC)
            if row is None:
                row = DmConversationSettings(
                    conversation_id=conversation_id,
                    disappear_after_seconds=disappear_after_seconds,
                    created_at=now,
                    updated_at=now,
                )
                session.add(row)
            else:
                row.disappear_after_seconds = disappear_after_seconds
                row.updated_at = now
            session.commit()
            session.refresh(row)
            session.expunge(row)
            return row

    def delete_expired_auth_tokens(self, now=None, grace=None) -> int:
        """Delete auth-token rows that expired more than ``grace`` ago (a day by default).

        Lookups already ignore expired rows, so this only stops the table growing. Returns the
        number of rows removed.
        """
        if now is None:
            now = datetime.datetime.now(datetime.UTC)
        if grace is None:
            grace = datetime.timedelta(days=1)
        with self.database_session() as session:
            result = session.execute(
                delete(AuthTokens).where(
                    AuthTokens.auth_token_expire_time.is_not(None),
                    AuthTokens.auth_token_expire_time < now - grace,
                )
            )
            session.commit()
            return result.rowcount or 0

    def delete_expired_dm_messages(self, now=None) -> int:
        """Delete DM messages whose ``expires_at`` has passed.

        Returns the count of deleted rows so the background task
        can log throughput. Also cascade-deletes the per-message
        encryption-key rows via the keys table (FK isn't set up
        but the keys table is keyed on ``message_id`` + ``user_id``,
        so we issue an explicit DELETE).
        """
        import datetime

        from sqlalchemy import and_, delete

        if now is None:
            now = datetime.datetime.now(datetime.UTC)
        with self.database_session() as session:
            # Pull the ids first so we can delete their key rows too.
            expired_ids = [
                row[0]
                for row in session.execute(
                    select(Messages.message_id).where(
                        and_(
                            Messages.expires_at.is_not(None),
                            Messages.expires_at <= now,
                        )
                    )
                ).all()
            ]
            if not expired_ids:
                return 0
            session.execute(
                delete(Keys).where(
                    Keys.message_id.in_(expired_ids),
                    Keys.associated_to == "message",
                )
            )
            session.execute(
                delete(Messages).where(Messages.message_id.in_(expired_ids))
            )
            session.commit()
            return len(expired_ids)

    def _apply_lqip_column_migration(self) -> None:
        """Add ``lqip_path`` to file_objects if missing.

        New column on the file-objects table that records the
        relative path to a low-quality image placeholder (LQIP)
        derivative produced at upload time. NULL is fine — it just
        means the file either isn't an image, or LQIP generation
        was skipped. A fleet upgrading mid-flight without this
        column would have every JSON profile response missing the
        ``avatar_lqip_url`` / ``banner_lqip_url`` fields, but
        nothing would crash; this migration fixes it in place.

        SQLite tests don't materialize ``file_objects`` at all (see
        ``postgresql_only_tables``), so on the test path we silently
        skip when the table doesn't exist.

        Idempotent: a column that already exists is skipped, so
        this is safe to run on every boot. Works on both Postgres
        and SQLite — both dialects accept ``ALTER TABLE ADD COLUMN``.
        """
        from sqlalchemy import inspect, text

        inspector = inspect(self.database_engine)
        try:
            existing = {col["name"] for col in inspector.get_columns("file_objects")}
        except Exception as exc:
            # Table not present (test path) — nothing to migrate.
            logger.debug(
                "file_objects not present, skipping LQIP migration: {err}",
                err=str(exc),
            )
            return

        if "lqip_path" in existing:
            return

        ddl = "ALTER TABLE file_objects ADD COLUMN lqip_path VARCHAR"
        try:
            with self.database_engine.begin() as conn:
                conn.execute(text(ddl))
        except Exception as exc:
            logger.error(
                "Failed to add column file_objects.lqip_path: {err}", err=str(exc)
            )
            raise
        logger.info("LQIP column added to file_objects.")

    def _apply_server_id_domain_migration(self) -> None:
        """Rewrite the legacy random-UUID ``server_id`` to the host:port.

        v0.x set ``server_id`` to a fresh ``uuid.uuid4()`` at first
        ``pufferblow setup``. That made server_id useless as a federation
        primitive: a peer receiving the id had no idea where the server
        actually lived. v1.0 onward, ``server_id`` IS the host:port of
        the instance (``"chat.alice.example:7575"``), so any client or
        peer holding it knows how to reach the box.

        This migration converts in place:

          1. The single Server row's ``server_id`` is rewritten to the
             value already stored in ``host_port`` (they were derived
             from the same config either way).
          2. Every Users row that listed the old UUID inside
             ``joined_servers_ids`` is rewritten to use the new id.
          3. ``voice_sessions.server_id`` rows that pointed at the old
             UUID are updated likewise. Voice sessions are short-lived
             so most of the time this list is empty, but a hot upgrade
             during a call should not strand a session row.

        Idempotent: if the Server row's server_id already equals its
        host_port, nothing happens.
        """
        # SQLite test suites exclude the server table entirely (see
        # PostgreSQL-only set inside setup_tables). Skip there.
        if self._is_sqlite():
            return

        from sqlalchemy import select, text, update

        from pufferblow.database.tables.server import Server as _ServerTable
        from pufferblow.database.tables.users import Users as _UsersTable

        # Widen voice_sessions.server_id from VARCHAR(64) to VARCHAR(255)
        # so longer host:port values fit. Postgres treats this as a
        # metadata-only change — no table rewrite, no lock escalation.
        # Wrapped in its own try so a transient ALTER failure doesn't
        # block the id rewrite below.
        try:
            with self.database_engine.begin() as conn:
                conn.execute(
                    text(
                        "ALTER TABLE voice_sessions "
                        "ALTER COLUMN server_id TYPE VARCHAR(255)"
                    )
                )
        except Exception as exc:
            # Already widened, or column missing on an SQLite tester —
            # both are fine. Log at debug level so it doesn't look like
            # a real failure on every boot.
            logger.debug("voice_sessions.server_id widen skipped: {err}", err=str(exc))

        with self.database_session() as session:
            server_row = session.execute(select(_ServerTable)).scalars().first()
            if server_row is None:
                # No server set up yet — nothing to rewrite. The next
                # `create_server` will write the host_port form
                # directly.
                return

            old_id = str(server_row.server_id)
            new_id = str(server_row.host_port)
            if not new_id or old_id == new_id:
                return

            # If the new id is already taken by a stale row (e.g. a
            # partially-completed earlier migration), bail rather than
            # collide. The next setup_tables pass will retry.
            collision = (
                session.execute(
                    select(_ServerTable).where(_ServerTable.server_id == new_id)
                )
                .scalars()
                .first()
            )
            if collision is not None and collision is not server_row:
                logger.warning(
                    "server_id migration aborted: a row with server_id={new!r} "
                    "already exists. Resolve the collision manually.",
                    new=new_id,
                )
                return

            session.execute(
                update(_ServerTable)
                .where(_ServerTable.server_id == old_id)
                .values(server_id=new_id)
            )

            # joined_servers_ids is a JSON list on the Users table — no
            # FK, no index, just a stringly-typed payload. SQLAlchemy
            # doesn't have a portable JSON-array-replace, so do it the
            # boring way: read each user, swap the entry, write it
            # back. Users without the old id in their list are left
            # untouched.
            users_rows = session.execute(select(_UsersTable)).scalars().all()
            users_touched = 0
            for user in users_rows:
                if not user.joined_servers_ids:
                    continue
                if old_id not in user.joined_servers_ids:
                    continue
                user.joined_servers_ids = [
                    new_id if sid == old_id else sid for sid in user.joined_servers_ids
                ]
                users_touched += 1

            # voice_sessions.server_id is a plain indexed column; a
            # single UPDATE handles it. Use raw SQL so we don't have to
            # pull the voice_sessions ORM model into this file just for
            # one statement.
            voice_result = session.execute(
                text(
                    "UPDATE voice_sessions SET server_id = :new "
                    "WHERE server_id = :old"
                ),
                {"new": new_id, "old": old_id},
            )

            session.commit()

        # The cached server row carries the old server_id. Drop it
        # so the next get_server fetches the rewritten row from
        # Postgres. Without this, any cache hit within the TTL
        # window would still show the legacy UUID even after the
        # database has been migrated.
        self._invalidate_server_cache()

        logger.info(
            "server_id rewritten: {old!r} -> {new!r} "
            "(users updated: {users}, voice rows updated: {voice})",
            old=old_id,
            new=new_id,
            users=users_touched,
            voice=voice_result.rowcount,
        )

    def _apply_messages_scaleout_migration(self) -> None:
        """Schema additions that take the messages table from 'works at
        100 users' to 'works at 100K users.'

        Two changes, both idempotent:

        * `ix_messages_channel_sent_at_msg` — composite btree on
          `(channel_id, sent_at, message_id)`. Makes cursor pagination
          (`WHERE channel_id = ? AND (sent_at, message_id) < ?`) an index
          range scan instead of a seq scan over the channel's history.
          Same index also serves the bounded WS-reconnect query
          (`WHERE channel_id = ? AND sent_at > ?  ORDER BY sent_at DESC
          LIMIT 200`).

        * `search_tokens` (TSVECTOR) + GIN index — replaces the
          decrypt-and-substring search path with a Postgres ranked search.
          The column is populated from message plaintext at write time
          (see `MessagesManager._build_message_record`). The GIN index is
          partial (`WHERE search_tokens IS NOT NULL`) so it stays small on
          instances that have not yet backfilled historic rows.

        SQLite test harness: this is a no-op. The `Index` declarations in
        `tables/messages.py` use Postgres-specific syntax (`postgresql_using`
        / TSVECTOR), and `create_all` skips them on SQLite gracefully.
        """
        if str(self.database_engine.url).startswith("sqlite://"):
            return

        with self.database_engine.begin() as connection:
            # ── search_tokens column ─────────────────────────────────
            try:
                connection.execute(
                    text(
                        "ALTER TABLE messages ADD COLUMN IF NOT EXISTS "
                        "search_tokens tsvector"
                    )
                )
            except Exception as exc:
                logger.warning(
                    "Could not add messages.search_tokens column: {err}",
                    err=str(exc),
                )

            # ── composite btree for keyset pagination ────────────────
            # `CONCURRENTLY` would be nicer for live deploys but requires
            # running outside a transaction; we stay inside the begin()
            # block so the migration is atomic. On a fresh install the
            # index is built immediately at create_all; on an upgrade
            # against a large messages table this blocks writes briefly.
            try:
                connection.execute(
                    text(
                        "CREATE INDEX IF NOT EXISTS "
                        "ix_messages_channel_sent_at_msg "
                        "ON messages (channel_id, sent_at, message_id)"
                    )
                )
            except Exception as exc:
                logger.warning(
                    "Could not create ix_messages_channel_sent_at_msg: {err}",
                    err=str(exc),
                )

            # ── GIN index on the tsvector ────────────────────────────
            try:
                connection.execute(
                    text(
                        "CREATE INDEX IF NOT EXISTS "
                        "ix_messages_search_tokens "
                        "ON messages USING gin (search_tokens) "
                        "WHERE search_tokens IS NOT NULL"
                    )
                )
            except Exception as exc:
                logger.warning(
                    "Could not create ix_messages_search_tokens: {err}",
                    err=str(exc),
                )

        logger.info("messages scale-out migration applied (idempotent)")

    def _backfill_appearance_defaults(self) -> None:
        """Populate accent_color + avatar_seed for pre-feature rows.

        New users and servers get these set on creation. Rows that
        existed before the appearance feature shipped have NULLs, and
        the client wouldn't have a color to render. This walks both
        tables once at startup and fills the gaps using the same
        derivation the creation path uses, so an existing user sees a
        consistent default the moment the new schema ships.

        Idempotent: rows with non-null values are skipped. Safe to
        call on every boot; once the data is filled it's a no-op.
        """
        from pufferblow.database.tables.server import Server as _ServerTable
        from pufferblow.database.tables.users import Users as _UsersTable
        from pufferblow.services.appearance.appearance import derive_accent_color
        from pufferblow.services.appearance.default_art import (
            default_avatar_url,
            default_banner_url,
        )

        with self.database_session() as session:
            user_rows = (
                session.query(_UsersTable)
                .filter(
                    (_UsersTable.accent_color.is_(None))
                    | (_UsersTable.avatar_seed.is_(None))
                    | (_UsersTable.avatar_url.is_(None))
                    | (_UsersTable.avatar_url == "")
                    | (_UsersTable.banner_url.is_(None))
                    | (_UsersTable.banner_url == "")
                )
                .all()
            )
            for row in user_rows:
                stable_id = str(row.user_id)
                if not row.accent_color:
                    row.accent_color = derive_accent_color(stable_id)
                if not row.avatar_seed:
                    row.avatar_seed = stable_id
                if not row.avatar_kind:
                    row.avatar_kind = "identicon"
                if not row.banner_kind:
                    row.banner_kind = "solid"
                # Real files for the default art, so every client can show them.
                if row.avatar_kind == "identicon" and not row.avatar_url:
                    row.avatar_url = default_avatar_url(row.avatar_seed)
                if row.banner_kind in ("solid", "default") and not row.banner_url:
                    row.banner_kind = "default"
                    row.banner_url = default_banner_url(row.avatar_seed)

            server_rows = (
                session.query(_ServerTable)
                .filter(
                    (_ServerTable.accent_color.is_(None))
                    | (_ServerTable.avatar_seed.is_(None))
                    | (_ServerTable.avatar_url.is_(None))
                    | (_ServerTable.avatar_url == "")
                    | (_ServerTable.banner_url.is_(None))
                    | (_ServerTable.banner_url == "")
                )
                .all()
            )
            for row in server_rows:
                stable_id = str(row.server_id)
                if not row.accent_color:
                    row.accent_color = derive_accent_color(stable_id)
                if not row.avatar_seed:
                    row.avatar_seed = stable_id
                if not row.avatar_kind:
                    row.avatar_kind = "identicon"
                if not row.banner_kind:
                    row.banner_kind = "solid"
                if row.avatar_kind == "identicon" and not row.avatar_url:
                    row.avatar_url = default_avatar_url(row.avatar_seed)
                if row.banner_kind in ("solid", "default") and not row.banner_url:
                    row.banner_kind = "default"
                    row.banner_url = default_banner_url(row.avatar_seed)

            if user_rows or server_rows:
                session.commit()
                logger.info(
                    "Backfilled appearance defaults: users={users}, servers={servers}",
                    users=len(user_rows),
                    servers=len(server_rows),
                )

    def sign_up(self, user_data: Users) -> None:
        """
        Sign up a new user

        Args:
            `user_data` (Users): A `Users` object.

        Returns:
            `None`.
        """
        logger.debug(
            debug.DEBUG_SIGN_UP_USER_START(
                user_id=user_data.user_id, username=user_data.username
            )
        )

        is_sqlite = self._is_sqlite()

        with self.database_session() as session:
            # Add user first
            session.add(user_data)
            session.flush()  # Ensure user is inserted first

            message_read_history = MessageReadHistory(
                user_id=str(user_data.user_id) if is_sqlite else user_data.user_id,
                viewed_messages_ids=[],
            )
            session.add(message_read_history)

            # Handle encryption for non-SQLite databases
            if not is_sqlite:
                # Encrypt password and create key
                enc_password_data, password_key = self.encrypt_manager.encrypt(
                    user_data.password
                )
                enc_password = base64.b64encode(enc_password_data).decode("ascii")

                # Encrypt auth token and create key
                enc_auth_token_data, auth_token_key = self.encrypt_manager.encrypt(
                    user_data.auth_token
                )
                enc_auth_token = base64.b64encode(enc_auth_token_data).decode("ascii")

                # Create encryption keys
                password_key.user_id = user_data.user_id
                password_key.associated_to = "password"

                auth_token_key.user_id = user_data.user_id
                auth_token_key.associated_to = "auth_token"

                session.add(password_key)
                session.add(auth_token_key)

                # Update user with encrypted data
                user_data.password = enc_password
                user_data.auth_token = enc_auth_token
                session.merge(user_data)
            else:
                # For SQLite tests, use simple hash
                import hashlib

                from pufferblow.core.security.password_digest import hash_password

                hashed_auth = hashlib.sha256(
                    user_data.auth_token.encode()
                ).digest()  # a long random token, not a password
                user_data.password = hash_password(user_data.password)
                user_data.auth_token = base64.b64encode(hashed_auth).decode("ascii")

            # Create auth token entry
            auth_token = AuthTokens(
                user_id=user_data.user_id,
                auth_token=user_data.auth_token,
                auth_token_expire_time=user_data.auth_token_expire_time,
            )
            session.add(auth_token)

            # Single commit for all user-related data
            session.commit()

        logger.info(info.INFO_NEW_USER_SIGNUP_SUCCESSFULLY(user=user_data))

    def get_user(
        self, user_id: str | None = None, username: str | None = None
    ) -> Users:
        """
        Fetch metadata about a user based on
        the user_id or the username from the database

        Memcache fast-path: when looking up by `user_id` we consult
        the cache first and write the row back on a miss. Lookups by
        `username` go straight to the DB — usernames are rarely the
        primary key path (sign-in is the main caller), and cache keys
        would collide with the by-id entries unless we also stored a
        secondary index.

        Args:
            user_id (str, optional): The user's `user_id`.
            username (str, optional): The user's username.

        Returns:
            Users: A `Users` table object.
        """
        user: Users = None

        logger.debug(debug.DEBUG_GET_USER_START(user_id=user_id, username=username))

        normalized_user_id = user_id
        if user_id is not None and not isinstance(user_id, uuid.UUID):
            try:
                normalized_user_id = uuid.UUID(str(user_id))
            except (TypeError, ValueError):
                # Not an id at all, so nobody has it (and the database would reject the comparison).
                logger.debug(
                    debug.DEBUG_USER_NOT_FOUND(user_id=user_id, username=username)
                )
                return None

        # Cache lookup is only safe for by-id reads. A by-username
        # call may be checking signin-time freshness (e.g. password
        # field) and we don't want to serve stale credentials.
        # SQLite (the test harness) skips the cache entirely — the
        # test runner doesn't spin up a memcached daemon and the
        # `localhost:11211` default would otherwise mean a 1-second
        # connect timeout on every test that calls get_user.
        cache = None
        cache_key = None
        if (
            normalized_user_id is not None
            and username is None
            and not self._is_sqlite()
        ):
            from pufferblow.core.cache.memcache import get_cache, user_key

            cache = get_cache(self.config)
            cache_key = user_key(str(normalized_user_id))
            cached = cache.get(cache_key)
            if cached is not None:
                return cached

        with self.database_session() as session:
            stmt = select(Users).where(
                Users.user_id == normalized_user_id
                if normalized_user_id is not None
                else Users.username == username
            )

            user_result = session.execute(stmt).fetchone()
            user = user_result[0] if user_result else None
            if user is not None:
                # Detach from the session so the cached object is
                # safe to return after the session closes. Without
                # this, downstream reads of relationships could
                # trigger DetachedInstanceError.
                session.expunge(user)

        if user is not None and cache is not None and cache_key is not None:
            cache.set(cache_key, user)

        if user:
            logger.debug(
                debug.DEBUG_USER_FOUND(user_id=user.user_id, username=user.username)
            )
        else:
            logger.debug(debug.DEBUG_USER_NOT_FOUND(user_id=user_id, username=username))

        return user

    def count_users(self) -> int:
        """
        Counts the number of users signed up on the server

        Args:
            None.

        Returns:
            None.
        """
        users_number: int = None

        with self.database_session() as session:
            users_number = session.query(func.count(Users.user_id)).scalar()

        return users_number

    # Cap on how many of a user's most-recent read-message ids we cache
    # in memcache and return to callers. Bounded for two reasons:
    #
    #   1. Memcache items have a 1 MB default size limit; an unbounded
    #      per-user list would blow past it on busy accounts.
    #   2. The only consumer of this list is the WebSocket poll loop's
    #      `NOT IN (viewed_messages_ids)` filter, which is already
    #      paired with a 7-day `sent_at` floor on the message-fetch side
    #      (`fetch_unviewed_channel_messages.UNVIEWED_BURST_MAX_AGE`).
    #      Anything older than that 7-day window cannot resurface as
    #      unread regardless of read-history truncation, so capping the
    #      cached suffix is a safe approximation.
    READ_HISTORY_CACHE_LIMIT = 2000

    def get_user_read_messages_ids(self, user_id: str) -> list[str]:
        """Fetch the user's read message_ids (cached on Postgres).

        Hot read on the WebSocket poll path — see the docstring on
        `user_read_history_key` for why we cache it. The returned list
        is the BOUNDED tail of the user's read history
        (`READ_HISTORY_CACHE_LIMIT` newest ids), which is sufficient
        for the WS filter that pairs with a 7-day `sent_at` floor.

        Args:
            user_id (str): The user's `user_id`.

        Returns:
            list[str]: Up to `READ_HISTORY_CACHE_LIMIT` newest
            `message_id`s read by this user.
        """
        if not self._is_sqlite():
            from pufferblow.core.cache.memcache import get_cache, user_read_history_key

            cache = get_cache(self.config)
            cached = cache.get(user_read_history_key(str(user_id)))
            if cached is not None:
                return list(cached)

        messages_ids: list[str] = []
        with self.database_session() as session:
            stmt = select(MessageReadHistory.viewed_messages_ids).where(
                MessageReadHistory.user_id == user_id
            )

            result = session.execute(stmt).fetchone()
            if result is not None:
                messages_ids = result[0] or []

        # Cap to the latest N — the only consumer (`NOT IN` filter on
        # the WS unviewed-burst path) pairs with a 7-day floor on
        # `sent_at`, so truncating the long tail can't cause already-
        # read messages to re-surface.
        if len(messages_ids) > self.READ_HISTORY_CACHE_LIMIT:
            messages_ids = messages_ids[-self.READ_HISTORY_CACHE_LIMIT :]

        if not self._is_sqlite():
            from pufferblow.core.cache.memcache import (
                get_cache,
                jittered_ttl,
                user_read_history_key,
            )

            get_cache(self.config).set(
                user_read_history_key(str(user_id)),
                messages_ids,
                ttl=jittered_ttl(60),
            )

        return messages_ids

    def _invalidate_user_read_history(self, user_id: str) -> None:
        """Drop the cached read-history list for `user_id`.

        Called from `add_message_to_read_history` so the WS poll's next
        tick reflects the new read-confirmation immediately rather than
        riding out the 60s TTL (would otherwise cause the freshly-read
        message to re-appear in the next unviewed burst).
        """
        if self._is_sqlite():
            return
        from pufferblow.core.cache.memcache import get_cache, user_read_history_key

        get_cache(self.config).delete(user_read_history_key(str(user_id)))

    def get_unread_message_counts_by_channel(
        self, user_id: str, channel_ids: list[str] | None = None
    ) -> dict[str, int]:
        """Return unread message counts per channel for the badge UI.

        The count must satisfy two consistency rules — both bugs in
        the previous implementation:

        1. Self-consistent with what the WS catch-up burst actually
           delivers. The realtime path
           (`fetch_unviewed_messages_across_channels`) enforces a
           7-day `sent_at` floor (`UNVIEWED_BURST_MAX_AGE`); anything
           older is not in the burst response, the client never sees
           it, the client never reads it, and so the client's
           "unread" dot would stay lit forever if we counted it
           here. Apply the same floor.

        2. Use the FULL read-history list, not the cached bounded
           tail. `get_user_read_messages_ids` caps the cached return
           at `READ_HISTORY_CACHE_LIMIT` (2000) for memcache item-size
           safety — fine for the WS poll's `NOT IN` filter that's
           already time-floored, but if we used the truncated list
           HERE we'd count anything older than the 2000-id suffix as
           unread and the dot would resurface on already-read
           channels. So we read the raw row directly and pair it
           with the time floor for cheap correctness.
        """
        if channel_ids is not None and len(channel_ids) == 0:
            return {}

        # Raw read-history — bypass the bounded cache helper. The
        # query is filtered by `sent_at >= floor` below so the
        # `NOT IN` set we feed Postgres is still bounded (only the
        # read-history entries newer than the floor matter; the
        # planner prunes the rest at filter time).
        with self.database_session() as session:
            raw = session.execute(
                select(MessageReadHistory.viewed_messages_ids).where(
                    MessageReadHistory.user_id == user_id
                )
            ).fetchone()
            viewed_messages_ids: list[str] = list((raw[0] or []) if raw else [])

            floor = datetime.datetime.now(datetime.UTC) - self.UNVIEWED_BURST_MAX_AGE

            # Nothing sent before the account existed can be "unread": a new member has no
            # read history, so without this every message from the last week would light up
            # every channel the moment they joined.
            joined_at = session.execute(
                select(Users.created_at).where(Users.user_id == uuid.UUID(str(user_id)))
            ).scalar()
            if joined_at is not None:
                if joined_at.tzinfo is None:
                    joined_at = joined_at.replace(tzinfo=datetime.UTC)
                floor = max(floor, joined_at)

            query = session.query(
                Messages.channel_id,
                func.count(Messages.message_id),
            ).filter(Messages.sent_at >= floor)

            if channel_ids:
                query = query.filter(Messages.channel_id.in_(channel_ids))

            if viewed_messages_ids:
                query = query.filter(Messages.message_id.not_in(viewed_messages_ids))

            rows = query.group_by(Messages.channel_id).all()

        counts: dict[str, int] = {}
        for channel_id, count in rows:
            if channel_id and count > 0:
                counts[str(channel_id)] = int(count)

        return counts

    def delete_auth_token(self, user_id: str, auth_token: str) -> None:
        """
        Delete the given encrypted `auth_token`
        that belongs to the `user_id`

        Args:
            `user_id` (str): The user's `user_id`.
            `auth_token` (str): The encrypted version of the `auth_token` to delete.

        Returns:
            `None`.
        """
        with self.database_session() as session:
            stmt = delete(AuthTokens).where(
                and_(AuthTokens.user_id == user_id, AuthTokens.auth_token == auth_token)
            )

            session.execute(stmt)
            session.commit()

    def save_auth_token(self, auth_token: AuthTokens) -> None:
        """
        Save the `auth_token` to the `auth_tokens` table
        in the database

        Args:
            `auth_token` (str): An `AuthTokens` table object.

        Returns:
            `None`.
        """
        # Skip saving auth token for SQLite tests where auth_tokens table is not created
        database_uri = str(self.database_engine.url)
        if database_uri.startswith("sqlite://"):
            return

        hashed_auth_token_value = auth_token.auth_token

        with self.database_session() as session:
            session.add(auth_token)

            session.commit()

        logger.info(
            debug.DEBUG_NEW_AUTH_TOKEN_SAVED(auth_token=hashed_auth_token_value)
        )

    def save_refresh_token(
        self, user_id: str, token_hash: str, expires_at: datetime.datetime
    ) -> None:
        """
        Persist a refresh token hash for a user.
        """
        database_uri = str(self.database_engine.url)
        if database_uri.startswith("sqlite://"):
            return

        row = AuthTokens(
            auth_token=f"refresh:{token_hash}",
            auth_token_expire_time=expires_at,
            user_id=uuid.UUID(str(user_id)),
            updated_at=datetime.datetime.now(datetime.UTC),
        )

        with self.database_session() as session:
            session.add(row)
            session.commit()

    def get_refresh_token(self, token_hash: str) -> AuthTokens | None:
        """
        Fetch a non-expired refresh token row by hash.
        """
        database_uri = str(self.database_engine.url)
        if database_uri.startswith("sqlite://"):
            return None

        now = datetime.datetime.now(datetime.UTC)
        with self.database_session() as session:
            stmt = select(AuthTokens).where(
                and_(
                    AuthTokens.auth_token == f"refresh:{token_hash}",
                    AuthTokens.auth_token_expire_time > now,
                )
            )
            result = session.execute(stmt).fetchone()
            return result[0] if result else None

    def delete_refresh_token(self, token_hash: str) -> None:
        """
        Revoke a refresh token by deleting its row.
        """
        database_uri = str(self.database_engine.url)
        if database_uri.startswith("sqlite://"):
            return

        with self.database_session() as session:
            stmt = delete(AuthTokens).where(
                AuthTokens.auth_token == f"refresh:{token_hash}"
            )
            session.execute(stmt)
            session.commit()

    def delete_user_refresh_tokens(self, user_id: str) -> None:
        """Revoke every refresh token a user has (they stopped being a member, say)."""
        database_uri = str(self.database_engine.url)
        if database_uri.startswith("sqlite://"):
            return

        with self.database_session() as session:
            stmt = delete(AuthTokens).where(
                AuthTokens.user_id == uuid.UUID(str(user_id)),
                AuthTokens.auth_token.like("refresh:%"),
            )
            session.execute(stmt)
            session.commit()

    def update_auth_token(
        self, user_id: str, new_auth_token: str, new_auth_token_expire_time: str
    ) -> None:
        """
        Update the user's `auth_token`

        Args:
            `user_id` (str): The user's `user_id`.
            `new_auth_token` (str): The new encrypted generated `auth_token`.
            `new_auth_token_expire_time` (date): The new expire time for the generated `auth_token`.

        Returns:
            `None`.
        """
        updated_at = datetime.datetime.now(datetime.UTC)

        with self.database_session() as session:
            stmts = [
                update(AuthTokens)
                .values(
                    auth_token=new_auth_token,
                    auth_token_expire_time=new_auth_token_expire_time,
                    updated_at=updated_at,
                )
                .where(AuthTokens.user_id == user_id),
                update(Users)
                .values(
                    auth_token=new_auth_token,
                    auth_token_expire_time=new_auth_token_expire_time,
                    updated_at=updated_at,
                )
                .where(Users.user_id == user_id),
            ]
            for stmt in stmts:
                session.execute(stmt)

            session.commit()

        logger.info(
            info.INFO_RESET_USER_AUTH_TOKEN(
                user_id=user_id, new_hashed_auth_token=new_auth_token
            )
        )

    def get_users_id(self) -> list:
        """
        Fetch a list of all the used `user_id`s

        Args:
            `None`.

        Returns:
            list: A list containing all the used `user_id`s.
        """
        users_id = None

        with self.database_session() as session:
            stmt = select(Users.user_id)

            reponse = session.execute(stmt).fetchall()

            users_id = [user_id[0] for user_id in reponse]

        logger.debug(debug.DEBUG_FETCH_USERS_ID(users_id=users_id))

        return users_id

    def get_usernames(self) -> list[str]:
        """
        Fetch a list of all the `username`s in the database

        Args:
            `None`.

        Returns:
            list[str]: A list containing all the usernames in the database.
        """
        usernames = []

        with self.database_session() as session:
            stmt = select(Users.username)

            response = session.execute(stmt).fetchall()

            usernames = [response[i][0] for i in range(len(response))]

        logger.debug(debug.DEBUG_FETCH_USERNAMES(usernames=usernames))

        return usernames

    def get_auth_tokens_updated_at(self, user_id: str) -> str:
        """
        Fetch the value of the column `updated_at`
        for the `auth_token`

        Args:
            `user_id` (str): The user's `user_id`.
        Returns:
            str: The `updated_at` value in GMT.
        """
        updated_at = None

        with self.database_session() as session:
            stmt = select(AuthTokens.updated_at).where(AuthTokens.user_id == user_id)

            updated_at = session.execute(stmt).fetchone()[0]

        return updated_at

    def update_username(self, user_id: str, new_username: str) -> None:
        """
        Update the `username` for a user

        Args:
            `user_id` (str): The user's `user_id`.
            `new_username` (str): The new `username` for the user.

        Returns:
            `None`.
        """
        updated_at = datetime.datetime.now(datetime.UTC)

        with self.database_session() as session:
            stmt = (
                update(Users)
                .values(username=new_username, updated_at=updated_at)
                .where(Users.user_id == user_id)
            )

            session.execute(stmt)

            session.commit()

    def update_user_status(self, user_id: str, status: str) -> None:
        """Updates the user's status

        Args:
            `status` (str): The user's canonical status value.
            `last_seen` (str): Last seen time in GMT (in case the status="offline").

        Returns:
            `None`.
        """
        updated_at = datetime.datetime.now(datetime.UTC)

        with self.database_session() as session:
            stmts = []

            stmts.append(
                update(Users)
                .values(status=status, updated_at=updated_at)
                .where(Users.user_id == user_id)
            )

            if status == "offline":
                stmts.append(
                    update(Users)
                    .values(last_seen=_datetime.now(datetime.UTC))
                    .where(Users.user_id == user_id)
                )

            for stmt in stmts:
                session.execute(stmt)

            session.commit()

        # Status changes are high-frequency (the activity loop in the
        # client toggles online ↔ idle), so we evict the cached row
        # immediately rather than waiting for the 60s TTL — otherwise
        # the user's own presence pill would lag their actual state.
        self._invalidate_user_cache(user_id)

    def update_user_password(self, user_id: str, ciphered_new_password: str) -> None:
        """Updates the user's password

        Args:
            `user_id` (srt): The user's `user_id`.
            `hashed_new_password` (srt): The hashed version of the new `password`.

        Returns:
            `None`.
        """
        updated_at = datetime.datetime.now(datetime.UTC)

        with self.database_session() as session:
            stmt = (
                update(Users)
                .values(password=ciphered_new_password, updated_at=updated_at)
                .where(Users.user_id == user_id)
            )

            session.execute(stmt)

            session.commit()

    def update_user_about(self, user_id: str, new_about: str) -> None:
        """Updates the user's about section

        Args:
            `user_id` (str): The user's `user_id`.
            `new_about` (str): The new about text.

        Returns:
            `None`.
        """
        updated_at = _datetime.now(datetime.UTC)

        with self.database_session() as session:
            stmt = (
                update(Users)
                .values(about=new_about, updated_at=updated_at)
                .where(Users.user_id == user_id)
            )

            session.execute(stmt)

            session.commit()

    def update_user_avatar(self, user_id: str, new_avatar_url: str) -> None:
        """Updates the user's avatar URL.

        Flips avatar_kind to 'image' as a side effect: uploading IS the
        signal that the user wants a custom image, so the appearance
        toggle should follow. The user can switch back to the identicon
        via the appearance endpoint.
        """
        updated_at = datetime.datetime.now(datetime.UTC)

        with self.database_session() as session:
            stmt = (
                update(Users)
                .values(
                    avatar_url=new_avatar_url,
                    avatar_kind="image",
                    updated_at=updated_at,
                )
                .where(Users.user_id == user_id)
            )

            session.execute(stmt)

            session.commit()

        # The profile is cached: show the new picture now, not when the cache expires.
        self._invalidate_user_cache(user_id)

    def update_user_banner(self, user_id: str, new_banner_url: str) -> None:
        """Updates the user's banner URL.

        Flips banner_kind to 'image' (see ``update_user_avatar``).
        """
        updated_at = datetime.datetime.now(datetime.UTC)

        with self.database_session() as session:
            stmt = (
                update(Users)
                .values(
                    banner_url=new_banner_url,
                    banner_kind="image",
                    updated_at=updated_at,
                )
                .where(Users.user_id == user_id)
            )

            session.execute(stmt)

            session.commit()

        # The profile is cached: show the new picture now, not when the cache expires.
        self._invalidate_user_cache(user_id)

    def update_user_appearance(
        self,
        *,
        user_id: str,
        avatar_kind: str | None = None,
        banner_kind: str | None = None,
        accent_color: str | None = None,
        avatar_seed: str | None = None,
        avatar_url: str | None = None,
        banner_url: str | None = None,
        profile_settings: dict | None = None,
    ) -> None:
        """Patch the user's appearance preferences.

        Any subset of the fields can be provided. None means "leave
        unchanged" (an empty string clears a URL). The route layer is
        responsible for input validation (see ``pufferblow.services.appearance.appearance``)
        and for choosing the URLs that match the kinds
        (``pufferblow.services.appearance.default_art.plan_appearance_update``).
        """
        updated_at = datetime.datetime.now(datetime.UTC)
        values: dict = {"updated_at": updated_at}
        if avatar_kind is not None:
            values["avatar_kind"] = avatar_kind
        if banner_kind is not None:
            values["banner_kind"] = banner_kind
        if accent_color is not None:
            values["accent_color"] = accent_color
        if avatar_seed is not None:
            values["avatar_seed"] = avatar_seed
        if avatar_url is not None:
            values["avatar_url"] = avatar_url
        if banner_url is not None:
            values["banner_url"] = banner_url
        if profile_settings is not None:
            values["profile_settings"] = profile_settings
        if len(values) == 1:
            # Nothing meaningful to update — caller passed all-None.
            return
        with self.database_session() as session:
            stmt = (
                update(Users).values(**values).where(Users.user_id == _as_uuid(user_id))
            )
            session.execute(stmt)
            session.commit()
        self._invalidate_user_cache(str(user_id))

    def update_user_profile_text(
        self,
        *,
        user_id: str,
        pronouns: str | None = None,
        custom_status: str | None = None,
    ) -> None:
        """Set pronouns and/or the custom status line. ``None`` leaves a field alone; "" clears it."""
        values: dict = {}
        if pronouns is not None:
            values["pronouns"] = pronouns or None
        if custom_status is not None:
            values["custom_status"] = custom_status or None
        if not values:
            return
        values["updated_at"] = datetime.datetime.now(datetime.UTC)
        with self.database_session() as session:
            session.execute(
                update(Users).values(**values).where(Users.user_id == _as_uuid(user_id))
            )
            session.commit()
        self._invalidate_user_cache(str(user_id))

    def update_server_appearance(
        self,
        *,
        server_id: str,
        avatar_kind: str | None = None,
        banner_kind: str | None = None,
        accent_color: str | None = None,
        avatar_seed: str | None = None,
        avatar_url: str | None = None,
        banner_url: str | None = None,
        profile_settings: dict | None = None,
    ) -> None:
        """Patch the server's appearance preferences.

        Same partial-update semantics as ``update_user_appearance``. The
        ``avatar_url``/``banner_url`` slots are exposed for the (future)
        server-icon upload route to flip the _kind columns atomically
        with the URL write.
        """
        from pufferblow.database.tables.server import Server as _ServerTable

        updated_at = datetime.datetime.now(datetime.UTC)
        values: dict = {"updated_at": updated_at}
        if avatar_kind is not None:
            values["avatar_kind"] = avatar_kind
        if banner_kind is not None:
            values["banner_kind"] = banner_kind
        if accent_color is not None:
            values["accent_color"] = accent_color
        if avatar_seed is not None:
            values["avatar_seed"] = avatar_seed
        if avatar_url is not None:
            values["avatar_url"] = avatar_url
        if banner_url is not None:
            values["banner_url"] = banner_url
        if profile_settings is not None:
            values["profile_settings"] = profile_settings
        if len(values) == 1:
            return
        with self.database_session() as session:
            stmt = (
                update(_ServerTable)
                .values(**values)
                .where(_ServerTable.server_id == server_id)
            )
            session.execute(stmt)
            session.commit()
        # The server row is cached; show the new look now, not when the cache expires.
        self._invalidate_server_cache()

    def update_message_hash(self, message_id: str, hashed_message: str) -> None:
        """Updates the message's hashed content

        Args:
            `message_id` (str): The message's `message_id`.
            `hashed_message` (str): The encrypted hashed message content.

        Returns:
            `None`.
        """
        updated_at = date_in_gmt(format="%Y-%m-%d %H:%M:%S")

        with self.database_session() as session:
            stmt = (
                update(Messages)
                .values(hashed_message=hashed_message, updated_at=updated_at)
                .where(Messages.message_id == message_id)
            )

            session.execute(stmt)

            session.commit()

    def update_key(self, key: Keys) -> None:
        """
        Update the given `key` in the database

        Args:
            `key` (Keys): A `Keys` object.

        Returns:
            `None`.
        """
        updated_at = datetime.datetime.now(datetime.UTC)

        with self.database_session() as session:
            key = session.merge(key)
            stmt = (
                update(Keys)
                .values(
                    key_value=key.key_value,
                    iv=key.iv,
                    associated_to=key.associated_to,
                    updated_at=updated_at,
                )
                .where(
                    and_(
                        Keys.user_id == key.user_id,
                        Keys.associated_to == key.associated_to,
                    )
                )
            )

            session.execute(stmt)

            session.commit()

        logger.debug(debug.DEBUG_DERIVED_KEY_UPDATED(key=key))

    def delete_encryption_key(self, key: Keys) -> None:
        """
        Delete the given encryption `key` from the database

        Args:
            `key` (Keys): A `Keys` object.

        Returns:
            `None`.
        """
        with self.database_session() as session:
            session.delete(key)

            session.commit()

        logger.info(debug.DEBUG_DERIVED_KEY_DELETED(key=key))

    def save_keys(self, key: Keys) -> None:
        """
        Save the encryption `key` in the `keys` table
        in the database

        Args:
            `key` (Keys): A `Keys` object.

        Returns:
            `None`.
        """
        with self.database_session() as session:
            session.add(key)

            session.commit()

        logger.debug(debug.DEBUG_NEW_DERIVED_KEY_SAVED(key=key))

    def replace_message_key(self, key: Keys) -> None:
        """Replace the encryption key row for a message id.

        Used by the edit path — a re-encrypted body needs a fresh
        key, and the old one stops being useful. Delete-then-insert
        rather than UPDATE because the Keys table uses a composite
        identity that gets messy to update piecemeal across
        SQLAlchemy backends.
        """
        from sqlalchemy import and_, delete

        with self.database_session() as session:
            session.execute(
                delete(Keys).where(
                    and_(
                        Keys.message_id == key.message_id,
                        Keys.associated_to == "message",
                    )
                )
            )
            session.add(key)
            session.commit()

    def update_message_body(
        self,
        message_id: str,
        new_hashed_message: str,
        new_search_tokens: str | None,
        edit_count: int,
        last_edited_at,
    ) -> None:
        """Patch a message's body + edit metadata in one statement.

        Touches:
          * ``hashed_message`` — the new ciphertext
          * ``edit_count`` — bumped by the manager before this call
          * ``last_edited_at`` — current timestamp
          * ``search_tokens`` — refreshed via ``to_tsvector`` on
            Postgres so the edited body stays findable; SQLite path
            stores the raw string and falls through to the in-Python
            search fallback.
        """
        from sqlalchemy import text, update

        dialect = self.database_engine.dialect.name
        with self.database_session() as session:
            if dialect == "postgresql":
                # to_tsvector cast happens server-side via raw SQL —
                # the wire format for a tsvector literal isn't
                # plain text and the ORM column type would reject
                # a bare string assignment.
                session.execute(
                    text("""
                        UPDATE messages
                        SET hashed_message = :hashed,
                            edit_count = :ec,
                            last_edited_at = :led,
                            search_tokens = to_tsvector('simple', :st)
                        WHERE message_id = :mid
                        """),
                    {
                        "hashed": new_hashed_message,
                        "ec": edit_count,
                        "led": last_edited_at,
                        "st": new_search_tokens or "",
                        "mid": message_id,
                    },
                )
            else:
                # SQLite: skip the tsvector cast; the column stores
                # the raw string and the in-Python search fallback
                # handles it.
                session.execute(
                    update(Messages)
                    .where(Messages.message_id == message_id)
                    .values(
                        hashed_message=new_hashed_message,
                        edit_count=edit_count,
                        last_edited_at=last_edited_at,
                        search_tokens=new_search_tokens,
                    )
                )
            session.commit()

    def get_keys(
        self,
        associated_to: str,
        user_id: str | None = None,
        message_id: str | None = None,
        conversation_id: str | None = None,
    ) -> Keys:
        """
        Fetch a key from the keys table
        in the database

        Args:
            `user_id` (str, optional, default: None): The user's `user_id`.
            `associated_to` (str): What data was this `key` used to encrypt.
            `message_id` (str , optional, default: None): The message's `message_id` (In case the encryption `key` was used to encrypt a message).
            conversation_id (str, optional, default: None): The conversation's `conversation_id`.

        Returns:
            Keys: A Keys table row.
        """
        key = None

        with self.database_session() as session:
            conditions = [Keys.user_id == user_id, Keys.associated_to == associated_to]
            condition = None

            if message_id is not None:
                condition = Keys.message_id == message_id
            if conversation_id is not None:
                condition = Keys.message_id == conversation_id

            if condition is not None:
                conditions.append(condition)

            stmt = select(Keys).where(and_(*conditions))

            key = session.execute(stmt).fetchone()

        return key[0]

    def get_message_keys(self, message_ids: list[str]) -> dict[str, Keys]:
        """The encryption key of each of these messages, by message id, in one query (a page of history needs all of them)."""
        ids = [str(m) for m in message_ids if m]
        if not ids:
            return {}
        with self.database_session() as session:
            rows = (
                session.execute(
                    select(Keys).where(
                        Keys.associated_to == "message", Keys.message_id.in_(ids)
                    )
                )
                .scalars()
                .all()
            )
        return {str(row.message_id): row for row in rows}

    def get_auth_token_expire_time(self, user_id: str, auth_token: str) -> str:
        """
        Fetch the expire time for the given `auth_token`
        from the `auth_token_expire_time` column in the
        database

        Args:
            `auth_token` (str): Encrypted version of the `auth_token`.

        Returns:
            str: The `auth_token`'s expire time value.
        """
        expire_time = None

        with self.database_session() as session:
            stmt = select(AuthTokens.auth_token_expire_time).where(
                and_(AuthTokens.user_id == user_id, AuthTokens.auth_token == auth_token)
            )

            expire_time = session.execute(stmt).fetchone()[0]

        return expire_time

    def check_auth_token(self, hashed_auth_token: bytes, user_id: str) -> bool:
        """
        Check the validity of the `auth_token`

        Args:
            `user_id` (str): The user's `user_id`.
            `hashed_auth_token` (bytes): The hash value of the user's `auth_token`.

        Returns:
            bool: True if the `auth_token` exists, otherwise False.
        """
        is_valid = True

        with self.database_session() as session:
            stmt = select(AuthTokens).where(
                and_(
                    AuthTokens.user_id == user_id,
                    AuthTokens.auth_token == hashed_auth_token,
                )
            )

            reponse = session.execute(stmt).fetchall()

            if len(reponse) == 0:
                is_valid = not is_valid

        logger.debug(
            debug.DEBUG_VALIDATE_AUTH_TOKEN(
                hashed_auth_token=hashed_auth_token, is_valid=is_valid
            )
        )

        return is_valid

    def create_decentralized_auth_challenge(
        self,
        user_id: str,
        node_id: str,
        challenge_nonce: str,
        expires_at: datetime.datetime,
    ) -> DecentralizedAuthChallenge:
        """
        Create a one-time decentralized auth challenge.
        """
        challenge = DecentralizedAuthChallenge(
            user_id=uuid.UUID(str(user_id)),
            node_id=node_id,
            challenge_nonce=challenge_nonce,
            expires_at=expires_at,
        )

        with self.database_session() as session:
            session.add(challenge)
            session.commit()
            session.refresh(challenge)

        return challenge

    def get_decentralized_auth_challenge(
        self, challenge_id: str
    ) -> DecentralizedAuthChallenge | None:
        """
        Fetch a decentralized auth challenge by ID.
        """
        with self.database_session() as session:
            stmt = select(DecentralizedAuthChallenge).where(
                DecentralizedAuthChallenge.challenge_id == uuid.UUID(str(challenge_id))
            )
            result = session.execute(stmt).fetchone()
            return result[0] if result else None

    def consume_decentralized_auth_challenge(self, challenge_id: str) -> bool:
        """
        Mark a decentralized auth challenge as consumed.
        """
        with self.database_session() as session:
            stmt = (
                update(DecentralizedAuthChallenge)
                .values(consumed=True)
                .where(
                    DecentralizedAuthChallenge.challenge_id
                    == uuid.UUID(str(challenge_id))
                )
            )
            result = session.execute(stmt)
            session.commit()
            return (result.rowcount or 0) > 0

    def create_decentralized_node_session(
        self,
        user_id: str,
        node_id: str,
        node_public_key: str,
        session_token_hash: str,
        session_token_hint: str,
        expires_at: datetime.datetime,
        scopes: str = "chat:read,chat:write",
    ) -> DecentralizedNodeSession:
        """
        Create a decentralized node-bound session.
        """
        session_obj = DecentralizedNodeSession(
            user_id=uuid.UUID(str(user_id)),
            node_id=node_id,
            node_public_key=node_public_key,
            session_token_hash=session_token_hash,
            session_token_hint=session_token_hint,
            scopes=scopes,
            expires_at=expires_at,
        )

        with self.database_session() as session:
            session.add(session_obj)
            session.commit()
            session.refresh(session_obj)

        return session_obj

    def get_decentralized_node_session_by_hash(
        self, session_token_hash: str
    ) -> DecentralizedNodeSession | None:
        """
        Fetch an active decentralized node session by token hash.
        """
        now = datetime.datetime.now(datetime.UTC)
        with self.database_session() as session:
            stmt = select(DecentralizedNodeSession).where(
                and_(
                    DecentralizedNodeSession.session_token_hash == session_token_hash,
                    DecentralizedNodeSession.revoked.is_(False),
                    DecentralizedNodeSession.expires_at > now,
                )
            )
            result = session.execute(stmt).fetchone()
            return result[0] if result else None

    def revoke_decentralized_node_session(self, session_id: str) -> bool:
        """
        Revoke a decentralized node session.
        """
        with self.database_session() as session:
            stmt = (
                update(DecentralizedNodeSession)
                .values(revoked=True)
                .where(
                    DecentralizedNodeSession.session_id == uuid.UUID(str(session_id))
                )
            )
            result = session.execute(stmt)
            session.commit()
            return (result.rowcount or 0) > 0

    def list_active_decentralized_node_sessions(
        self, user_id: str
    ) -> list[DecentralizedNodeSession]:
        """
        List active decentralized sessions for a user.
        """
        now = datetime.datetime.now(datetime.UTC)
        with self.database_session() as session:
            stmt = select(DecentralizedNodeSession).where(
                and_(
                    DecentralizedNodeSession.user_id == uuid.UUID(str(user_id)),
                    DecentralizedNodeSession.revoked.is_(False),
                    DecentralizedNodeSession.expires_at > now,
                )
            )
            result = session.execute(stmt).fetchall()
            return [row[0] for row in result]

    # ActivityPub

    def upsert_activitypub_actor(self, *args, **kwargs) -> ActivityPubActor:
        """Upsert activitypub actor.

        Two requests can make the same actor at the same moment (the first join of a person, a first DM): the second
        insert loses to the unique address, and is simply done again as an update of the row that won.
        """
        try:
            return self._upsert_activitypub_actor_once(*args, **kwargs)
        except IntegrityError:
            return self._upsert_activitypub_actor_once(*args, **kwargs)

    def _upsert_activitypub_actor_once(
        self,
        actor_uri: str,
        preferred_username: str,
        inbox_uri: str,
        outbox_uri: str,
        public_key_pem: str,
        is_local: bool,
        user_id: str | None = None,
        shared_inbox_uri: str | None = None,
        private_key_pem: str | None = None,
    ) -> ActivityPubActor:
        with self.database_session() as session:
            stmt = select(ActivityPubActor).where(
                ActivityPubActor.actor_uri == actor_uri
            )
            existing = session.execute(stmt).fetchone()
            actor = existing[0] if existing else None

            if actor is None:
                actor = ActivityPubActor(
                    actor_uri=actor_uri,
                    preferred_username=preferred_username,
                    inbox_uri=inbox_uri,
                    outbox_uri=outbox_uri,
                    shared_inbox_uri=shared_inbox_uri,
                    public_key_pem=public_key_pem,
                    private_key_pem=private_key_pem,
                    is_local=is_local,
                    user_id=uuid.UUID(str(user_id)) if user_id else None,
                    fetched_at=(
                        datetime.datetime.now(datetime.UTC) if not is_local else None
                    ),
                )
                session.add(actor)
            elif actor.is_local and not is_local:
                return actor  # nothing fetched may overwrite one of our own
            else:
                actor.preferred_username = preferred_username
                actor.inbox_uri = inbox_uri
                actor.outbox_uri = outbox_uri
                actor.shared_inbox_uri = shared_inbox_uri
                # A local actor's key pair is made once. A second, racing request that made its own pair must not
                # replace the first one's: what was already signed with it would no longer verify.
                keeps_its_keys = bool(actor.is_local and actor.private_key_pem)
                if not keeps_its_keys:
                    actor.public_key_pem = public_key_pem
                actor.is_local = is_local
                if user_id:
                    actor.user_id = uuid.UUID(str(user_id))
                if private_key_pem and not keeps_its_keys:
                    actor.private_key_pem = private_key_pem
                if not is_local:
                    actor.fetched_at = datetime.datetime.now(datetime.UTC)
                session.merge(actor)

            session.commit()
            session.refresh(actor)
            return actor

    def get_activitypub_actor_by_uri(self, actor_uri: str) -> ActivityPubActor | None:
        """Get activitypub actor by uri."""
        with self.database_session() as session:
            stmt = select(ActivityPubActor).where(
                ActivityPubActor.actor_uri == actor_uri
            )
            result = session.execute(stmt).fetchone()
            return result[0] if result else None

    def get_activitypub_actor_by_user_id(self, user_id: str) -> ActivityPubActor | None:
        """Get activitypub actor by user id."""
        with self.database_session() as session:
            stmt = select(ActivityPubActor).where(
                ActivityPubActor.user_id == uuid.UUID(str(user_id)),
                ActivityPubActor.is_local.is_(True),
            )
            result = session.execute(stmt).fetchone()
            return result[0] if result else None

    def get_dm_actor(self, user_id: str) -> ActivityPubActor | None:
        """The actor a person goes by in direct messages: another server's for someone from there, else our own.

        ``get_activitypub_actor_by_user_id`` only answers for our own actors, which are the ones that can sign.
        """
        stmt = (
            select(ActivityPubActor)
            .where(ActivityPubActor.user_id == uuid.UUID(str(user_id)))
            .order_by(ActivityPubActor.is_local)  # a remote one first
        )
        with self.database_session() as session:
            return session.execute(stmt).scalars().first()

    def get_activitypub_actor_by_local_username(
        self, username: str
    ) -> ActivityPubActor | None:
        """Get activitypub actor by local username."""
        with self.database_session() as session:
            stmt = (
                select(ActivityPubActor)
                .join(Users, ActivityPubActor.user_id == Users.user_id)
                .where(
                    Users.username == username,
                    ActivityPubActor.is_local.is_(True),
                )
            )
            result = session.execute(stmt).fetchone()
            return result[0] if result else None

    def create_or_update_activitypub_follow(
        self,
        local_actor_uri: str,
        remote_actor_uri: str,
        follow_activity_uri: str | None = None,
        accepted: bool = False,
        direction: str = "incoming",
    ) -> ActivityPubFollow:
        """Create or update activitypub follow.

        ``direction`` is ``"outgoing"`` (the local actor follows the remote
        one) or ``"incoming"`` (the reverse). Note the dedup key below is
        still just the actor pair, not `(pair, direction)` — a mutual follow
        between the same two actors still collides into one row, now at
        least correctly labelled with whichever direction was written last,
        rather than silently indistinguishable. Splitting that fully is a
        separate, larger change (would need the unique constraint itself to
        include direction).
        """
        with self.database_session() as session:
            stmt = select(ActivityPubFollow).where(
                ActivityPubFollow.local_actor_uri == local_actor_uri,
                ActivityPubFollow.remote_actor_uri == remote_actor_uri,
            )
            existing = session.execute(stmt).fetchone()
            follow = existing[0] if existing else None

            if follow is None:
                follow = ActivityPubFollow(
                    local_actor_uri=local_actor_uri,
                    remote_actor_uri=remote_actor_uri,
                    follow_activity_uri=follow_activity_uri,
                    accepted=accepted,
                    direction=direction,
                )
                session.add(follow)
            else:
                follow.accepted = accepted
                follow.direction = direction
                if follow_activity_uri:
                    follow.follow_activity_uri = follow_activity_uri
                session.merge(follow)

            session.commit()
            session.refresh(follow)
            return follow

    def get_activitypub_follow(
        self, local_actor_uri: str, remote_actor_uri: str
    ) -> ActivityPubFollow | None:
        """Fetch a single follow row by actor pair, if one exists."""
        with self.database_session() as session:
            stmt = select(ActivityPubFollow).where(
                ActivityPubFollow.local_actor_uri == local_actor_uri,
                ActivityPubFollow.remote_actor_uri == remote_actor_uri,
            )
            row = session.execute(stmt).fetchone()
            return row[0] if row else None

    def delete_activitypub_follow(
        self, local_actor_uri: str, remote_actor_uri: str
    ) -> bool:
        """Remove a follow row by actor pair (unfollow). Returns whether a row was removed."""
        with self.database_session() as session:
            stmt = delete(ActivityPubFollow).where(
                ActivityPubFollow.local_actor_uri == local_actor_uri,
                ActivityPubFollow.remote_actor_uri == remote_actor_uri,
            )
            result = session.execute(stmt)
            session.commit()
            return (result.rowcount or 0) > 0

    def accept_activitypub_follow(
        self, local_actor_uri: str, remote_actor_uri: str
    ) -> bool:
        """Accept activitypub follow."""
        with self.database_session() as session:
            stmt = (
                update(ActivityPubFollow)
                .values(accepted=True)
                .where(
                    ActivityPubFollow.local_actor_uri == local_actor_uri,
                    ActivityPubFollow.remote_actor_uri == remote_actor_uri,
                )
            )
            result = session.execute(stmt)
            session.commit()
            return (result.rowcount or 0) > 0

    def list_activitypub_followers(
        self, local_actor_uri: str, accepted_only: bool = True
    ) -> list[ActivityPubFollow]:
        """List remote actors following ``local_actor_uri`` (direction='incoming')."""
        with self.database_session() as session:
            stmt = select(ActivityPubFollow).where(
                ActivityPubFollow.local_actor_uri == local_actor_uri,
                ActivityPubFollow.direction == "incoming",
            )
            if accepted_only:
                stmt = stmt.where(ActivityPubFollow.accepted.is_(True))
            result = session.execute(stmt).fetchall()
            return [row[0] for row in result]

    def list_activitypub_following(
        self, local_actor_uri: str, accepted_only: bool = True
    ) -> list[ActivityPubFollow]:
        """List remote actors ``local_actor_uri`` follows (direction='outgoing')."""
        with self.database_session() as session:
            stmt = select(ActivityPubFollow).where(
                ActivityPubFollow.local_actor_uri == local_actor_uri,
                ActivityPubFollow.direction == "outgoing",
            )
            if accepted_only:
                stmt = stmt.where(ActivityPubFollow.accepted.is_(True))
            result = session.execute(stmt).fetchall()
            return [row[0] for row in result]

    def store_activitypub_outbox_activity(
        self,
        activity_uri: str,
        activity_type: str,
        actor_uri: str,
        payload_json: str,
        object_uri: str | None = None,
    ) -> ActivityPubOutboxActivity:
        """Store activitypub outbox activity."""
        with self.database_session() as session:
            existing_stmt = select(ActivityPubOutboxActivity).where(
                ActivityPubOutboxActivity.activity_uri == activity_uri
            )
            existing = session.execute(existing_stmt).fetchone()
            if existing:
                return existing[0]

            activity = ActivityPubOutboxActivity(
                activity_uri=activity_uri,
                activity_type=activity_type,
                actor_uri=actor_uri,
                payload_json=self.seal_payload(payload_json),
                object_uri=object_uri,
            )
            session.add(activity)
            session.commit()
            session.refresh(activity)
            return activity

    def get_outbox_activity(
        self, activity_uri: str
    ) -> ActivityPubOutboxActivity | None:
        stmt = select(ActivityPubOutboxActivity).where(
            ActivityPubOutboxActivity.activity_uri == activity_uri
        )
        with self.database_session() as session:
            return session.execute(stmt).scalars().first()

    def get_outbox_activity_for_object(
        self, object_uri: str, activity_type: str
    ) -> ActivityPubOutboxActivity | None:
        stmt = select(ActivityPubOutboxActivity).where(
            ActivityPubOutboxActivity.object_uri == object_uri,
            ActivityPubOutboxActivity.activity_type == activity_type,
        )
        with self.database_session() as session:
            return session.execute(stmt).scalars().first()

    def get_activitypub_outbox_activities(
        self, actor_uri: str, limit: int = 20, offset: int = 0
    ) -> list[ActivityPubOutboxActivity]:
        """Get activitypub outbox activities."""
        with self.database_session() as session:
            stmt = (
                select(ActivityPubOutboxActivity)
                .where(ActivityPubOutboxActivity.actor_uri == actor_uri)
                .order_by(ActivityPubOutboxActivity.created_at.desc())
                .offset(offset)
                .limit(limit)
            )
            result = session.execute(stmt).fetchall()
            return [row[0] for row in result]

    def count_activitypub_outbox_activities(self, actor_uri: str) -> int:
        """Count an actor's outbox activities, for the OrderedCollection wrapper's totalItems."""
        with self.database_session() as session:
            stmt = select(func.count()).where(
                ActivityPubOutboxActivity.actor_uri == actor_uri
            )
            return int(session.execute(stmt).scalar() or 0)

    def update_user_origin_server(self, user_id: str, origin_server: str) -> None:
        """
        Update a user's origin_server.
        """
        with self.database_session() as session:
            stmt = (
                update(Users)
                .values(origin_server=origin_server)
                .where(Users.user_id == uuid.UUID(str(user_id)))
            )
            session.execute(stmt)
            session.commit()

        self._invalidate_user_cache(user_id)

    def add_joined_server(self, user_id: str, server_id: str) -> list[str]:
        """Append ``server_id`` to the user's joined-servers list.

        Idempotent — calling twice with the same id is a no-op. The
        ``server_id`` value is whatever the federation primitive is
        (since v1.0, the remote instance's ``host:port``). Returns
        the new list so the route can echo it back to the client
        without a second round trip.

        Implementation note: ``joined_servers_ids`` is a JSON list
        column. SQLAlchemy can't atomically append-if-absent on a
        JSON list with a single statement portably, so we read the
        row, mutate the list in Python, and write it back. The risk
        of a lost update under concurrent joins from the same user
        is tiny (a user joining two servers from two devices at once
        is rare), and worst case the second write wins — the user
        re-joins from one device and converges.
        """
        with self.database_session() as session:
            stmt = select(Users).where(Users.user_id == uuid.UUID(str(user_id)))
            row = session.execute(stmt).fetchone()
            if row is None:
                return []
            user = row[0]
            current = list(user.joined_servers_ids or [])
            if server_id not in current:
                current.append(server_id)
                user.joined_servers_ids = current
                session.commit()

        self._invalidate_user_cache(user_id)
        return current

    def remove_joined_server(self, user_id: str, server_id: str) -> list[str]:
        """Drop ``server_id`` from the user's joined-servers list.

        Idempotent. The user's home instance can NOT be removed via
        this path — the route layer enforces that (we don't know
        which entry is the home server at the database layer; the
        caller carries that context).
        """
        with self.database_session() as session:
            stmt = select(Users).where(Users.user_id == uuid.UUID(str(user_id)))
            row = session.execute(stmt).fetchone()
            if row is None:
                return []
            user = row[0]
            current = [
                sid for sid in (user.joined_servers_ids or []) if sid != server_id
            ]
            if current != (user.joined_servers_ids or []):
                user.joined_servers_ids = current
                session.commit()

        self._invalidate_user_cache(user_id)
        return current

    def list_roles(self) -> list[Roles]:
        """Return all instance roles ordered by creation time."""
        with self.database_session() as session:
            stmt = select(Roles).order_by(Roles.created_at.asc(), Roles.role_name.asc())
            return [row[0] for row in session.execute(stmt).fetchall()]

    def get_role(self, role_id: str) -> Roles | None:
        """Return a role by id.

        Cached for ~5 minutes per role_id (same tier as `get_channel_data`).
        `UserManager.get_user_roles` calls this once per role a user holds,
        on every `user_profile()` call — message sends, profile views,
        mention notifications — even though the derived privilege set from
        the same data is already cached. Roles are few and near-static, so
        one entry per role_id serves every user holding that role.
        """
        if not self._is_sqlite():
            from pufferblow.core.cache.memcache import get_cache, role_key

            cache = get_cache(self.config)
            key = role_key(str(role_id))
            cached = cache.get(key)
            if cached is not None:
                # Sentinel `False` => "we tried, the role does not exist".
                return None if cached is False else cached
        else:
            cache = None
            key = None

        with self.database_session() as session:
            stmt = select(Roles).where(Roles.role_id == role_id)
            row = session.execute(stmt).fetchone()
            role = row[0] if row else None
            if role is not None:
                session.expunge(role)

        if cache is not None and key is not None:
            from pufferblow.core.cache.memcache import jittered_ttl

            cache.set(key, role if role is not None else False, ttl=jittered_ttl(300))

        return role

    def role_exists(self, role_id: str) -> bool:
        """Return whether a role exists."""
        return self.get_role(role_id=role_id) is not None

    def list_privileges(self) -> list[Privileges]:
        """Return all known privileges ordered by category then name."""
        with self.database_session() as session:
            stmt = select(Privileges).order_by(
                Privileges.category.asc(), Privileges.privilege_name.asc()
            )
            return [row[0] for row in session.execute(stmt).fetchall()]

    def get_privilege_ids(self) -> set[str]:
        """Return the set of valid privilege ids."""
        with self.database_session() as session:
            stmt = select(Privileges.privilege_id)
            return {row[0] for row in session.execute(stmt).fetchall()}

    def create_role(
        self,
        role_id: str,
        role_name: str,
        privileges_ids: list[str],
        badge: dict | None = None,
    ) -> Roles:
        """Create a custom role, with a badge when one is given."""
        role = Roles(
            role_id=role_id,
            role_name=role_name,
            privileges_ids=sorted(set(privileges_ids)),
            badge=badge,
        )
        with self.database_session() as session:
            session.add(role)
            session.commit()
            session.refresh(role)
            return role

    def count_badged_roles(self) -> int:
        """How many roles carry a badge of their own."""
        with self.database_session() as session:
            return sum(
                1 for row in session.execute(select(Roles)).fetchall() if row[0].badge
            )

    def update_role(
        self,
        role_id: str,
        *,
        role_name: str,
        privileges_ids: list[str],
        badge: dict | None = None,
        clear_badge: bool = False,
    ) -> Roles | None:
        """Update an existing role.

        Note: this mutates the privilege set that every user holding
        the role inherits, so the cached `pb:user_privs:{user_id}`
        values for those users become stale. We deliberately do NOT
        enumerate those users to invalidate explicitly — that would
        require a full users scan against the very table the cache
        exists to protect — and instead rely on the 60s TTL on the
        privilege cache to absorb the staleness. Role edits are an
        operator action; ~1 minute of inertia on the role change is
        acceptable.
        """
        current_timestamp = datetime.datetime.now(datetime.UTC)
        with self.database_session() as session:
            stmt = select(Roles).where(Roles.role_id == role_id)
            row = session.execute(stmt).fetchone()
            if row is None:
                return None
            role = row[0]
            role.role_name = role_name
            role.privileges_ids = sorted(set(privileges_ids))
            if clear_badge:
                role.badge = None
            elif badge is not None:
                role.badge = badge
            role.updated_at = current_timestamp
            session.add(role)
            session.commit()
            session.refresh(role)
            self._invalidate_role_cache(role_id)
            return role

    def delete_role(self, role_id: str) -> bool:
        """Delete a custom role and take it off everyone who holds it.

        Someone left with no role gets the default one. Both happen in one transaction.
        """
        holders: list[str] = []
        with self.database_session() as session:
            result = session.execute(delete(Roles).where(Roles.role_id == role_id))
            deleted = bool(result.rowcount)
            if deleted:
                for (user,) in session.execute(select(Users)).all():
                    held = list(user.roles_ids or [])
                    if role_id in held:
                        user.roles_ids = [r for r in held if r != role_id] or [
                            DEFAULT_ROLE_ID
                        ]
                        holders.append(str(user.user_id))
            session.commit()
        if deleted:
            self._invalidate_role_cache(role_id)
            for user_id in holders:
                self._invalidate_user_cache(user_id)
                self._invalidate_user_privileges_cache(user_id)
        return deleted

    def count_users_for_role(self, role_id: str) -> int:
        """Count how many users currently have a role assigned."""
        with self.database_session() as session:
            stmt = select(func.count()).select_from(Users).where(holds_role(role_id))
            return int(session.execute(stmt).scalar() or 0)

    def update_user_roles(self, user_id: str, role_ids: list[str]) -> Users | None:
        """Replace a user's assigned roles."""
        normalized_role_ids = sorted(set(role_ids or [DEFAULT_ROLE_ID]))
        current_timestamp = datetime.datetime.now(datetime.UTC)
        with self.database_session() as session:
            stmt = select(Users).where(Users.user_id == uuid.UUID(str(user_id)))
            row = session.execute(stmt).fetchone()
            if row is None:
                return None
            user = row[0]
            user.roles_ids = normalized_role_ids
            user.updated_at = current_timestamp
            session.add(user)
            session.commit()
            session.refresh(user)
            session.expunge(user)

        # Drop the user row cache so subsequent reads see the new
        # roles_ids list, and drop the resolved privilege set so the
        # next privilege check recomputes against the new roles.
        self._invalidate_user_cache(user_id)
        self._invalidate_user_privileges_cache(user_id)
        return user

    def fetch_channels(self, user_id: str) -> list[tuple[Channels]]:
        """
        Fetch a list of all the available channels, which
        depends on the user. If he is not the server owner
        or an admin then the private channels won't be returned

        Args:
            `user_id` (str): The user's `user_id`.

        Returns:
            list[tuple[Channels]]: `Channels` table objects.
        """
        channels_metadata = None

        with self.database_session() as session:
            stmt = select(Channels)

            channels_metadata = session.execute(stmt).fetchall()

        return channels_metadata

    def get_channels_names(self) -> list[str]:
        """
        Fetch a list of `channel_name`s from
        the `channels` table in the database

        Args:
            `None`.

        Returns:
            list[str]: A list of `channel_name`s.
        """
        channels_names = None

        with self.database_session() as session:
            stmt = select(Channels.channel_name)

            channels_names = session.execute(stmt).fetchall()

        return [channel_name[0] for channel_name in channels_names]

    def create_new_channel(self, user_id: str, channel: Channels) -> None:
        """
        Create a new `channel` in the server

        Args:
            `user_id` (str): The user's `user_id` (The server owner have the right to create channels).
            `channel` (Channels): A `Channels` object.

        Returns:
            `None`.
        """
        # A channel made without a category goes into the default one for its type ("Text Channels", "Voice
        # Channels" unless an admin renamed or removed them), so it can be grouped and collapsed with the rest.
        if not getattr(channel, "category_id", None):
            channel.category_id = self.default_category_id(
                getattr(channel, "channel_type", None)
            )
        with self.database_session() as session:
            session.add(channel)

            session.commit()

        # Drop any cached negative entry from a previous existence
        # check against this channel_id so the next read sees the new
        # row instead of the stale "does not exist" sentinel.
        self._invalidate_channel_cache(channel.channel_id)

        logger.info(
            info.INFO_NEW_CHANNEL_CREATED(
                user_id=user_id,
                channel_id=channel.channel_id,
                channel_name=channel.channel_name,
            )
        )

    def get_channel_data(self, channel_id: str) -> Channels | None:
        """
        Fetch the metadata of a `channel` from
        the `channels` table in the database

        Cached for ~5 minutes per channel_id. Every send_message,
        load_messages, reaction add/remove, and permission check
        funnels through this method 1-2 times; caching it removes a
        Postgres roundtrip from every message-shaped request. The
        cached row is detached from its session so it can be re-used
        across sessions without `DetachedInstanceError`.

        Args:
            `channel_id` (str): The channel's `channel_id`.

        Returns:
            Channels: A `Channels` table object.
            None: If the channel doesn't exists.
        """
        if not self._is_sqlite():
            from pufferblow.core.cache.memcache import channel_key, get_cache

            cache = get_cache(self.config)
            key = channel_key(str(channel_id))
            cached = cache.get(key)
            if cached is not None:
                # Sentinel `False` => "we tried, the channel does not
                # exist". Cache the negative so repeated probes for a
                # missing channel don't hammer Postgres.
                return None if cached is False else cached
        else:
            cache = None
            key = None

        channel_metadata = None
        with self.database_session() as session:
            stmt = select(Channels).where(Channels.channel_id == channel_id)
            row = session.execute(stmt).fetchone()
            if row is not None:
                channel_metadata = row[0]
                session.expunge(channel_metadata)

        if cache is not None and key is not None:
            from pufferblow.core.cache.memcache import jittered_ttl

            cache.set(
                key,
                channel_metadata if channel_metadata is not None else False,
                ttl=jittered_ttl(300),
            )

        return channel_metadata

    def get_first_public_channel(self) -> Channels | None:
        """Get first public channel."""
        with self.database_session() as session:
            stmt = (
                select(Channels)
                .where(Channels.is_private.is_(False))
                .order_by(Channels.created_at.asc())
                .limit(1)
            )
            result = session.execute(stmt).fetchone()
            return result[0] if result else None

    def delete_channel(self, channel_id: str) -> None:
        """
        Delete a `channel` from the `channels` table
        in the database

        Args:
            `channel_id` (str): The channel's `channel_id`.

        Returns:
            `None`.
        """
        with self.database_session() as session:
            stmt = delete(Channels).where(Channels.channel_id == channel_id)

            session.execute(stmt)

            session.commit()

        self._invalidate_channel_cache(channel_id)

    def update_channel_metadata(
        self,
        channel_id: str,
        channel_name: str | None = None,
        is_private: bool | None = None,
        topic: str | None = None,
        category_id: str | None = None,
        position: int | None = None,
        slow_mode_seconds: int | None = None,
        user_limit: int | None = None,
        audio_quality: str | None = None,
    ) -> Channels | None:
        """
        Update mutable metadata on a channel.

        ``None`` leaves a field alone; for ``topic``, ``category_id`` and ``audio_quality`` an empty
        string clears it. Which of the type's rules apply is checked upstream (``channel_rules``);
        ``channel_type`` is NOT writable through this path because
        flipping text<->voice would orphan messages or participant
        records depending on direction. Switching medium is treated
        as a delete-and-recreate operation upstream.

        Returns the updated row, or None if the channel doesn't exist.
        """
        with self.database_session() as session:
            row = session.execute(
                select(Channels).where(Channels.channel_id == channel_id)
            ).fetchone()
            if row is None:
                return None
            channel = row[0]
            if channel_name is not None:
                channel.channel_name = channel_name
            if is_private is not None:
                channel.is_private = bool(is_private)
            if topic is not None:
                channel.topic = topic or None
            if category_id is not None:
                channel.category_id = category_id or None
            if position is not None:
                channel.position = int(position)
            if slow_mode_seconds is not None:
                channel.slow_mode_seconds = int(slow_mode_seconds)
            if user_limit is not None:
                channel.user_limit = int(user_limit)
            if audio_quality is not None:
                channel.audio_quality = audio_quality or None
            session.add(channel)
            session.commit()
            session.refresh(channel)
            session.expunge(channel)
        self._invalidate_channel_cache(channel_id)
        return channel

    def add_user_to_channel(self, to_add_user_id: str, channel_id: str) -> None:
        """
        Add a `user` to a private channel

        Args:
            `to_add_user_id` (str): The user's `user_id`.
            `channel_id` (str): The channel's `channel_id`.

        Returns:
            `None`.
        """
        database_uri = str(self.database_engine.url)
        with self.database_session() as session:
            if database_uri.startswith("sqlite://"):
                stmt = select(Channels).where(Channels.channel_id == channel_id)
                row = session.execute(stmt).fetchone()
                if row is None:
                    return
                channel = row[0]
                allowed_users = list(channel.allowed_users or [])
                if to_add_user_id not in allowed_users:
                    allowed_users.append(to_add_user_id)
                channel.allowed_users = allowed_users
                session.add(channel)
            else:
                session.execute(
                    self._add_channel_member_statement(channel_id, to_add_user_id)
                )

            session.commit()

        # Membership is part of the cached channel row — invalidate
        # so the next privilege check sees the new allowed_users list.
        self._invalidate_channel_cache(channel_id)

    # The user id is a bound parameter: it used to be pasted into the SQL text, which let whoever
    # could manage channel members inject SQL through `to_remove_user_id`.
    @staticmethod
    def _add_channel_member_statement(channel_id: str, user_id: str):
        """PostgreSQL: append ``user_id`` to the channel's ``allowed_users`` array."""
        return (
            update(Channels)
            .values(allowed_users=func.array_append(Channels.allowed_users, user_id))
            .where(Channels.channel_id == channel_id)
        )

    @staticmethod
    def _remove_channel_member_statement(channel_id: str, user_id: str):
        """PostgreSQL: drop every ``user_id`` from the channel's ``allowed_users`` array."""
        return (
            update(Channels)
            .values(allowed_users=func.array_remove(Channels.allowed_users, user_id))
            .where(Channels.channel_id == channel_id)
        )

    def remove_user_from_channel(self, to_remove_user_id: str, channel_id: str) -> None:
        """
        Remove a `user` from a private channel

        Args:
            `to_remove_user_id` (str): The user's `user_id`.
            `channel_id` (str): The channel's `channel_id`.

        Returns:
            `None`.
        """
        database_uri = str(self.database_engine.url)
        with self.database_session() as session:
            if database_uri.startswith("sqlite://"):
                stmt = select(Channels).where(Channels.channel_id == channel_id)
                row = session.execute(stmt).fetchone()
                if row is None:
                    return
                channel = row[0]
                channel.allowed_users = [
                    user_id
                    for user_id in (channel.allowed_users or [])
                    if user_id != to_remove_user_id
                ]
                session.add(channel)
            else:
                session.execute(
                    self._remove_channel_member_statement(channel_id, to_remove_user_id)
                )

            session.commit()

        self._invalidate_channel_cache(channel_id)

    # ── History pagination (cursor-based) ─────────────────────────────
    #
    # Cap on how far back the legacy `page` parameter can reach via
    # offset semantics. Past this depth we refuse to compute, because
    # `OFFSET N` is O(N) and a "page 10000" request on a huge channel
    # would be a Postgres-killer. Clients hitting this should switch
    # to cursor-based pagination via `fetch_channel_messages_keyset`.
    MAX_OFFSET_PAGINATION_ROWS = 2000

    # Hard cap on a single WS reconnect-burst response. The previous
    # `fetch_unviewed_channel_messages` had no LIMIT at all, so a
    # client offline for a week would receive every message since.
    MAX_UNVIEWED_BURST = 200

    # Lookback floor for the WS reconnect-burst. Clients that have been
    # offline longer than this should call the cursor-based history
    # endpoint to scroll older context — the realtime channel only
    # carries the recent tail.
    UNVIEWED_BURST_MAX_AGE = datetime.timedelta(days=7)

    @staticmethod
    def _decode_message_cursor(
        cursor: str | None,
    ) -> tuple[datetime.datetime, str] | None:
        """Parse an opaque cursor produced by `fetch_channel_messages_keyset`.

        Cursor shape: ``"<sent_at_iso>|<message_id>"``. Returns None for
        a missing or malformed cursor — the caller treats that as "start
        from the most recent message."
        """
        if not cursor:
            return None
        try:
            sent_at_iso, message_id = cursor.split("|", 1)
            sent_at = datetime.datetime.fromisoformat(sent_at_iso)
            return sent_at, message_id
        except (ValueError, AttributeError):
            return None

    @staticmethod
    def _encode_message_cursor(message: Messages) -> str:
        """Build the cursor a client should send back to fetch the next page."""
        return f"{message.sent_at.isoformat()}|{message.message_id}"

    def fetch_channel_messages_keyset(
        self,
        channel_id: str,
        limit: int,
        before_cursor: str | None = None,
    ) -> tuple[list[tuple[Messages, Users | None]], str | None]:
        """Cursor-based history fetch — newest-first.

        Uses the `(channel_id, sent_at, message_id)` composite index to
        keyset-paginate without ever computing an `OFFSET N`. Returns
        `(rows, next_cursor)`: pass `next_cursor` back as `before_cursor`
        to walk further into the past. `next_cursor` is `None` when the
        fetched page is the last one.

        The query is `WHERE channel_id = ? AND (sent_at, message_id) <
        (?, ?)` so it remains O(log N + limit) at every channel size —
        the index gives Postgres a direct seek to the cursor and a
        sequential scan of `limit` rows behind it. Critically does NOT
        load `Channels.messages_ids` (the unbounded array that was the
        previous bottleneck).
        """
        capped_limit = max(1, min(int(limit), 200))
        decoded = self._decode_message_cursor(before_cursor)

        with self.database_session() as session:
            query = (
                session.query(Messages, Users)
                .join(Users, Messages.sender_id == Users.user_id, isouter=True)
                .filter(Messages.channel_id == channel_id)
            )
            if decoded is not None:
                cursor_sent_at, cursor_message_id = decoded
                # Tuple-comparison form of "strictly older than the cursor"
                # — relies on the composite index's ordering. The OR'd
                # tiebreaker on message_id keeps the walk deterministic
                # when two messages share a timestamp (high-frequency
                # bursts inside a single millisecond).
                query = query.filter(
                    or_(
                        Messages.sent_at < cursor_sent_at,
                        and_(
                            Messages.sent_at == cursor_sent_at,
                            Messages.message_id < cursor_message_id,
                        ),
                    )
                )
            rows = (
                query.order_by(Messages.sent_at.desc(), Messages.message_id.desc())
                .limit(capped_limit + 1)
                .all()
            )

        has_more = len(rows) > capped_limit
        rows = rows[:capped_limit]
        next_cursor = (
            self._encode_message_cursor(rows[-1][0]) if has_more and rows else None
        )
        return rows, next_cursor

    def fetch_channel_messages(
        self, channel_id: str, messages_per_page: int, page: int
    ) -> list[tuple[Messages, Users | None]]:
        """Backwards-compatible offset-style page fetch.

        Translates `(page, messages_per_page)` into a keyset walk so we
        get the same correctness + speed properties as the cursor API
        even for the legacy clients that haven't migrated. Capped at
        `MAX_OFFSET_PAGINATION_ROWS` total rows reachable via this path
        — a deeper request raises so the client switches to the cursor
        API rather than asking Postgres to OFFSET-skip a million rows.

        Returns oldest-first within the page (matching the previous
        contract) — internally we walk newest-first via keyset and
        reverse for the caller.
        """
        per_page = max(1, int(messages_per_page))
        page_index = max(1, int(page))
        rows_to_skip = (page_index - 1) * per_page

        if rows_to_skip + per_page > self.MAX_OFFSET_PAGINATION_ROWS:
            raise ValueError(
                "Offset pagination depth exceeds "
                f"{self.MAX_OFFSET_PAGINATION_ROWS}; use cursor-based "
                "fetch_channel_messages_keyset for deeper history."
            )

        # Walk the cursor API forward `rows_to_skip` rows, then take the
        # next `per_page`. Costs one query per page boundary instead of
        # an O(N) OFFSET — but is still bounded by MAX_OFFSET_PAGINATION_ROWS
        # so even the "worst" case is a handful of small keyset scans.
        cursor: str | None = None
        if rows_to_skip > 0:
            skipped_rows, _ = self.fetch_channel_messages_keyset(
                channel_id=channel_id,
                limit=rows_to_skip,
                before_cursor=None,
            )
            if len(skipped_rows) < rows_to_skip:
                # Page is past the end of the channel — empty result.
                return []
            cursor = self._encode_message_cursor(skipped_rows[-1][0])

        rows, _ = self.fetch_channel_messages_keyset(
            channel_id=channel_id,
            limit=per_page,
            before_cursor=cursor,
        )
        # Caller expects oldest-first within the page.
        rows.reverse()
        return rows

    def fetch_unviewed_channel_messages(
        self,
        channel_id: str,
        viewed_messages_ids: list[str],
        limit: int | None = None,
    ) -> list[tuple[Messages, Users | None]]:
        """Reconnect-burst fetch — bounded by recency AND count.

        Returns the most recent messages in this channel that the user
        hasn't already seen, with two hard ceilings:

          * `MAX_UNVIEWED_BURST` rows (default 200) — even a
            week-offline reconnect won't drown the websocket.
          * `UNVIEWED_BURST_MAX_AGE` floor (default 7 days) — anything
            older has rolled out of the realtime channel; the client
            should hit the cursor-based history endpoint for it.

        The previous implementation had NEITHER cap and used `NOT IN`
        against the entire client-supplied read-history list, which on
        a busy channel returned tens of thousands of rows per connect.
        """
        capped_limit = min(
            int(limit or self.MAX_UNVIEWED_BURST), self.MAX_UNVIEWED_BURST
        )
        floor = datetime.datetime.now(datetime.UTC) - self.UNVIEWED_BURST_MAX_AGE

        with self.database_session() as session:
            query = (
                session.query(Messages, Users)
                .join(Users, Messages.sender_id == Users.user_id, isouter=True)
                .filter(Messages.channel_id == channel_id)
                .filter(Messages.sent_at >= floor)
            )

            if viewed_messages_ids:
                # Bound the `NOT IN` set too — a runaway client read-history
                # could otherwise turn this into a per-request megabyte
                # of param-bind. We only need to compare against the
                # client's recent reads to know "is this in the last
                # 200 they've seen?" — older read-history rows are
                # already older than `floor` and excluded by recency.
                query = query.filter(
                    Messages.message_id.not_in(viewed_messages_ids[-2000:])
                )

            # Walk newest-first so a tight burst gets the newest activity
            # immediately; the WS client renders bottom-up either way.
            rows = (
                query.order_by(Messages.sent_at.desc(), Messages.message_id.desc())
                .limit(capped_limit)
                .all()
            )

        return rows

    def fetch_unviewed_messages_across_channels(
        self,
        channel_ids: list[str],
        viewed_messages_ids: list[str],
        limit: int | None = None,
    ) -> list[tuple[Messages, Users | None]]:
        """One-query bulk variant of `fetch_unviewed_channel_messages`.

        The previous WebSocket poll loop called the per-channel method
        once for every accessible channel — N round-trips to Postgres
        per tick per user. At 100K connected users with an average of 5
        accessible channels and a 2-second poll cadence, that's 250k
        SELECT/sec on `messages` for the "nothing changed" common
        case.

        This single-query equivalent does it in ONE round-trip per
        tick by replacing `WHERE channel_id = ?` with `WHERE
        channel_id IN (...)`. The composite `(channel_id, sent_at,
        message_id)` index added by `_apply_messages_scaleout_migration`
        still serves this query — Postgres uses it for each channel_id
        in the `IN` list via a bitmap index scan and unions the
        results, which is dramatically cheaper than N separate queries
        with N separate parse/plan cycles. Result is capped, recency-
        floored, and ordered identically to the per-channel variant.

        Args:
            channel_ids: Channels the user can access. Empty list →
                empty result (the caller should not bother calling
                this with no channels).
            viewed_messages_ids: Already-seen ids to filter out.
                Capped at the last 2000 entries internally for the
                same parameter-bind reason described in
                `fetch_unviewed_channel_messages`.
            limit: Hard upper bound on rows returned across ALL
                channels. Defaults to `MAX_UNVIEWED_BURST`.

        Returns:
            list[tuple[Messages, Users | None]] — newest-first.
        """
        if not channel_ids:
            return []

        capped_limit = min(
            int(limit or self.MAX_UNVIEWED_BURST), self.MAX_UNVIEWED_BURST
        )
        floor = datetime.datetime.now(datetime.UTC) - self.UNVIEWED_BURST_MAX_AGE

        with self.database_session() as session:
            query = (
                session.query(Messages, Users)
                .join(Users, Messages.sender_id == Users.user_id, isouter=True)
                .filter(Messages.channel_id.in_(channel_ids))
                .filter(Messages.sent_at >= floor)
            )

            if viewed_messages_ids:
                query = query.filter(
                    Messages.message_id.not_in(viewed_messages_ids[-2000:])
                )

            rows = (
                query.order_by(Messages.sent_at.desc(), Messages.message_id.desc())
                .limit(capped_limit)
                .all()
            )

        return rows

    def fetch_channel_messages_for_search(
        self,
        channel_id: str,
        scan_limit: int,
        *,
        conversation: bool = False,
        sender_id: str | None = None,
        sent_before=None,
        sent_after=None,
    ) -> list[tuple[Messages, Users | None]]:
        """Legacy decrypt-and-scan search backend — SQLite-only.

        On Postgres the search path now uses `search_channel_messages_ranked`
        (tsvector + GIN). This method is retained only as the SQLite
        test-harness fallback — it pulls up to `scan_limit` most-recent
        rows by `(channel_id, sent_at DESC)` and lets the caller
        substring-match in Python after decryption.
        """
        capped = max(1, int(scan_limit))
        # For a DM, `channel_id` is the conversation's id.
        scope = Messages.conversation_id if conversation else Messages.channel_id
        with self.database_session() as session:
            rows = (
                session.query(Messages, Users)
                .join(Users, Messages.sender_id == Users.user_id, isouter=True)
                .filter(scope == channel_id)
            )
            # What the row itself can answer narrows the read, so a filtered search spends its window on matches.
            if sender_id:
                rows = rows.filter(Messages.sender_id == sender_id)
            if sent_before is not None:
                rows = rows.filter(Messages.sent_at < sent_before)
            if sent_after is not None:
                rows = rows.filter(Messages.sent_at >= sent_after)
            rows = (
                rows.order_by(Messages.sent_at.desc(), Messages.message_id.desc())
                .limit(capped)
                .all()
            )
        return rows

    def search_channel_messages_ranked(
        self,
        channel_id: str,
        query_text: str,
        limit: int,
        *,
        conversation: bool = False,
    ) -> list[tuple[Messages, Users | None, float]]:
        """Ranked full-text search over a channel's plaintext index.

        Uses Postgres' built-in `plainto_tsquery` for query parsing
        (handles punctuation, whitespace, boolean fall-back) and
        `ts_rank_cd` for relevance scoring. The GIN index on
        `search_tokens` makes this O(matches) regardless of how many
        non-matching rows the channel holds — the same query against
        a 10M-message channel and a 1K-message channel costs roughly
        the same wall-clock time.

        Skipped on SQLite (no tsvector / GIN) — the caller falls
        through to the legacy decrypt-and-scan code path in that case.

        Returns tuples of `(message_row, user_row, rank_score)`,
        ordered by rank descending then sent_at descending so recent
        matches outrank older ones at the same rank.
        """
        if self._is_sqlite():
            return []

        capped_limit = max(1, min(int(limit), 100))
        normalized = (query_text or "").strip()
        if not normalized:
            return []

        # A fixed choice of two column names, never user input.
        scope_column = "conversation_id" if conversation else "channel_id"
        with self.database_session() as session:
            sql = text(f"""
                SELECT
                    m.message_id,
                    ts_rank_cd(m.search_tokens, plainto_tsquery('simple', :q)) AS rank_score
                FROM messages m
                WHERE m.{scope_column} = :channel_id
                  AND m.search_tokens IS NOT NULL
                  AND m.search_tokens @@ plainto_tsquery('simple', :q)
                ORDER BY rank_score DESC, m.sent_at DESC, m.message_id DESC
                LIMIT :limit
                """)
            ranked_rows = session.execute(
                sql,
                {"q": normalized, "channel_id": channel_id, "limit": capped_limit},
            ).fetchall()
            if not ranked_rows:
                return []

            message_ids = [row[0] for row in ranked_rows]
            rank_by_id = {row[0]: float(row[1] or 0.0) for row in ranked_rows}

            # Hydrate to (Messages, Users) tuples in a second query so
            # the ranked SQL above stays tight on the GIN index. The
            # `in_` against ~20 message ids is cheap (PK lookup).
            hydrated = (
                session.query(Messages, Users)
                .join(Users, Messages.sender_id == Users.user_id, isouter=True)
                .filter(Messages.message_id.in_(message_ids))
                .all()
            )

        # Re-attach the rank score and re-order to match the original
        # rank result (the IN-list query doesn't preserve ordering).
        annotated = [
            (message, user, rank_by_id.get(message.message_id, 0.0))
            for message, user in hydrated
        ]
        annotated.sort(
            key=lambda item: (
                -item[2],
                -item[0].sent_at.timestamp() if item[0].sent_at else 0.0,
                item[0].message_id,
            )
        )
        return annotated

    def list_user_dm_conversation_candidates(self, user_id: str) -> list[dict]:
        """List candidate DM conversations involving the viewer.

        Returns a list of dicts ordered by ``last_message_at`` desc:

            {
              "conversation_id": str,
              "last_message_id": str,
              "last_message_at": datetime,
              "last_sender_id": uuid,
            }

        The candidates are "conversations the viewer plausibly
        participates in" — practically that means every DM
        conversation_id where the viewer has either sent OR received
        a message. The MANAGER layer must then verify by checking
        that ``sha256(sorted([viewer_actor, peer_actor]))`` equals
        the conversation_id (because hash collisions / stale rows
        could otherwise leak unrelated conversations). This
        primitive returns the universe; the manager filters.

        We collapse to one row per ``conversation_id`` (the most
        recent message). The hydration step pulls the message
        body separately so we can decrypt it.
        """
        from sqlalchemy import desc, func, select

        with self.database_session() as session:
            # First pass: distinct conversation_ids the viewer has
            # SENT into. Cheap — narrow filter, indexed.
            sent_conv_subq = (
                select(Messages.conversation_id)
                .where(
                    Messages.sender_id == user_id,
                    Messages.conversation_id.isnot(None),
                )
                .distinct()
            )
            sent_conv_ids = {row[0] for row in session.execute(sent_conv_subq).all()}

            # Second pass: distinct conversation_ids where the viewer
            # has received (sender != viewer). The manager verifies
            # which of these actually involve the viewer's actor.
            received_conv_subq = (
                select(Messages.conversation_id)
                .where(
                    Messages.sender_id != user_id,
                    Messages.conversation_id.isnot(None),
                )
                .distinct()
            )
            received_conv_ids = {
                row[0] for row in session.execute(received_conv_subq).all()
            }

            # Union — every conversation_id worth considering.
            candidate_ids = sent_conv_ids | received_conv_ids
            if not candidate_ids:
                return []

            # Fetch the most recent message per conversation in one
            # window-function pass. We use a subquery to compute the
            # row_number and filter to rn=1.
            ranked = (
                select(
                    Messages.conversation_id,
                    Messages.message_id,
                    Messages.sender_id,
                    Messages.sent_at,
                    func.row_number()
                    .over(
                        partition_by=Messages.conversation_id,
                        order_by=desc(Messages.sent_at),
                    )
                    .label("rn"),
                )
                .where(Messages.conversation_id.in_(candidate_ids))
                .subquery()
            )

            last_messages = session.execute(
                select(
                    ranked.c.conversation_id,
                    ranked.c.message_id,
                    ranked.c.sender_id,
                    ranked.c.sent_at,
                )
                .where(ranked.c.rn == 1)
                .order_by(desc(ranked.c.sent_at))
            ).all()

            return [
                {
                    "conversation_id": row[0],
                    "last_message_id": row[1],
                    "last_sender_id": row[2],
                    "last_message_at": row[3],
                }
                for row in last_messages
            ]

    def is_dm_member(self, conversation_id: str, user_id: str) -> bool:
        """Whether ``user_id`` takes part in a DM conversation: recorded as a member, or has written in it."""
        from pufferblow.database.mixins.dm_members_mixin import DmConversationMembers

        with self.database_session() as session:
            member = session.execute(
                select(DmConversationMembers.user_id).where(
                    DmConversationMembers.conversation_id == conversation_id,
                    DmConversationMembers.user_id == str(user_id),
                )
            ).first()
            if member:
                return True
            sent = session.execute(
                select(Messages.message_id)
                .where(
                    Messages.conversation_id == conversation_id,
                    Messages.sender_id == str(user_id),
                )
                .limit(1)
            ).first()
            return sent is not None

    def get_conversation_other_sender(
        self, conversation_id: str, viewer_user_id: str
    ) -> str | None:
        """Find the OTHER participant in a DM conversation.

        DMs are 1:1. The "other" participant is the first sender_id
        in the conversation that isn't the viewer. Returns None for
        viewer-only conversations (shouldn't happen for real DMs;
        defensive against junk rows).
        """
        with self.database_session() as session:
            stmt = (
                select(Messages.sender_id)
                .where(
                    Messages.conversation_id == conversation_id,
                    Messages.sender_id != viewer_user_id,
                )
                .limit(1)
            )
            row = session.execute(stmt).first()
            return str(row[0]) if row else None

    def get_message_by_id(self, message_id: str) -> Messages | None:
        """Fetch a single message row by primary key."""
        with self.database_session() as session:
            stmt = select(Messages).where(Messages.message_id == message_id)
            row = session.execute(stmt).first()
            return row[0] if row else None

    def get_messages_by_remote_object_uri(
        self, remote_object_uri: str
    ) -> list[Messages]:
        """Every copy of a remote object: one for each of our conversations it was delivered to."""
        stmt = select(Messages).where(Messages.remote_object_uri == remote_object_uri)
        with self.database_session() as session:
            return list(session.execute(stmt).scalars().all())

    def get_message_by_remote_object_uri(
        self, remote_object_uri: str
    ) -> Messages | None:
        """Resolve a remote ActivityPub object id back to the local message row.

        Only ever matches inbound (remote-authored) messages — `_handle_create`
        is the only writer of `remote_object_uri`. Used by `_handle_update`/
        `_handle_delete`/`_handle_like` to find what a remote Update/Delete/
        Like activity is actually targeting.
        """
        if not remote_object_uri:
            return None
        with self.database_session() as session:
            stmt = select(Messages).where(
                Messages.remote_object_uri == remote_object_uri
            )
            row = session.execute(stmt).first()
            return row[0] if row else None

    def fetch_conversation_messages(
        self, conversation_id: str, messages_per_page: int, page: int
    ) -> list[tuple[Messages, Users | None]]:
        """
        Fetch one page of direct messages for a conversation_id.

        Page 1 is the newest ``messages_per_page`` messages, page 2 the ones before
        them, and so on (like channel history); each page is returned oldest first
        so it can be shown as-is.
        """
        start_index = (page * messages_per_page) - messages_per_page

        with self.database_session() as session:
            response = (
                session.query(Messages, Users)
                .join(Users, Messages.sender_id == Users.user_id, isouter=True)
                .filter(Messages.conversation_id == conversation_id)
                .order_by(Messages.sent_at.desc(), Messages.message_id.desc())
                .offset(start_index)
                .limit(messages_per_page)
                .all()
            )

        return list(reversed(response))

    # --- Message reactions -----------------------------------------------

    def add_message_reaction(
        self, message_id: str, user_id: str, emoji: str, *, as_bot: bool = False
    ) -> bool:
        """Insert a reaction row. Returns True when newly added, False when the
        row already existed (idempotent toggle on). ``user_id`` is a bot principal's id
        when ``as_bot`` (bots keep their reactions in their own table)."""
        if as_bot:
            with self.database_session() as session:
                if (
                    session.query(BotMessageReactions)
                    .filter(
                        BotMessageReactions.message_id == message_id,
                        BotMessageReactions.bot_id == user_id,
                        BotMessageReactions.emoji == emoji,
                    )
                    .first()
                    is not None
                ):
                    return False
                session.add(
                    BotMessageReactions(
                        message_id=message_id, bot_id=user_id, emoji=emoji
                    )
                )
                session.commit()
            return True
        with self.database_session() as session:
            existing = (
                session.query(MessageReactions)
                .filter(
                    MessageReactions.message_id == message_id,
                    MessageReactions.user_id == user_id,
                    MessageReactions.emoji == emoji,
                )
                .first()
            )
            if existing is not None:
                return False
            session.add(
                MessageReactions(
                    message_id=message_id,
                    user_id=user_id,
                    emoji=emoji,
                )
            )
            session.commit()
        return True

    def remove_message_reaction(
        self, message_id: str, user_id: str, emoji: str, *, as_bot: bool = False
    ) -> bool:
        """Delete a reaction row. Returns True when a row was removed, False
        when no such reaction existed (idempotent toggle off)."""
        if as_bot:
            with self.database_session() as session:
                deleted = (
                    session.query(BotMessageReactions)
                    .filter(
                        BotMessageReactions.message_id == message_id,
                        BotMessageReactions.bot_id == user_id,
                        BotMessageReactions.emoji == emoji,
                    )
                    .delete(synchronize_session=False)
                )
                session.commit()
            return bool(deleted)
        with self.database_session() as session:
            deleted = (
                session.query(MessageReactions)
                .filter(
                    MessageReactions.message_id == message_id,
                    MessageReactions.user_id == user_id,
                    MessageReactions.emoji == emoji,
                )
                .delete(synchronize_session=False)
            )
            session.commit()
        return bool(deleted)

    def get_reactions_for_messages(
        self, message_ids: list[str]
    ) -> dict[str, list[MessageReactions]]:
        """Return reactions grouped by ``message_id`` for the given ids.

        Empty input returns an empty dict. Missing ids are simply absent from
        the result rather than mapped to empty lists, so callers should
        default-handle.
        """
        if not message_ids:
            return {}

        grouped: dict[str, list[MessageReactions]] = {}
        with self.database_session() as session:
            rows = (
                session.query(MessageReactions)
                .filter(MessageReactions.message_id.in_(message_ids))
                .all()
            )
            for row in rows:
                grouped.setdefault(row.message_id, []).append(row)

            # Bots' reactions look the same to a reader: the reactor id is the bot principal's id.
            bot_rows = (
                session.query(BotMessageReactions)
                .filter(BotMessageReactions.message_id.in_(message_ids))
                .all()
            )
            for row in bot_rows:
                grouped.setdefault(row.message_id, []).append(
                    SimpleNamespace(
                        message_id=row.message_id,
                        user_id=row.bot_id,
                        emoji=row.emoji,
                        created_at=row.created_at,
                    )
                )
        return grouped

    # --- Notifications ---------------------------------------------------

    def create_notification(self, notification: Notifications) -> None:
        """Insert a single notification row."""
        with self.database_session() as session:
            session.add(notification)
            session.commit()

    def create_notifications_bulk(self, notifications: list[Notifications]) -> None:
        """Insert many notifications in one session."""
        if not notifications:
            return
        with self.database_session() as session:
            session.add_all(notifications)
            session.commit()

        # Drop the unread-count cache for every user that just got a new
        # notification so their next badge read reflects the increase.
        # The set-comprehension de-dupes when multiple notifications
        # target the same user in one call (mention bursts).
        for affected_user_id in {str(n.user_id) for n in notifications if n.user_id}:
            self._invalidate_unread_notifications_count(affected_user_id)

    def list_notifications_for_user(
        self,
        user_id: str,
        limit: int = 50,
        unread_only: bool = False,
    ) -> list[Notifications]:
        """Return the user's notifications, newest first.

        Capped by ``limit`` (max 100 enforced at the route layer); pass
        ``unread_only=True`` to skip rows already marked read.
        """
        effective_limit = max(1, min(int(limit), 100))
        with self.database_session() as session:
            query = session.query(Notifications).filter(
                Notifications.user_id == user_id
            )
            if unread_only:
                query = query.filter(Notifications.read_at.is_(None))
            return (
                query.order_by(Notifications.created_at.desc())
                .limit(effective_limit)
                .all()
            )

    def count_unread_notifications_for_user(self, user_id: str) -> int:
        """Cheap unread-badge count, cached per user (30s TTL).

        Read on every WS tick to render the notification badge — at
        100K concurrent users on the default 3-second poll cadence
        the uncached `SELECT COUNT(*)` against `notifications` is
        ~33k Postgres calls/sec on this single query. The cache
        collapses that to ~33k MEMCACHE calls/sec at steady state,
        with a Postgres roundtrip only on the first read after a
        write (the invalidators at `create_notifications_bulk` /
        `mark_notification_read` / `mark_all_notifications_read`
        drop the entry; the TTL caps staleness if any path misses
        an explicit invalidate).
        """
        if not self._is_sqlite():
            from pufferblow.core.cache.memcache import (
                get_cache,
                unread_notifications_count_key,
            )

            cache = get_cache(self.config)
            key = unread_notifications_count_key(str(user_id))
            cached = cache.get(key)
            if cached is not None:
                return int(cached)

        with self.database_session() as session:
            count = (
                session.query(Notifications)
                .filter(
                    Notifications.user_id == user_id,
                    Notifications.read_at.is_(None),
                )
                .count()
            )

        if not self._is_sqlite():
            from pufferblow.core.cache.memcache import (
                get_cache,
                jittered_ttl,
                unread_notifications_count_key,
            )

            get_cache(self.config).set(
                unread_notifications_count_key(str(user_id)),
                int(count),
                ttl=jittered_ttl(30),
            )

        return int(count)

    def _invalidate_unread_notifications_count(self, user_id: str) -> None:
        """Drop the cached unread-notification badge for `user_id`.

        Called from every notification mutation path so the next badge
        read reflects the change immediately rather than after the TTL.
        """
        if self._is_sqlite():
            return
        from pufferblow.core.cache.memcache import (
            get_cache,
            unread_notifications_count_key,
        )

        get_cache(self.config).delete(unread_notifications_count_key(str(user_id)))

    def mark_notification_read(self, notification_id: str, user_id: str) -> bool:
        """Mark a single notification read iff it belongs to ``user_id``.

        Returns True when a row was updated (idempotent: already-read rows
        return False so callers can distinguish).
        """
        now = _datetime.now(datetime.UTC)
        with self.database_session() as session:
            row = (
                session.query(Notifications)
                .filter(
                    Notifications.notification_id == notification_id,
                    Notifications.user_id == user_id,
                )
                .first()
            )
            if row is None or row.read_at is not None:
                return False
            row.read_at = now
            session.commit()

        # One fewer unread for this user — drop the cached count.
        self._invalidate_unread_notifications_count(str(user_id))
        return True

    def mark_all_notifications_read(self, user_id: str) -> int:
        """Mark every unread notification for ``user_id`` as read.

        Returns the number of rows touched.
        """
        now = _datetime.now(datetime.UTC)
        with self.database_session() as session:
            count = (
                session.query(Notifications)
                .filter(
                    Notifications.user_id == user_id,
                    Notifications.read_at.is_(None),
                )
                .update(
                    {Notifications.read_at: now},
                    synchronize_session=False,
                )
            )
            session.commit()

        # All-read collapses the unread count to zero; drop the cache
        # so the next read reseeds (rather than relying on a manual
        # set(0), which would race with a concurrent notification
        # creation that's already past the invalidate barrier above).
        self._invalidate_unread_notifications_count(str(user_id))
        return int(count or 0)

    # --- Notification preferences ---------------------------------------

    def get_notification_preference(
        self, user_id: str, channel_id: str
    ) -> NotificationPreferences | None:
        """Return the (user, channel) pref row when present, else None.

        Absent rows mean "use the default (notify normally)" — that's the
        deliberately implicit baseline so we don't have to populate a row
        for every (user, channel) pair on signup.
        """
        with self.database_session() as session:
            return (
                session.query(NotificationPreferences)
                .filter(
                    NotificationPreferences.user_id == user_id,
                    NotificationPreferences.channel_id == channel_id,
                )
                .first()
            )

    def list_notification_preferences_for_user(
        self, user_id: str
    ) -> list[NotificationPreferences]:
        """Return every persisted pref for ``user_id``.

        Used by the prefs index endpoint so the client can build its
        muted-channels list in one round trip. The list is small in
        practice (only deviations from default are stored), so we don't
        paginate.
        """
        with self.database_session() as session:
            return (
                session.query(NotificationPreferences)
                .filter(NotificationPreferences.user_id == user_id)
                .all()
            )

    def upsert_notification_preference(
        self,
        *,
        user_id: str,
        channel_id: str,
        muted: bool,
        mention_only: bool,
    ) -> NotificationPreferences:
        """Insert or update a (user, channel) preference.

        When ``muted`` and ``mention_only`` are both False the caller is
        effectively saying "back to defaults" — we still persist the row
        so the client can readback its choice (it's a 0-difference write
        but the explicit "I unmuted this channel" state is sometimes
        useful UI-side). Use ``delete_notification_preference`` to fully
        reset.
        """
        now = _datetime.now(datetime.UTC)
        with self.database_session() as session:
            row = (
                session.query(NotificationPreferences)
                .filter(
                    NotificationPreferences.user_id == user_id,
                    NotificationPreferences.channel_id == channel_id,
                )
                .first()
            )
            if row is None:
                row = NotificationPreferences(
                    user_id=user_id,
                    channel_id=channel_id,
                    muted=muted,
                    mention_only=mention_only,
                    updated_at=now,
                )
                session.add(row)
            else:
                row.muted = muted
                row.mention_only = mention_only
                row.updated_at = now
            session.commit()
        return row

    def delete_notification_preference(self, user_id: str, channel_id: str) -> bool:
        """Delete a stored preference. Returns True iff a row existed.

        Equivalent to "reset this channel to defaults." Idempotent.
        """
        with self.database_session() as session:
            deleted = (
                session.query(NotificationPreferences)
                .filter(
                    NotificationPreferences.user_id == user_id,
                    NotificationPreferences.channel_id == channel_id,
                )
                .delete(synchronize_session=False)
            )
            session.commit()
        return bool(deleted)

    def bulk_set_channel_mute(
        self, *, user_id: str, channel_ids: list[str], muted: bool
    ) -> int:
        """Apply the same `muted` state to many channels in one session.

        Two shapes, depending on `muted`:

        * `muted=True`  → upsert a preference row for every channel
          with `muted=True, mention_only=False`. This is the
          "Mute Server" affordance — it walks the user's accessible
          channels and silences each one.
        * `muted=False` → DELETE the preference row for every channel
          (resets to default = notify). Matches the per-channel
          `DELETE /preferences/{channel_id}` semantics for un-mute,
          so an unmute leaves no row behind.

        Returns the number of rows touched. Single transaction, so a
        partial failure rolls the whole bulk back — better than a
        half-muted server the user can't reason about.
        """
        if not channel_ids:
            return 0
        now = _datetime.now(datetime.UTC)
        touched = 0
        with self.database_session() as session:
            if muted:
                existing = {
                    row.channel_id: row
                    for row in session.query(NotificationPreferences)
                    .filter(
                        NotificationPreferences.user_id == user_id,
                        NotificationPreferences.channel_id.in_(channel_ids),
                    )
                    .all()
                }
                for channel_id in channel_ids:
                    row = existing.get(channel_id)
                    if row is None:
                        row = NotificationPreferences(
                            user_id=user_id,
                            channel_id=channel_id,
                            muted=True,
                            mention_only=False,
                            updated_at=now,
                        )
                        session.add(row)
                        touched += 1
                    elif not row.muted:
                        row.muted = True
                        row.mention_only = False
                        row.updated_at = now
                        touched += 1
            else:
                touched = (
                    session.query(NotificationPreferences)
                    .filter(
                        NotificationPreferences.user_id == user_id,
                        NotificationPreferences.channel_id.in_(channel_ids),
                    )
                    .delete(synchronize_session=False)
                )
            session.commit()
        return int(touched or 0)

    def is_channel_muted_for_user(self, user_id: str, channel_id: str) -> bool:
        """Hot-path check called from record_mentions_for_message.

        Returns True iff the user has explicitly muted the channel. False
        for either "no row stored" or "row stored but muted=False" —
        muting is opt-in, never default-on.
        """
        with self.database_session() as session:
            row = (
                session.query(NotificationPreferences.muted)
                .filter(
                    NotificationPreferences.user_id == user_id,
                    NotificationPreferences.channel_id == channel_id,
                )
                .first()
            )
        return bool(row and row[0])

    def muted_user_ids_for_channel(self, channel_id: str) -> set[str]:
        """Ids of everyone who muted ``channel_id`` (one query, for notifying a whole channel)."""
        with self.database_session() as session:
            rows = (
                session.query(NotificationPreferences.user_id)
                .filter(
                    NotificationPreferences.channel_id == channel_id,
                    NotificationPreferences.muted.is_(True),
                )
                .all()
            )
        return {str(row[0]) for row in rows}

    def update_channel_participants(
        self, channel_id: str, participant_ids: list[str]
    ) -> None:
        """
        Update active voice participants for a channel.
        """
        with self.database_session() as session:
            stmt = (
                update(Channels)
                .values(participant_ids=participant_ids)
                .where(Channels.channel_id == channel_id)
            )
            session.execute(stmt)
            session.commit()

    def save_message(self, message: Messages) -> None:
        """Save a message to the `messages` table.

        Two behaviours that matter for the 100K-online target:

        1. On Postgres we no longer issue `UPDATE channels SET
           messages_ids = array_append(...)`. That column is the
           single biggest write-contention hot spot per channel
           (every message takes a row lock on `channels` to extend
           an unbounded array) AND its read cost grows with channel
           size. The query layer now joins via `WHERE messages.channel_id
           = ?` against the composite index instead, which removes
           the array entirely from the hot path.

           SQLite keeps the legacy `messages_ids` append for now so
           the test harness — which exercises `Channels.messages_ids`
           in fixtures — keeps passing.

        2. `search_tokens` is populated via a follow-up UPDATE that
           calls Postgres' `to_tsvector('simple', ?)`. We can't pass a
           pre-built tsvector through the ORM because tsvector's wire
           format is `'token':position` (not the plaintext), so the
           cast must happen server-side. The plaintext is carried on
           the transient `raw_message` attribute set by
           `MessagesManager._build_message_record`.
        """
        database_uri = str(self.database_engine.url)
        is_sqlite = database_uri.startswith("sqlite://")

        with self.database_session() as session:
            if isinstance(message.sent_at, str):
                try:
                    normalized_sent_at = message.sent_at.replace("Z", "+00:00")
                    message.sent_at = datetime.datetime.fromisoformat(
                        normalized_sent_at
                    )
                except ValueError:
                    message.sent_at = datetime.datetime.now(datetime.UTC)

            if is_sqlite:
                # SQLite tests still depend on the array shape.
                channel = session.get(Channels, message.channel_id)
                if channel is not None:
                    messages_ids = list(channel.messages_ids or [])
                    if message.message_id not in messages_ids:
                        messages_ids.append(message.message_id)
                    channel.messages_ids = messages_ids
                    session.add(channel)
            # On Postgres the array append is intentionally removed —
            # see the docstring above.

            session.add(message)
            session.commit()

            # Populate the ranked-search tsvector from the searchable
            # text (plaintext body + attachment filenames; built by
            # `MessagesManager.build_search_index_text`). Postgres-only.
            #
            # For rows with NO indexable text (no body AND no named
            # attachments — e.g. an empty body with a single unnamed
            # voice clip) we still write an EMPTY tsvector instead of
            # leaving the column NULL. That distinguishes "indexed
            # and produced nothing" from "never indexed", so the
            # `migrate --backfill-search` SELECT
            # (`WHERE search_tokens IS NULL`) doesn't keep re-picking
            # the same un-indexable row forever — that was the cause
            # of the backfill hang on attachment-only messages.
            if not is_sqlite:
                search_text = getattr(message, "raw_message", None) or ""
                try:
                    session.execute(
                        text(
                            "UPDATE messages "
                            "SET search_tokens = to_tsvector('simple', :t) "
                            "WHERE message_id = :id"
                        ),
                        {"t": search_text, "id": message.message_id},
                    )
                    session.commit()
                except Exception as exc:
                    # Don't fail the send because the search index
                    # couldn't be updated. The message persisted; it
                    # just won't appear in ranked search until a
                    # backfill picks it up.
                    logger.warning(
                        "search_tokens update failed for message_id={mid}: {err}",
                        mid=message.message_id,
                        err=str(exc),
                    )

    def save_direct_message(self, message: Messages) -> None:
        """
        Save a direct message with no channel linkage.
        """
        with self.database_session() as session:
            session.add(message)
            session.commit()

    def get_message_metadata(self, message_id: str) -> Messages | None:
        """
        Fetch the message's metadata based on its `message_id`

        Args:
            message (str): The message's `message_id`.

        Returns:
            Messages | None: A `Messages` table object, it can be None if it doesn't exists.
        """
        message_metadata: Messages = None

        with self.database_session() as session:
            stmt = select(Messages).where(Messages.message_id == message_id)

            try:
                message_metadata = session.execute(stmt).fetchone()[0]
            except TypeError:
                pass

        return message_metadata

    def add_message_to_read_history(self, user_id: str, message_id: str) -> None:
        """
        Add a message to the `viewed_messages_ids` column in the `message_read_history`
        table in the database

        Args:
            auth_token (str): The user's `auth_token`.
            channel_id (str): The channel's `channel_id`.
            message_id (str): "The message's `message_id` that should added to the `viewed_messages_ids` column for this user.

        Returns:
            None.
        """
        updated_at = datetime.datetime.now(datetime.UTC)
        read_history_user_id = str(user_id) if self._is_sqlite() else user_id

        with self.database_session() as session:
            stmt = select(MessageReadHistory).where(
                MessageReadHistory.user_id == read_history_user_id
            )
            read_history = session.execute(stmt).scalar_one_or_none()

            if read_history is None:
                read_history = MessageReadHistory(
                    user_id=read_history_user_id,
                    viewed_messages_ids=[message_id],
                    updated_at=updated_at,
                )
                session.add(read_history)
                session.commit()
                self._invalidate_user_read_history(user_id)
                return

            current_ids = list(read_history.viewed_messages_ids or [])
            if message_id not in current_ids:
                current_ids.append(message_id)
                read_history.viewed_messages_ids = current_ids

            read_history.updated_at = updated_at

            session.commit()

        # Drop the cached bounded read-history list so the next WS poll
        # tick filters this new id out of the unviewed-burst response.
        self._invalidate_user_read_history(user_id)

    def add_messages_to_read_history(self, user_id: str, message_ids: list[str]) -> int:
        """Bulk-append message_ids to a user's read history.

        Returns the number of NEW ids appended (already-present ids
        are deduped and don't count). Single UPDATE / INSERT, single
        cache invalidation. Used by the "Mark Channel Read" /
        "Mark Server Read" affordances which would otherwise need
        N round-trips through `add_message_to_read_history`.
        """
        if not message_ids:
            return 0

        updated_at = datetime.datetime.now(datetime.UTC)
        read_history_user_id = str(user_id) if self._is_sqlite() else user_id
        # Dedup the caller's input first so a single channel-fetch
        # with duplicate row ids doesn't bloat the column.
        incoming = list(dict.fromkeys(message_ids))

        with self.database_session() as session:
            stmt = select(MessageReadHistory).where(
                MessageReadHistory.user_id == read_history_user_id
            )
            read_history = session.execute(stmt).scalar_one_or_none()

            if read_history is None:
                read_history = MessageReadHistory(
                    user_id=read_history_user_id,
                    viewed_messages_ids=incoming,
                    updated_at=updated_at,
                )
                session.add(read_history)
                session.commit()
                self._invalidate_user_read_history(user_id)
                return len(incoming)

            current = list(read_history.viewed_messages_ids or [])
            current_set = set(current)
            additions = [mid for mid in incoming if mid not in current_set]
            if not additions:
                # Nothing new — bail before issuing an UPDATE that wouldn't
                # change a single column. Also skips the cache invalidation
                # so concurrent readers don't pay the refill cost for a
                # no-op write.
                return 0

            current.extend(additions)
            read_history.viewed_messages_ids = current
            read_history.updated_at = updated_at
            session.commit()

        self._invalidate_user_read_history(user_id)
        return len(additions)

    def mark_channel_read(self, user_id: str, channel_id: str) -> int:
        """Mark every visible message in a channel as read for `user_id`.

        Visibility window is `UNVIEWED_BURST_MAX_AGE` (7 days) — the same
        floor `get_unread_message_counts_by_channel` uses, so the unread
        badge collapses to zero immediately after this call. Messages
        older than the floor weren't being counted as unread anyway.

        Returns the number of newly-marked-read messages. Idempotent
        (running twice in a row returns 0 the second time).
        """
        floor = datetime.datetime.now(datetime.UTC) - self.UNVIEWED_BURST_MAX_AGE
        with self.database_session() as session:
            message_ids = [
                row[0]
                for row in session.execute(
                    select(Messages.message_id).where(
                        Messages.channel_id == channel_id,
                        Messages.sent_at >= floor,
                    )
                ).fetchall()
            ]
        added = self.add_messages_to_read_history(user_id, message_ids)
        # Also drop the per-user notification count cache — marking a
        # channel read can change the badge by clearing pending mention
        # notifications for that channel.
        self._invalidate_unread_notifications_count(str(user_id))
        return added

    def mark_channels_read_bulk(self, user_id: str, channel_ids: list[str]) -> int:
        """Mark every visible message across many channels as read.

        Single SELECT across `WHERE channel_id IN (...)` plus a single
        bulk read-history UPDATE. Used by the server-wide "Mark Server
        Read" affordance — calling `mark_channel_read` per channel
        would issue N×2 queries instead of 2.
        """
        if not channel_ids:
            return 0
        floor = datetime.datetime.now(datetime.UTC) - self.UNVIEWED_BURST_MAX_AGE
        with self.database_session() as session:
            message_ids = [
                row[0]
                for row in session.execute(
                    select(Messages.message_id).where(
                        Messages.channel_id.in_(channel_ids),
                        Messages.sent_at >= floor,
                    )
                ).fetchall()
            ]
        added = self.add_messages_to_read_history(user_id, message_ids)
        self._invalidate_unread_notifications_count(str(user_id))
        return added

    def delete_message(self, message_id: str, channel_id: str) -> None:
        """
        Delete a message from a channel, and remove this message's
        `message_id` from the `messages_ids` of this channel

        Args:
            message_id (str): The message's `message_id`.
            channel_id (str): The channel's `channel_id`.

        Returns:
            None.
        """
        with self.database_session() as session:
            stmts = [
                delete(Messages).where(Messages.message_id == message_id),
                delete(Keys).where(Keys.message_id == message_id),
                delete(PinnedMessages).where(PinnedMessages.message_id == message_id),
            ]

            if self._is_sqlite():
                # SQLite has no array_remove(); edit the list in Python instead.
                channel = session.get(Channels, channel_id)
                if channel is not None:
                    channel.messages_ids = [
                        mid
                        for mid in (channel.messages_ids or [])
                        if str(mid) != str(message_id)
                    ]
            else:
                stmts.insert(
                    0,
                    update(Channels)
                    .where(Channels.channel_id == channel_id)
                    .values(
                        messages_ids=func.array_remove(
                            Channels.messages_ids, message_id
                        )
                    ),
                )

            for stmt in stmts:
                session.execute(stmt)

            session.commit()

    def save_blocked_ip_to_blocked_ips(self, blocked_ip: BlockedIPS) -> None:
        """
        Saves a BlockedIPS object to the blocked_ips table.

        Args:
            blocked_ip (BlockedIPS): A BlockedIPS object.

        Returns:
            None.
        """
        if self.check_is_ip_blocked(ip=blocked_ip.ip):
            return

        with self.database_session() as session:
            session.add(blocked_ip)

            session.commit()

        # Drop the negative cache entry so the next request from this
        # IP sees the block immediately instead of riding out the TTL.
        self._invalidate_blocked_ip_cache(blocked_ip.ip)

    def fetch_blocked_ips(self) -> list[dict]:
        """
        Fetch a list of blocked ips from the blocked_ips table.

        Args:
            None.

        Returns:
            list[dict]: A list of dictionaries containing blocked IP data.
        """
        blocked_ips: list[dict] = []

        with self.database_session() as session:
            stmt = select(BlockedIPS)

            response = session.execute(stmt).fetchall()

            for row in response:
                blocked_ip = row[0]
                blocked_ips.append(
                    {
                        "ip": blocked_ip.ip,
                        "reason": blocked_ip.block_reason,
                        "blocked_at": blocked_ip.blocked_at.isoformat(),
                        # Operator-facing counter: how many times this
                        # IP has been turned away after being blocked.
                        # Surfaces ongoing attacks vs. quiet entries.
                        "block_attempts_count": int(
                            getattr(blocked_ip, "block_attempts_count", 0) or 0
                        ),
                        "last_attempt_at": (
                            blocked_ip.last_attempt_at.isoformat()
                            if getattr(blocked_ip, "last_attempt_at", None) is not None
                            else None
                        ),
                    }
                )

        return blocked_ips

    def check_is_ip_blocked(self, ip: str) -> bool:
        """
        Checks if a raw IP addresses is already in the `blocked_ips` table.

        Per-IP cached for 60s. We cache BOTH the positive ("yes,
        blocked") and the negative ("no, clean") so that legitimate
        traffic — which is the vast majority of `RateLimitingMiddleware`
        calls — also stops hitting Postgres on every request. The
        positive case is invalidated by `_invalidate_blocked_ip_cache`
        on the unblock path; the negative case is bounded by the 60s
        TTL (with jitter), so manually blocking an IP takes effect
        within a minute even if invalidation gets skipped.

        Args:
            ip (str): The raw ip address to check.

        Returns:
            bool: True if the ip address is already blocked, otherwise False.
        """
        if self._is_sqlite():
            # Test harness — go straight to SQL, no daemon to talk to.
            with self.database_session() as session:
                stmt = select(BlockedIPS).where(BlockedIPS.ip == ip)
                response = session.execute(stmt).fetchall()
                return len(response) != 0

        from pufferblow.core.cache.memcache import (
            blocked_ip_key,
            get_cache,
            jittered_ttl,
        )

        cache = get_cache(self.config)
        key = blocked_ip_key(ip)
        cached = cache.get(key)
        if cached is not None:
            return bool(cached.get("blocked", False))

        with self.database_session() as session:
            stmt = select(BlockedIPS).where(BlockedIPS.ip == ip)
            response = session.execute(stmt).fetchall()
            is_blocked = len(response) != 0

        cache.set(key, {"blocked": is_blocked}, ttl=jittered_ttl(60))
        return is_blocked

    def increment_blocked_ip_attempt(self, ip: str) -> None:
        """
        Increment the rejection counter on an existing blocked IP.

        Called from the rate-limit middleware every time a blocked IP
        makes another request and gets the 403. Best-effort — if the
        update fails (race with manual unblock, transient DB error,
        etc.) we swallow the exception because the security path
        already returned the rejection response and shouldn't be held
        up by audit accounting.

        Args:
            ip (str): The raw ip address that was rejected.

        Returns:
            None.
        """
        try:
            from datetime import datetime

            with self.database_session() as session:
                stmt = (
                    update(BlockedIPS)
                    .where(BlockedIPS.ip == ip)
                    .values(
                        block_attempts_count=BlockedIPS.block_attempts_count + 1,
                        last_attempt_at=datetime.now(UTC),
                    )
                )
                session.execute(stmt)
                session.commit()
        except Exception:
            # Audit-only — never let counter bookkeeping mask the real
            # rejection that the middleware is returning to the client.
            pass

    def delete_blocked_ip(
        self, blocked_ip: BlockedIPS | None = None, ip: str | None = None
    ) -> bool:
        """
        Deletes a blocked ip from the blocked_ips table, using either a BlockedIPS object or
        a raw ip address.

        Args:
            blocked_ip (BlockedIPS): A BlockedIPS object.
            ip (str): A raw ip address to delete from the database.

        Returns:
            bool: True if the IP was deleted, False if not found or failed.
        """
        with self.database_session() as session:
            if blocked_ip is not None:
                target_ip = blocked_ip.ip
                result = session.execute(
                    delete(BlockedIPS).where(BlockedIPS.ip == blocked_ip.ip)
                )
            else:
                target_ip = ip
                result = session.execute(delete(BlockedIPS).where(BlockedIPS.ip == ip))

            session.commit()
            deleted = result.rowcount > 0

        # Drop the positive cache entry so traffic from the freshly
        # unblocked IP is allowed on the next request.
        if deleted and target_ip:
            self._invalidate_blocked_ip_cache(target_ip)
        return deleted

    def create_server_row(self, server: Server) -> None:
        """
        Creates a row in the server table.

        Args:
            server (Server): The server object to create.

        Returns:
            None.
        """
        with self.database_session() as session:
            session.add(server)
            session.commit()

    def update_server_values(
        self,
        server_name: str,
        server_welcome_message: str,
        description: str | None = None,
    ) -> None:
        """
        Updates the server's info.
        """
        # A real datetime: the column is a DateTime, and SQLite refuses the formatted string.
        updated_at = datetime.datetime.now(datetime.UTC)

        with self.database_session() as session:
            stmt = update(Server).values(
                server_name=server_name,
                welcome_message=server_welcome_message,
                description=description,
                updated_at=updated_at,
            )

            session.execute(stmt)
            session.commit()

        # The cached singleton-server row is read on every dashboard
        # load. After an update_server_values call (operator running
        # `pufferblow setup --update-server`) we evict immediately so
        # the new name/description/welcome are visible without
        # waiting for the 60s TTL.
        self._invalidate_server_cache()

    def get_server(self) -> Server:
        """
        Fetches the server row from the server table.

        Memcache fast-path: the server row is a singleton that
        changes only when an operator runs `pufferblow setup
        --update-server`, but it's read on every dashboard load and
        every channel-list request. Caching it with the default TTL
        cuts those reads to about one per minute per worker.

        Args:
            None.

        Returns:
            Server: A server table row object.
        """
        # SQLite (test harness) skips the cache — see the same note
        # in get_user. Otherwise this is the read of read paths and
        # caching it knocks ~95% of the calls off Postgres.
        skip_cache = self._is_sqlite()
        cache = None
        if not skip_cache:
            from pufferblow.core.cache.memcache import get_cache
            from pufferblow.core.cache.memcache import server_key as _server_key

            cache = get_cache(self.config)
            cached = cache.get(_server_key())
            if cached is not None:
                return cached

        server: Server

        with self.database_session() as session:
            stmt = select(Server)
            row = session.execute(stmt).fetchone()
            server = row[0] if row is not None else None
            if server is not None:
                # Detach so the cached object outlives the session.
                # Server has no relationships we lazy-load downstream,
                # but matching the get_user pattern keeps the
                # behavior predictable.
                session.expunge(server)

        if server is not None and cache is not None:
            from pufferblow.core.cache.memcache import server_key as _server_key

            cache.set(_server_key(), server)

        return server

    def get_server_id(self) -> str:
        """
        Fetches the server id.

        Args:
            None.

        Returns:
            str: The server's id.
        """
        # For SQLite tests where server table is not created
        database_uri = str(self.database_engine.url)
        if database_uri.startswith("sqlite://"):
            return "test-server-id"

        server = self.get_server()

        return str(server.server_id)

    def get_server_members_count(self) -> int:
        """
        Fetches the members_count row from the server table.

        Args:
            None.

        Returns:
            int: members_count value.
        """
        server = self.get_server()

        return server.members_count

    def update_server_members_count(self, n: int) -> None:
        """
        Update the members_count column in the server table.

        Args:
            n (int): By how much should members_count be increased (can be negative in case of decrease).

        Returns:
            None.
        """
        current_members_count = self.get_server_members_count()

        with self.database_session() as session:
            stmt = update(Server).values(members_count=current_members_count + n)

            session.execute(stmt)
            session.commit()

    def get_server_settings(self) -> ServerSettings | None:
        """
        Fetches the server settings row from the server_settings table.

        Cached with a two-tier strategy: the in-process LRU absorbs
        >99% of reads (this is hit by `RateLimitingMiddleware` on
        EVERY request), backed by memcache so a cold worker doesn't
        pay a Postgres roundtrip. Invalidated explicitly from
        `update_server_settings` so a settings change propagates the
        moment another worker re-reads from memcache (and within
        ~5 seconds for the worker that did the write — its own
        in-process tier carries the old value until then; acceptable
        for a settings change that is itself rare and operator-driven).

        Args:
            None.

        Returns:
            ServerSettings: A server settings table row object.
            None: If table doesn't exist or there's an error.
        """
        # For SQLite tests where server_settings table is not created
        database_uri = str(self.database_engine.url)
        if database_uri.startswith("sqlite://"):
            return None

        # Tier 1: process-local LRU. ~5s TTL — bounds cross-worker
        # propagation lag while still removing ~99% of memcache
        # round-trips at peak load.
        from pufferblow.core.cache.memcache import (
            get_cache,
            get_local_cache,
            jittered_ttl,
            server_settings_key,
        )

        local = get_local_cache()
        key = server_settings_key()
        cached_local = local.get(key)
        if cached_local is not None:
            # Sentinel `False` means "we tried, the row doesn't exist
            # yet" — cache the negative so we don't refill on every
            # request to a freshly-installed instance.
            return None if cached_local is False else cached_local

        # Tier 2: shared memcache.
        cache = get_cache(self.config)
        cached = cache.get(key)
        if cached is not None:
            local.set(key, cached, ttl_seconds=5)
            return None if cached is False else cached

        try:
            server_settings: ServerSettings | None = None

            with self.database_session() as session:
                stmt = select(ServerSettings)
                row = session.execute(stmt).fetchone()
                if row is not None:
                    server_settings = row[0]
                    # Detach so the cached object outlives the session.
                    session.expunge(server_settings)
        except Exception as e:
            logger.warning(f"Could not retrieve server settings, returning None: {e}")
            return None

        # Cache hit or miss both deserve to be remembered — caching
        # the negative result avoids retrying Postgres on every
        # request when the row genuinely does not exist yet.
        payload: Any = server_settings if server_settings is not None else False
        cache.set(key, payload, ttl=jittered_ttl(300))
        local.set(key, payload, ttl_seconds=5)
        return server_settings

    def update_server_settings(self, settings_updates: dict) -> None:
        """
        Update specific server settings in the server_settings table.

        Args:
            settings_updates (dict): Dictionary of field names to new values.
                                   Keys should match ServerSettings column names.

        Returns:
            None.
        """
        # For SQLite tests where server_settings table is not created
        database_uri = str(self.database_engine.url)
        if database_uri.startswith("sqlite://"):
            return

        if not settings_updates:
            return

        updated_at = date_in_gmt()

        with self.database_session() as session:
            stmt = update(ServerSettings).values(
                updated_at=updated_at, **settings_updates
            )

            session.execute(stmt)
            session.commit()

        self._invalidate_server_settings_cache()

        logger.info(f"Server settings updated: {list(settings_updates.keys())}")

    def initialize_default_roles_and_privileges(self) -> None:
        """
        Initialize the built-in role and privilege catalog.

        Args:
            None.

        Returns:
            None.
        """
        # Default privileges data
        default_privileges = [
            # Channel Management
            {
                "id": "create_channels",
                "name": "Create Channels",
                "category": "channel_management",
            },
            {
                "id": "delete_channels",
                "name": "Delete Channels",
                "category": "channel_management",
            },
            {
                "id": "edit_channels",
                "name": "Edit Channels",
                "category": "channel_management",
            },
            {
                "id": "manage_channel_users",
                "name": "Manage Channel Users",
                "category": "channel_management",
            },
            {
                "id": "view_private_channels",
                "name": "View Private Channels",
                "category": "channel_management",
            },
            # Message Management
            {
                "id": "send_messages",
                "name": "Send Messages",
                "category": "message_management",
            },
            {
                "id": "delete_messages",
                "name": "Delete Messages",
                "category": "message_management",
            },
            # Server Management
            {
                "id": "manage_server_settings",
                "name": "Manage Server Settings",
                "category": "server_management",
            },
            {
                "id": "manage_server_privileges",
                "name": "Manage Roles",
                "category": "server_management",
            },
            {
                "id": "manage_storage",
                "name": "Manage Storage",
                "category": "server_management",
            },
            {
                "id": "view_server_stats",
                "name": "View Server Stats",
                "category": "server_management",
            },
            # Moderation
            {"id": "ban_users", "name": "Ban Users", "category": "moderation"},
            {"id": "mute_users", "name": "Mute Users", "category": "moderation"},
            {
                "id": "moderate_content",
                "name": "Moderate Content",
                "category": "moderation",
            },
            {
                "id": "view_audit_logs",
                "name": "View Audit Logs",
                "category": "moderation",
            },
            {
                "id": "manage_blocked_ips",
                "name": "Manage Blocked IPs",
                "category": "moderation",
            },
            # Storage Management
            {
                "id": "upload_files",
                "name": "Upload Files",
                "category": "storage_management",
            },
            {
                "id": "delete_files",
                "name": "Delete Files",
                "category": "storage_management",
            },
            {
                "id": "view_files",
                "name": "View Files",
                "category": "storage_management",
            },
            {
                "id": "manage_background_tasks",
                "name": "Manage Background Tasks",
                "category": "server_management",
            },
            # Sticker library management. Distinct from ``upload_files``
            # (which is broadly granted to every regular user so they
            # can attach files to messages); ``manage_stickers`` gates
            # the curated, instance-wide sticker library that everyone
            # shares — only admins / owner should be touching it.
            {
                "id": "manage_stickers",
                "name": "Manage Stickers",
                "category": "server_management",
            },
            # Who comes in: invitation codes, and approving requests to join.
            {
                "id": "manage_invites",
                "name": "Manage Invitation Codes",
                "category": "moderation",
            },
            {
                "id": "manage_join_requests",
                "name": "Manage Join Requests",
                "category": "moderation",
            },
            {"id": "kick_users", "name": "Kick Users", "category": "moderation"},
        ]

        # Default roles data
        default_roles = [
            {
                "id": "owner",
                "name": "Server Owner",
                "privileges": [
                    # All privileges for owner
                    "create_channels",
                    "delete_channels",
                    "edit_channels",
                    "manage_channel_users",
                    "view_private_channels",
                    "send_messages",
                    "delete_messages",
                    "manage_server_settings",
                    "manage_server_privileges",
                    "manage_storage",
                    "view_server_stats",
                    "ban_users",
                    "mute_users",
                    "moderate_content",
                    "view_audit_logs",
                    "manage_blocked_ips",
                    "upload_files",
                    "delete_files",
                    "view_files",
                    "manage_background_tasks",
                    "manage_stickers",
                    "manage_invites",
                    "manage_join_requests",
                    "kick_users",
                ],
            },
            {
                "id": "moderator",
                "name": "Moderator",
                "privileges": [
                    # Moderation and basic management
                    "create_channels",
                    "edit_channels",
                    "manage_channel_users",
                    "send_messages",
                    "delete_messages",
                    "view_private_channels",
                    "ban_users",
                    "mute_users",
                    "moderate_content",
                    "upload_files",
                    "manage_invites",
                    "manage_join_requests",
                    "kick_users",
                ],
            },
            {
                "id": "user",
                "name": "Regular User",
                "privileges": [
                    # Basic user privileges
                    "send_messages",
                    "upload_files",
                ],
            },
        ]

        with self.database_session() as session:
            existing_privileges_count = session.query(Privileges).count()
            existing_roles_count = session.query(Roles).count()

            if existing_privileges_count > 0 or existing_roles_count > 0:
                logger.info(
                    "Default roles/privileges already exist, skipping initialization"
                )
                return

            for privilege_data in default_privileges:
                privilege = Privileges(
                    privilege_id=privilege_data["id"],
                    privilege_name=privilege_data["name"],
                    category=privilege_data["category"],
                )
                session.add(privilege)

            # Add all roles
            for role_data in default_roles:
                role = Roles(
                    role_id=role_data["id"],
                    role_name=role_data["name"],
                    privileges_ids=role_data["privileges"],
                )
                session.add(role)

            session.commit()
            logger.info("Default roles and privileges initialized successfully")

    def initialize_default_server_settings(self) -> None:
        """Initialize default server settings when the table exists."""
        database_uri = str(self.database_engine.url)
        if database_uri.startswith("sqlite://"):
            return

        with self.database_session() as session:
            existing_server_settings_count = session.query(ServerSettings).count()
            if existing_server_settings_count > 0:
                logger.info(
                    "Default server settings already exist, skipping initialization"
                )
                return

            server_settings = ServerSettings(
                server_settings_id="global_settings",
                is_private=False,
                max_message_length=50000,
                max_image_size=5,
                max_video_size=50,
                max_sticker_size=5,
                max_gif_size=10,
                allowed_images_extensions=["png", "jpg", "jpeg", "gif", "webp"],
                allowed_stickers_extensions=["png", "gif"],
                allowed_gif_extensions=["gif"],
                allowed_videos_extensions=["mp4", "webm"],
                allowed_doc_extensions=["pdf", "doc", "docx", "txt", "zip"],
                rate_limit_duration=5,
                max_rate_limit_requests=6000,
                max_rate_limit_warnings=15,
            )
            session.add(server_settings)
            session.commit()
            logger.info("Default server settings initialized successfully")

    def initialize_default_data(self) -> None:
        """
        Initializes default roles, privileges, and server settings.
        Idempotent - safe to run multiple times without errors.
        """
        self.initialize_default_roles_and_privileges()
        self.initialize_default_server_settings()

    def is_system_role(self, role_id: str) -> bool:
        """Return whether a role id is reserved by the instance."""
        return role_id in IMMUTABLE_ROLE_IDS

    def add_sticker_to_catalog(
        self,
        sticker_url: str,
        filename: str,
        uploaded_by: uuid.UUID,
        display_name: str | None = None,
        alias: str | None = None,
        kind: str = "sticker",
    ) -> str:
        """
        Add a sticker (or, with ``kind="emoji"``, a custom emoji) to the server catalog if it doesn't already exist.

        Args:
            sticker_url (str): The storage URL of the sticker.
            filename (str): Original filename of the sticker.
            uploaded_by (uuid.UUID): User ID of who uploaded it.
            display_name (str, optional): User-facing label for the
                sticker. Falls back to the filename without its
                extension when not provided — gives a clean default
                without the admin having to type anything.
            alias (str, optional): Optional ``:shortcode:``-style
                handle. Unique per instance; passing a duplicate raises.

        Returns:
            str: The sticker ID.
        """
        # Check if this sticker URL already exists. Dedup at the
        # URL layer covers the case where the admin re-uploads the
        # same file bytes (StorageManager dedupes by hash, so the
        # URL collides) — we bump usage and return the existing id.
        existing_sticker = self.get_sticker_by_url(sticker_url)
        if existing_sticker and (existing_sticker.kind or "sticker") == kind:
            self.increment_sticker_usage(existing_sticker.sticker_id)
            return existing_sticker.sticker_id

        # Sensible default for display_name: filename minus the last
        # extension. The migration backfills the same way for legacy
        # rows, so we keep that convention here.
        resolved_display_name = (display_name or "").strip()
        if not resolved_display_name:
            resolved_display_name = (
                filename.rsplit(".", 1)[0] if "." in filename else filename
            )

        resolved_alias = (alias or "").strip() or None

        sticker_id = str(uuid.uuid4())
        sticker = ServerStickers(
            sticker_id=sticker_id,
            sticker_url=sticker_url,
            filename=filename,
            display_name=resolved_display_name,
            alias=resolved_alias,
            kind=kind,
            uploaded_by=uploaded_by,
        )

        with self.database_session() as session:
            session.add(sticker)
            session.commit()

        return sticker_id

    def get_sticker_by_id(self, sticker_id: str) -> ServerStickers | None:
        """Fetch a single sticker by primary key. Returns None on miss."""
        with self.database_session() as session:
            stmt = select(ServerStickers).where(ServerStickers.sticker_id == sticker_id)
            result = session.execute(stmt).fetchone()
            return result[0] if result else None

    def get_sticker_by_alias(self, alias: str) -> ServerStickers | None:
        """Fetch a single sticker by its unique alias. Returns None on miss."""
        with self.database_session() as session:
            stmt = select(ServerStickers).where(ServerStickers.alias == alias)
            result = session.execute(stmt).fetchone()
            return result[0] if result else None

    def update_sticker_metadata(
        self,
        sticker_id: str,
        display_name: str | None = None,
        alias: str | None = None,
        is_active: bool | None = None,
    ) -> ServerStickers | None:
        """Patch a sticker's mutable metadata.

        Each arg is independently optional — pass only the fields the
        admin actually changed. Passing ``alias=""`` clears the alias
        (DB NULL); passing a value reassigns it (unique check is
        enforced by the DB index, so a 409-shaped error bubbles up
        from the session.commit()).

        Returns the refreshed row, or ``None`` if the sticker_id
        doesn't exist.
        """
        import datetime

        with self.database_session() as session:
            sticker = session.get(ServerStickers, sticker_id)
            if sticker is None:
                return None
            if display_name is not None:
                cleaned = display_name.strip()
                if cleaned:
                    sticker.display_name = cleaned
            if alias is not None:
                # Empty string explicitly clears the alias.
                cleaned_alias = alias.strip()
                sticker.alias = cleaned_alias or None
            if is_active is not None:
                sticker.is_active = is_active
            sticker.updated_at = datetime.datetime.now(datetime.UTC)
            session.commit()
            session.refresh(sticker)
            session.expunge(sticker)
            return sticker

    def delete_sticker(self, sticker_id: str) -> str | None:
        """Hard-delete a sticker row by id.

        Returns the row's ``sticker_url`` so the caller can dereference
        the underlying storage file (ref-count decrement; the file is
        only removed when no other references hold it). Returns
        ``None`` when the sticker_id doesn't exist.

        We delete rather than soft-deactivate here because the
        management UI exposes ``is_active`` separately — when the
        admin clicks Delete they want it gone, full stop. Already-
        sent messages keep their inline rendering because they
        reference the storage URL directly, not the sticker_id.
        """
        with self.database_session() as session:
            sticker = session.get(ServerStickers, sticker_id)
            if sticker is None:
                return None
            sticker_url = sticker.sticker_url
            session.delete(sticker)
            session.commit()
            return sticker_url

    def add_gif_to_catalog(
        self, gif_url: str, filename: str, uploaded_by: uuid.UUID
    ) -> str:
        """
        Add a GIF to the server catalog if it doesn't already exist.

        Args:
            gif_url (str): The storage URL of the GIF
            filename (str): Original filename of the GIF
            uploaded_by (uuid.UUID): User ID of who uploaded it

        Returns:
            str: The GIF ID
        """
        # Check if this GIF URL already exists
        existing_gif = self.get_gif_by_url(gif_url)
        if existing_gif:
            # Increment usage count
            self.increment_gif_usage(existing_gif.gif_id)
            return existing_gif.gif_id

        # Generate new GIF ID
        gif_id = str(uuid.uuid4())

        gif = ServerGIFs(
            gif_id=gif_id, gif_url=gif_url, filename=filename, uploaded_by=uploaded_by
        )

        with self.database_session() as session:
            session.add(gif)
            session.commit()

        return gif_id

    def get_sticker_by_url(self, sticker_url: str) -> ServerStickers | None:
        """
        Get a sticker by its URL.

        Args:
            sticker_url (str): The sticker URL

        Returns:
            ServerStickers | None: The sticker object if found
        """
        with self.database_session() as session:
            stmt = select(ServerStickers).where(
                ServerStickers.sticker_url == sticker_url
            )
            result = session.execute(stmt).fetchone()
            return result[0] if result else None

    def get_gif_by_url(self, gif_url: str) -> ServerGIFs | None:
        """
        Get a GIF by its URL.

        Args:
            gif_url (str): The GIF URL

        Returns:
            ServerGIFs | None: The GIF object if found
        """
        with self.database_session() as session:
            stmt = select(ServerGIFs).where(ServerGIFs.gif_url == gif_url)
            result = session.execute(stmt).fetchone()
            return result[0] if result else None

    def increment_sticker_usage(self, sticker_id: str) -> None:
        """
        Increment the usage count of a sticker.

        Args:
            sticker_id (str): The sticker ID
        """
        with self.database_session() as session:
            stmt = (
                update(ServerStickers)
                .values(
                    usage_count=ServerStickers.usage_count + 1,
                    updated_at=datetime.datetime.now(datetime.UTC),
                )
                .where(ServerStickers.sticker_id == sticker_id)
            )
            session.execute(stmt)
            session.commit()

    def increment_gif_usage(self, gif_id: str) -> None:
        """
        Increment the usage count of a GIF.

        Args:
            gif_id (str): The GIF ID
        """
        import datetime

        with self.database_session() as session:
            stmt = (
                update(ServerGIFs)
                .values(
                    usage_count=ServerGIFs.usage_count + 1,
                    updated_at=datetime.datetime.now(datetime.UTC),
                )
                .where(ServerGIFs.gif_id == gif_id)
            )
            session.execute(stmt)
            session.commit()

    def list_server_stickers(
        self,
        limit: int = 200,
        offset: int = 0,
        include_inactive: bool = False,
    ) -> list[dict]:
        """
        List server stickers ordered by usage count then recency.

        Args:
            limit: Maximum number of stickers to return. Default
                bumped to 200 — the picker requests the full library
                in one shot, and 200 is a comfortable ceiling for
                v1 instance libraries; pagination kicks in past that.
            offset: Pagination offset.
            include_inactive: Owner/admin view returns deactivated
                stickers too so the management UI can show them.
                Default False — the picker only ever wants active
                stickers.

        Returns:
            List of sticker dicts in the client wire shape
            (``ServerStickers.to_dict()``).
        """
        with self.database_session() as session:
            stmt = select(ServerStickers)
            if not include_inactive:
                stmt = stmt.where(ServerStickers.is_active == True)
            stmt = (
                stmt.order_by(
                    ServerStickers.usage_count.desc(),
                    ServerStickers.created_at.desc(),
                )
                .limit(limit)
                .offset(offset)
            )

            stickers = session.execute(stmt).fetchall()

            # Use the model's ``to_dict`` so the wire shape stays in
            # one place — adding a column means changing one method,
            # not three call sites.
            return [s[0].to_dict() for s in stickers]

    def list_server_gifs(self, limit: int = 50, offset: int = 0) -> list[dict]:
        """
        List server GIFs ordered by usage count.

        Args:
            limit (int): Maximum number of GIFs to return
            offset (int): Offset for pagination

        Returns:
            list[dict]: List of GIF dictionaries
        """
        with self.database_session() as session:
            stmt = (
                select(ServerGIFs)
                .where(ServerGIFs.is_active == True)
                .order_by(ServerGIFs.usage_count.desc(), ServerGIFs.created_at.desc())
                .limit(limit)
                .offset(offset)
            )

            gifs = session.execute(stmt).fetchall()

            return [
                {
                    "gif_id": g.gif_id,
                    "gif_url": g.gif_url,
                    "filename": g.filename,
                    "uploaded_by": str(g.uploaded_by),
                    "usage_count": g.usage_count,
                    "created_at": g.created_at,
                    "updated_at": g.updated_at,
                }
                for g in gifs
            ]

    # =========================================================================
    # Ping methods
    # =========================================================================

    def create_ping(self, ping: Pings) -> Pings:
        """
        Persist a new Ping record.

        Args:
            ping (Pings): A fully-populated Pings ORM object.

        Returns:
            Pings: The persisted object (same reference, after commit).
        """
        with self.database_session() as session:
            session.add(ping)
            session.commit()
            session.refresh(ping)
        return ping

    def get_ping(self, ping_id: str) -> Pings | None:
        """
        Fetch a single ping by its primary key.

        Args:
            ping_id (str): UUID string of the ping.

        Returns:
            Pings | None: The matching record or None.
        """
        try:
            ping_uuid = uuid.UUID(ping_id)
        except (ValueError, TypeError):
            return None

        with self.database_session() as session:
            stmt = select(Pings).where(Pings.ping_id == ping_uuid)
            result = session.execute(stmt).fetchone()
            return result[0] if result else None

    def get_ping_by_activity_uri(self, activity_uri: str) -> Pings | None:
        """
        Fetch a ping by its outgoing ActivityPub activity URI.

        Args:
            activity_uri (str): The ActivityPub activity URI.

        Returns:
            Pings | None: Matching ping or None.
        """
        with self.database_session() as session:
            stmt = select(Pings).where(Pings.activity_uri == activity_uri)
            result = session.execute(stmt).fetchone()
            return result[0] if result else None

    def get_ping_by_original_activity_uri(
        self, original_activity_uri: str
    ) -> Pings | None:
        """
        Fetch a receiver-side ping record by the original sender's activity URI.

        Args:
            original_activity_uri (str): The sender's ActivityPub Ping activity URI.

        Returns:
            Pings | None: Matching ping or None.
        """
        with self.database_session() as session:
            stmt = select(Pings).where(
                Pings.original_activity_uri == original_activity_uri
            )
            result = session.execute(stmt).fetchone()
            return result[0] if result else None

    def update_ping_status(
        self,
        ping_id: str,
        status: str,
        latency_ms: int | None = None,
        acked_at: datetime.datetime | None = None,
        instance_http_status: int | None = None,
        instance_latency_ms: int | None = None,
        metadata_json: dict | None = None,
    ) -> Pings | None:
        """
        Update the status (and optional fields) of a ping record.

        Args:
            ping_id (str): UUID of the ping.
            status (str): New status string.
            latency_ms (int | None): Round-trip latency in ms.
            acked_at (datetime | None): Timestamp when ack was received.
            instance_http_status (int | None): HTTP status for instance pings.
            instance_latency_ms (int | None): Network latency for instance pings.
            metadata_json (dict | None): Optional extra metadata to merge.

        Returns:
            Pings | None: The updated record or None if not found.
        """
        try:
            ping_uuid = uuid.UUID(ping_id)
        except (ValueError, TypeError):
            return None

        update_values: dict = {"status": status}
        if latency_ms is not None:
            update_values["latency_ms"] = latency_ms
        if acked_at is not None:
            update_values["acked_at"] = acked_at
        if instance_http_status is not None:
            update_values["instance_http_status"] = instance_http_status
        if instance_latency_ms is not None:
            update_values["instance_latency_ms"] = instance_latency_ms
        if metadata_json is not None:
            update_values["metadata_json"] = metadata_json

        with self.database_session() as session:
            stmt = (
                update(Pings)
                .where(Pings.ping_id == ping_uuid)
                .values(**update_values)
                .returning(Pings)
            )
            result = session.execute(stmt).fetchone()
            session.commit()
            return result[0] if result else None

    def get_ping_history(
        self,
        user_id: str,
        direction: str = "both",
        page: int = 1,
        per_page: int = 20,
    ) -> list[Pings]:
        """
        Fetch paginated ping history for a user.

        Args:
            user_id (str): The user's UUID string.
            direction (str): "sent" | "received" | "both".
            page (int): 1-based page number.
            per_page (int): Records per page (max 50).

        Returns:
            list[Pings]: List of matching Pings records.
        """
        per_page = min(per_page, 50)
        offset = (page - 1) * per_page

        try:
            user_uuid = uuid.UUID(user_id)
        except (ValueError, TypeError):
            return []

        with self.database_session() as session:
            if direction == "sent":
                where_clause = and_(
                    Pings.sender_id == user_uuid,
                    Pings.is_sender == True,
                )
            elif direction == "received":
                where_clause = and_(
                    Pings.target_user_id == str(user_uuid),
                    Pings.is_sender == False,
                )
            else:
                # Each ping is stored twice (a sender-side and a receiver-side row), and both rows name both
                # people, so match only the row that belongs to this user's side or every ping appears twice.
                where_clause = or_(
                    and_(Pings.sender_id == user_uuid, Pings.is_sender == True),
                    and_(
                        Pings.target_user_id == str(user_uuid), Pings.is_sender == False
                    ),
                )

            stmt = (
                select(Pings)
                .where(where_clause)
                .order_by(Pings.sent_at.desc())
                .limit(per_page)
                .offset(offset)
            )
            rows = session.execute(stmt).fetchall()
            return [row[0] for row in rows]

    def get_pending_pings_for_user(self, user_id: str) -> list[Pings]:
        """
        Return all pings in "sent" or "delivered" status directed at user_id.

        Args:
            user_id (str): The recipient's UUID string.

        Returns:
            list[Pings]: Unacknowledged pings for the user.
        """
        with self.database_session() as session:
            stmt = (
                select(Pings)
                .where(
                    and_(
                        Pings.target_user_id == user_id,
                        Pings.is_sender == False,
                        Pings.status.in_(["sent", "delivered"]),
                    )
                )
                .order_by(Pings.sent_at.asc())
            )
            rows = session.execute(stmt).fetchall()
            return [row[0] for row in rows]

    def get_ping_stats(self, user_id: str) -> dict:
        """
        Aggregate ping statistics for a user.

        Args:
            user_id (str): The user's UUID string.

        Returns:
            dict: Stats including counts, avg latency, and type breakdown.
        """
        try:
            user_uuid = uuid.UUID(user_id)
        except (ValueError, TypeError):
            return {}

        with self.database_session() as session:
            sent_total = (
                session.execute(
                    select(func.count(Pings.ping_id)).where(
                        and_(Pings.sender_id == user_uuid, Pings.is_sender == True)
                    )
                ).scalar()
                or 0
            )

            received_total = (
                session.execute(
                    select(func.count(Pings.ping_id)).where(
                        and_(
                            Pings.target_user_id == str(user_uuid),
                            Pings.is_sender == False,
                        )
                    )
                ).scalar()
                or 0
            )

            acked_count = (
                session.execute(
                    select(func.count(Pings.ping_id)).where(
                        and_(
                            Pings.sender_id == user_uuid,
                            Pings.is_sender == True,
                            Pings.status == "acked",
                        )
                    )
                ).scalar()
                or 0
            )

            avg_latency = session.execute(
                select(func.avg(Pings.latency_ms)).where(
                    and_(
                        Pings.sender_id == user_uuid,
                        Pings.is_sender == True,
                        Pings.status == "acked",
                        Pings.latency_ms.isnot(None),
                    )
                )
            ).scalar()

        return {
            "sent_total": sent_total,
            "received_total": received_total,
            "acked_count": acked_count,
            "timeout_count": sent_total - acked_count,
            "avg_latency_ms": round(float(avg_latency), 2) if avg_latency else None,
        }

    def delete_ping(self, ping_id: str, user_id: str) -> bool:
        """
        Delete a ping record if the caller is the sender or recipient.

        Args:
            ping_id (str): UUID of the ping to delete.
            user_id (str): UUID of the requesting user.

        Returns:
            bool: True if deleted, False if not found or unauthorized.
        """
        ping = self.get_ping(ping_id)
        if ping is None:
            return False

        if str(ping.sender_id) != user_id and ping.target_user_id != user_id:
            return False

        try:
            ping_uuid = uuid.UUID(ping_id)
        except (ValueError, TypeError):
            return False

        with self.database_session() as session:
            stmt = delete(Pings).where(Pings.ping_id == ping_uuid)
            result = session.execute(stmt)
            session.commit()
            return result.rowcount > 0

    def expire_stale_pings(self) -> int:
        """
        Transition all pings past their expiry time to "timeout" status.
        Called by the background task scheduler.

        Returns:
            int: Number of pings transitioned to timeout.
        """
        now = datetime.datetime.now(datetime.UTC)

        def _run() -> int:
            with self.database_session() as session:
                stmt = (
                    update(Pings)
                    .where(
                        and_(
                            Pings.expires_at <= now,
                            Pings.status.in_(["sent", "delivered"]),
                        )
                    )
                    .values(status="timeout")
                )
                result = session.execute(stmt)
                session.commit()
                count = result.rowcount
                if count:
                    logger.info(f"Expired {count} stale pings → 'timeout'")
                return count

        return _retry_on_disconnect(_run)

    # Chart Data Methods for Background Tasks
