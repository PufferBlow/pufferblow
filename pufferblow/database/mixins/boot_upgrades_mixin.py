"""Bringing a database made by an older release up to date, at every start.

``create_all`` only creates missing tables, so anything else an existing database needs is a step here. Each step is
safe to run again. They run in the order listed in ``_upgrade_older_database``. Newer schema changes are Alembic
revisions instead (see ``database/schema/upgrade.py``).
"""

from __future__ import annotations

from collections.abc import Callable
from types import ModuleType

from loguru import logger
from sqlalchemy import inspect, text

from pufferblow.database.schema import (
    bus_setup,
    db_rules,
    join_access,
    live_privileges,
    member_restrictions,
    retire_admin,
)


class DatabaseBootUpgradesMixin:
    """Upgrade steps run by ``DatabaseHandler.setup_tables``."""

    def _add_upload_limit_columns(self) -> None:
        """Runs before anything reads the settings row, unlike the steps below."""
        with self.database_engine.begin() as conn:
            for column, megabytes in (
                ("max_document_size", 50),
                ("max_audio_size", 50),
                ("max_total_attachment_size", 200),
            ):
                conn.execute(
                    text(
                        f"ALTER TABLE server_settings ADD COLUMN IF NOT EXISTS {column} "
                        f"INTEGER NOT NULL DEFAULT {megabytes}"
                    )
                )

    def _upgrade_older_database(self) -> None:
        # (what it is, the step, whether the server may start if it fails)
        steps = (
            ("appearance columns", self._apply_appearance_column_migration, False),
            ("blocked IP counters", self._apply_blocked_ips_counter_migration, False),
            ("image placeholder column", self._apply_lqip_column_migration, True),
            ("default avatars and banners", self._backfill_appearance_defaults, True),
            ("server id as host_port", self._apply_server_id_domain_migration, True),
            (
                "message search and paging",
                self._apply_messages_scaleout_migration,
                True,
            ),
            ("stickers", self._apply_stickers_migration, True),
            ("message edit columns", self._apply_message_edit_columns_migration, True),
            ("bot message authors", self._apply_bot_message_authoring_migration, True),
            ("join modes and invitations", self._schema_step(join_access), True),
            ("cache change triggers", self._schema_step(bus_setup), True),
            ("database rules", self._schema_step(db_rules), True),
            ("retiring the Admin role", self._schema_step(retire_admin), True),
            ("unused privileges", self._schema_step(live_privileges), True),
            # If this one fails, earlier bans and timeouts may not hold.
            ("bans and timeouts", self._schema_step(member_restrictions), True),
            ("disappearing messages", self._apply_disappearing_dms_migration, True),
        )
        for name, step, optional in steps:
            try:
                step()
            except Exception as exc:
                logger.error("Database upgrade step '{}' failed: {}", name, exc)
                if not optional:
                    raise

    def _schema_step(self, module: ModuleType) -> Callable[[], None]:
        """A step that lives in its own ``database/schema`` module."""

        def run() -> None:
            with self.database_engine.begin() as conn:
                module.apply(conn)

        return run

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
        is safe to run on every boot.
        """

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
            clause = col_clause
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
             length expansions (no table rewrite).

        Skipped silently on instances that don't have the tables yet
        (test path with ``postgresql_only_tables``).
        """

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
                        # Other databases: just copy the filename.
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
        # We don't bother inspecting the current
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
        a column that already exists is skipped.

        ``edit_count`` defaults to 0 so legacy rows backfill in a
        single statement with no NULLs to worry about; the client
        treats ``0`` as "never edited."
        """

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
        for col_name, col_clause in columns:
            if col_name in existing:
                continue
            clause = col_clause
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

        Idempotent: a column that already exists is skipped, so
        this is safe to run on every boot.
        """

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
        from sqlalchemy import select, update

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
            # Already widened, or the column is missing: both are fine.
            # Log at debug level so it doesn't look like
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
        """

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
