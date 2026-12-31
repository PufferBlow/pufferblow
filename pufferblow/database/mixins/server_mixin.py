"""The server's own row and settings, and blocked addresses. Part of ``DatabaseHandler``."""

from __future__ import annotations

import datetime
from datetime import UTC
from typing import Any

from loguru import logger
from sqlalchemy import delete, select, update

from pufferblow.core.utils.current_date import date_in_gmt
from pufferblow.database.tables.blocked_ips import BlockedIPS
from pufferblow.database.tables.server import Server
from pufferblow.database.tables.server_settings import ServerSettings


class DatabaseServerMixin:
    """The server's own row and settings, and blocked addresses."""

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

    def save_blocked_ip_to_blocked_ips(self, blocked_ip: BlockedIPS) -> None:
        """Saves a BlockedIPS object to the blocked_ips table.

        Args:
            blocked_ip: A BlockedIPS object.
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
        """Fetch a list of blocked ips from the blocked_ips table.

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
        """Checks if a raw IP addresses is already in the `blocked_ips` table.

        Per-IP cached for 60s. We cache BOTH the positive ("yes,
        blocked") and the negative ("no, clean") so that legitimate
        traffic — which is the vast majority of `RateLimitingMiddleware`
        calls — also stops hitting Postgres on every request. The
        positive case is invalidated by `_invalidate_blocked_ip_cache`
        on the unblock path; the negative case is bounded by the 60s
        TTL (with jitter), so manually blocking an IP takes effect
        within a minute even if invalidation gets skipped.

        Args:
            ip: The raw ip address to check.

        Returns:
            bool: True if the ip address is already blocked, otherwise False.
        """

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
        """Increment the rejection counter on an existing blocked IP.

        Called from the rate-limit middleware every time a blocked IP
        makes another request and gets the 403. Best-effort — if the
        update fails (race with manual unblock, transient DB error,
        etc.) we swallow the exception because the security path
        already returned the rejection response and shouldn't be held
        up by audit accounting.

        Args:
            ip: The raw ip address that was rejected.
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
        """Deletes a blocked ip from the blocked_ips table, using either a BlockedIPS object or
        a raw ip address.

        Args:
            blocked_ip: A BlockedIPS object.
            ip: A raw ip address to delete from the database.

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
        """Creates a row in the server table.

        Args:
            server: The server object to create.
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
        # A real datetime: the column is a DateTime.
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
        """Fetches the server row from the server table.

        Memcache fast-path: the server row is a singleton that
        changes only when an operator runs `pufferblow setup
        --update-server`, but it's read on every dashboard load and
        every channel-list request. Caching it with the default TTL
        cuts those reads to about one per minute per worker.

        Returns:
            Server: A server table row object.
        """
        # The read of read paths: caching it keeps ~95% of the calls off Postgres.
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

        if server is not None:
            cache.set(_server_key(), server)

        return server

    def get_server_id(self) -> str:
        """Fetches the server id.

        Returns:
            str: The server's id.
        """
        server = self.get_server()

        return str(server.server_id)

    def get_server_members_count(self) -> int:
        """Fetches the members_count row from the server table.

        Returns:
            int: members_count value.
        """
        server = self.get_server()

        return server.members_count

    def update_server_members_count(self, n: int) -> None:
        """Update the members_count column in the server table.

        Args:
            n: By how much should members_count be increased (can be negative in case of decrease).
        """
        current_members_count = self.get_server_members_count()

        with self.database_session() as session:
            stmt = update(Server).values(members_count=current_members_count + n)

            session.execute(stmt)
            session.commit()
        self._invalidate_server_cache()

    def get_server_settings(self) -> ServerSettings | None:
        """Fetches the server settings row from the server_settings table.

        Cached with a two-tier strategy: the in-process LRU absorbs
        >99% of reads (this is hit by `RateLimitingMiddleware` on
        EVERY request), backed by memcache so a cold worker doesn't
        pay a Postgres roundtrip. Invalidated explicitly from
        `update_server_settings` so a settings change propagates the
        moment another worker re-reads from memcache (and within
        ~5 seconds for the worker that did the write — its own
        in-process tier carries the old value until then; acceptable
        for a settings change that is itself rare and operator-driven).

        Returns:
            ServerSettings: A server settings table row object.
            None: If table doesn't exist or there's an error.
        """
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
        """Update specific server settings in the server_settings table.

        Args:
            settings_updates: Dictionary of field names to new values.
                                   Keys should match ServerSettings column names.
        """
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

    def initialize_default_server_settings(self) -> None:
        """Initialize default server settings when the table exists."""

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
                max_image_size=15,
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
