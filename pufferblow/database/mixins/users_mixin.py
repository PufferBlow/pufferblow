"""Accounts and profiles. Part of ``DatabaseHandler``."""

from __future__ import annotations

import base64
import datetime
import uuid
from datetime import datetime as _datetime

from loguru import logger
from sqlalchemy import func, select, update

from pufferblow.core.logger.msgs import debug, info
from pufferblow.core.security.password_digest import hash_password
from pufferblow.database.mixins.query_helpers import _as_uuid
from pufferblow.database.tables.auth_tokens import AuthTokens
from pufferblow.database.tables.message_read_history import MessageReadHistory
from pufferblow.database.tables.users import Users


class DatabaseUsersMixin:
    """Accounts and profiles."""

    def sign_up(self, user_data: Users) -> None:
        """Sign up a new user

        Args:
            user_data: A `Users` object.
        """
        logger.debug(
            debug.DEBUG_SIGN_UP_USER_START(
                user_id=user_data.user_id, username=user_data.username
            )
        )

        with self.database_session() as session:
            # Add user first
            session.add(user_data)
            session.flush()  # Ensure user is inserted first

            message_read_history = MessageReadHistory(
                user_id=user_data.user_id,
                viewed_messages_ids=[],
            )
            session.add(message_read_history)

            # Nobody signs in as someone who is only known from another server, so they have no password at all.
            user_data.password = (
                ""
                if user_data.membership_status == "remote"
                else hash_password(user_data.password)
            )
            # Encrypt auth token and create key
            enc_auth_token_data, auth_token_key = self.encrypt_manager.encrypt(
                user_data.auth_token
            )
            enc_auth_token = base64.b64encode(enc_auth_token_data).decode("ascii")

            auth_token_key.user_id = user_data.user_id
            auth_token_key.associated_to = "auth_token"
            session.add(auth_token_key)

            # Update user with encrypted data
            user_data.auth_token = enc_auth_token
            session.merge(user_data)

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
        """Fetch metadata about a user based on
        the user_id or the username from the database

        Memcache fast-path: when looking up by `user_id` we consult
        the cache first and write the row back on a miss. Lookups by
        `username` go straight to the DB — usernames are rarely the
        primary key path (sign-in is the main caller), and cache keys
        would collide with the by-id entries unless we also stored a
        secondary index.

        Args:
            user_id: The user's `user_id`.
            username: The user's username.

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
        cache = None
        cache_key = None
        if normalized_user_id is not None and username is None:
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
        """Counts the number of users signed up on the server"""
        users_number: int = None

        with self.database_session() as session:
            users_number = session.query(func.count(Users.user_id)).scalar()

        return users_number

    def get_users_id(self) -> list:
        """Fetch a list of all the used `user_id`s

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

    def username_exists(self, username: str, *, ignore_case: bool = False) -> bool:
        """Whether an account has this name. One indexed lookup, not a read of every name."""
        if ignore_case:
            matches = func.lower(Users.username) == username.lower()
        else:
            matches = Users.username == username
        with self.database_session() as session:
            return (
                session.scalar(select(Users.user_id).where(matches).limit(1))
                is not None
            )

    def update_username(self, user_id: str, new_username: str) -> None:
        """Update the `username` for a user

        Args:
            user_id: The user's `user_id`.
            new_username: The new `username` for the user.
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
        self._invalidate_user_cache(user_id)

    def update_user_status(self, user_id: str, status: str) -> None:
        """Updates the user's status

        Args:
            status: The user's canonical status value.
            last_seen: Last seen time in GMT (in case the status="offline").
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

    def update_user_password(self, user_id: str, password_digest: str) -> None:
        """Updates the user's password

        Args:
            user_id: The user's `user_id`.
            password_digest: The digest of the new `password`.
        """
        updated_at = datetime.datetime.now(datetime.UTC)

        with self.database_session() as session:
            stmt = (
                update(Users)
                .values(password=password_digest, updated_at=updated_at)
                .where(Users.user_id == user_id)
            )

            session.execute(stmt)

            session.commit()
        self._invalidate_user_cache(user_id)

    def update_user_about(self, user_id: str, new_about: str) -> None:
        """Updates the user's about section

        Args:
            user_id: The user's `user_id`.
            new_about: The new about text.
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
        self._invalidate_user_cache(user_id)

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
