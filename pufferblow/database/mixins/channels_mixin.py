"""Channels and who is in them. Part of ``DatabaseHandler``."""

from __future__ import annotations

from loguru import logger
from sqlalchemy import delete, func, select, update

from pufferblow.core.logger.msgs import info
from pufferblow.database.tables.channels import Channels


class DatabaseChannelsMixin:
    """Channels and who is in them."""

    def fetch_channels(self, user_id: str) -> list[tuple[Channels]]:
        """Fetch a list of all the available channels, which
        depends on the user. If he is not the server owner
        or an admin then the private channels won't be returned

        Args:
            user_id: The user's `user_id`.

        Returns:
            list[tuple[Channels]]: `Channels` table objects.
        """
        channels_metadata = None

        with self.database_session() as session:
            stmt = select(Channels)

            channels_metadata = session.execute(stmt).fetchall()

        return channels_metadata

    def get_channels_names(self) -> list[str]:
        """Fetch a list of `channel_name`s from
        the `channels` table in the database

        Returns:
            list[str]: A list of `channel_name`s.
        """
        channels_names = None

        with self.database_session() as session:
            stmt = select(Channels.channel_name)

            channels_names = session.execute(stmt).fetchall()

        return [channel_name[0] for channel_name in channels_names]

    def create_new_channel(self, user_id: str, channel: Channels) -> None:
        """Create a new `channel` in the server

        Args:
            user_id: The user's `user_id` (The server owner have the right to create channels).
            channel: A `Channels` object.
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
        """Fetch the metadata of a `channel` from
        the `channels` table in the database

        Cached for ~5 minutes per channel_id. Every send_message,
        load_messages, reaction add/remove, and permission check
        funnels through this method 1-2 times; caching it removes a
        Postgres roundtrip from every message-shaped request. The
        cached row is detached from its session so it can be re-used
        across sessions without `DetachedInstanceError`.

        Args:
            channel_id: The channel's `channel_id`.

        Returns:
            Channels: A `Channels` table object.
            None: If the channel doesn't exists.
        """
        from pufferblow.core.cache.memcache import channel_key, get_cache

        cache = get_cache(self.config)
        key = channel_key(str(channel_id))
        cached = cache.get(key)
        if cached is not None:
            # Sentinel `False` => "we tried, the channel does not
            # exist". Cache the negative so repeated probes for a
            # missing channel don't hammer Postgres.
            return None if cached is False else cached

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
        """Delete a `channel` from the `channels` table
        in the database

        Args:
            channel_id: The channel's `channel_id`.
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
        outside_stickers: bool | None = None,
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
            if outside_stickers is not None:
                channel.outside_stickers = outside_stickers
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
        """Add a `user` to a private channel

        Args:
            to_add_user_id: The user's `user_id`.
            channel_id: The channel's `channel_id`.
        """
        with self.database_session() as session:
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
        """Remove a `user` from a private channel

        Args:
            to_remove_user_id: The user's `user_id`.
            channel_id: The channel's `channel_id`.
        """
        with self.database_session() as session:
            session.execute(
                self._remove_channel_member_statement(channel_id, to_remove_user_id)
            )

            session.commit()

        self._invalidate_channel_cache(channel_id)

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
        self._invalidate_channel_cache(channel_id)
