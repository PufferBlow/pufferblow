"""Notifications and who has muted what. Part of ``DatabaseHandler``."""

from __future__ import annotations

import datetime
from datetime import datetime as _datetime

from pufferblow.database.tables.notification_preferences import NotificationPreferences
from pufferblow.database.tables.notifications import Notifications


class DatabaseNotificationsMixin:
    """Notifications and who has muted what."""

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
