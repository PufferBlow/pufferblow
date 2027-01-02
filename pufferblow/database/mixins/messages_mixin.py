"""Messages, reactions, read history and direct-message conversations. Part of ``DatabaseHandler``."""

from __future__ import annotations

import datetime
import uuid
from types import SimpleNamespace

from sqlalchemy import and_, delete, func, or_, select, update

from pufferblow.core.security import search_index
from pufferblow.core.utils.current_date import date_in_gmt
from pufferblow.database.schema import search_index as search_index_schema
from pufferblow.database.tables.channel_organization import PinnedMessages
from pufferblow.database.tables.channels import Channels
from pufferblow.database.tables.dm_conversation_settings import DmConversationSettings
from pufferblow.database.tables.keys import Keys
from pufferblow.database.tables.message_reactions import (
    BotMessageReactions,
    MessageReactions,
)
from pufferblow.database.tables.message_read_history import MessageReadHistory
from pufferblow.database.tables.messages import Messages
from pufferblow.database.tables.users import Users


class DatabaseMessagesMixin:
    """Messages, reactions, read history and direct-message conversations."""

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
            user_id: The user's `user_id`.

        Returns:
            list[str]: Up to `READ_HISTORY_CACHE_LIMIT` newest
            `message_id`s read by this user.
        """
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

    def update_message_hash(self, message_id: str, hashed_message: str) -> None:
        """Updates the message's hashed content

        Args:
            message_id: The message's `message_id`.
            hashed_message: The encrypted hashed message content.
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

    def update_message_body(
        self,
        message_id: str,
        new_hashed_message: str,
        new_search_text: str | None,
        edit_count: int,
        last_edited_at,
        encrypted: dict | None = None,
    ) -> None:
        """Patch a message's body + edit metadata in one statement.

        Touches:
          * ``hashed_message`` — the new ciphertext
          * ``edit_count`` — bumped by the manager before this call
          * ``last_edited_at`` — current timestamp
          * ``search_tokens`` — made again from ``new_search_text``
          * ``encrypted`` — the sealed message, for one that is
        """
        with self.database_session() as session:
            session.execute(
                update(Messages)
                .where(Messages.message_id == message_id)
                .values(
                    hashed_message=new_hashed_message,
                    edit_count=edit_count,
                    last_edited_at=last_edited_at,
                    encrypted=encrypted,
                )
            )
            self._index_message(session, message_id, new_search_text)
            session.commit()

    def _index_message(self, session, message_id: str, search_text: str | None) -> None:
        """Set a message's search tokens. An empty text gives an empty entry, which is not the same as none."""
        session.execute(
            search_index_schema.SET_TOKENS,
            {"id": message_id, "tokens": search_index.tokens(search_text or "")},
        )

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
        """Decrypt-and-scan search, for searches that have filters and no words.

        A search with words uses `find_messages_by_words`. This pulls up to `scan_limit` most recent rows by
        `(channel_id, sent_at DESC)` for the caller to decrypt and filter.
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

    def find_messages_by_words(
        self,
        *,
        channel_id: str,
        query_text: str,
        limit: int,
        conversation: bool = False,
    ) -> list[tuple]:
        """The newest messages that have every word of the query, found through the GIN index.

        Args:
            channel_id: The channel's id, or the conversation's.
            query_text: What to look for. Only whole words match.
            limit: How many to return at most (100 at most).
            conversation: ``channel_id`` is a direct-message conversation's.

        Returns:
            list[tuple]: ``(message_row, user_row)`` pairs, newest first.
        """
        words = search_index.tokens(query_text)
        if not words:
            return []
        column = Messages.conversation_id if conversation else Messages.channel_id
        stmt = (
            select(Messages, Users)
            .join(Users, Messages.sender_id == Users.user_id, isouter=True)
            .where(
                column == channel_id,
                Messages.search_tokens.bool_op("@@")(
                    func.to_tsquery("simple", " & ".join(words))
                ),
            )
            .order_by(Messages.sent_at.desc(), Messages.message_id.desc())
            .limit(max(1, min(int(limit), 100)))
        )
        with self.database_session() as session:
            return [(row[0], row[1]) for row in session.execute(stmt).fetchall()]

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

        2. `search_tokens` is set from the message's plaintext; see `core/security/search_index.py`.
        """

        with self.database_session() as session:
            if isinstance(message.sent_at, str):
                try:
                    normalized_sent_at = message.sent_at.replace("Z", "+00:00")
                    message.sent_at = datetime.datetime.fromisoformat(
                        normalized_sent_at
                    )
                except ValueError:
                    message.sent_at = datetime.datetime.now(datetime.UTC)

            # On Postgres the array append is intentionally removed —
            # see the docstring above.

            session.add(message)
            session.commit()

            # The searchable text (body and attachment names) is carried on the transient `raw_message`; only
            # hashes of its words are stored.
            self._index_message(
                session, message.message_id, getattr(message, "raw_message", None)
            )
            session.commit()

    def save_direct_message(self, message: Messages) -> None:
        """
        Save a direct message with no channel linkage.
        """
        with self.database_session() as session:
            session.add(message)
            session.flush()
            self._index_message(
                session, message.message_id, getattr(message, "raw_message", None)
            )
            session.commit()

    def get_message_metadata(self, message_id: str) -> Messages | None:
        """Fetch the message's metadata based on its `message_id`

        Args:
            message: The message's `message_id`.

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
        """Add a message to the `viewed_messages_ids` column in the `message_read_history`
        table in the database

        Args:
            auth_token: The user's `auth_token`.
            channel_id: The channel's `channel_id`.
            message_id: "The message's `message_id` that should added to the `viewed_messages_ids` column for this user.
        """
        updated_at = datetime.datetime.now(datetime.UTC)
        read_history_user_id = user_id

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
        read_history_user_id = user_id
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
        """Delete a message from a channel, and remove this message's
        `message_id` from the `messages_ids` of this channel

        Args:
            message_id: The message's `message_id`.
            channel_id: The channel's `channel_id`.
        """
        with self.database_session() as session:
            stmts = [
                delete(Messages).where(Messages.message_id == message_id),
                delete(Keys).where(Keys.message_id == message_id),
                delete(PinnedMessages).where(PinnedMessages.message_id == message_id),
            ]

            stmts.insert(
                0,
                update(Channels)
                .where(Channels.channel_id == channel_id)
                .values(
                    messages_ids=func.array_remove(Channels.messages_ids, message_id)
                ),
            )

            for stmt in stmts:
                session.execute(stmt)

            session.commit()
