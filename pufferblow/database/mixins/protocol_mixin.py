"""Persistence for command idempotency and bot identities."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy.exc import IntegrityError

from pufferblow.database.tables.bot_commands import BotCommands
from pufferblow.database.tables.bots import Bots
from pufferblow.database.tables.channel_event_seq import ChannelEventSeq
from pufferblow.database.tables.command_idempotency import CommandIdempotency
from pufferblow.database.tables.interaction_replies import InteractionReplies

#: A ``pending`` reservation older than this belongs to a command whose process died.
PENDING_TAKEOVER_AFTER = timedelta(seconds=60)


def _aware(value: datetime) -> datetime:
    """Treat a time without a zone as UTC."""
    return value if value.tzinfo else value.replace(tzinfo=UTC)


class DatabaseProtocolMixin:
    # ── event sequence high-water marks ────────────────────────

    def get_channel_event_high_water(self, channel_id: str) -> int:
        """The highest sequence number reserved for a channel's events so far (0 if none)."""
        with self.database_session() as session:
            row = session.get(ChannelEventSeq, str(channel_id))
            return int(row.high_water) if row is not None else 0

    def set_channel_event_high_water(self, channel_id: str, high_water: int) -> None:
        """Record a new high-water mark. It only ever moves up."""
        with self.database_session() as session:
            row = session.get(ChannelEventSeq, str(channel_id))
            if row is None:
                session.add(
                    ChannelEventSeq(
                        channel_id=str(channel_id), high_water=int(high_water)
                    )
                )
            elif int(high_water) > int(row.high_water):
                row.high_water = int(high_water)
            session.commit()

    # ── idempotency ────────────────────────────────────────────

    def reserve_idempotency_key(
        self, principal_id: str, operation: str, key: str
    ) -> tuple[str, dict | None]:
        """Claim a key before running a mutation.

        Returns ``(state, stored_result)`` where state is:

        * ``"reserved"``   this caller owns the key and must run the command.
        * ``"completed"``  a previous run finished; ``stored_result`` is its result.
        * ``"in_progress"`` another run is still going; try again shortly.
        """
        now = datetime.now(UTC)
        with self.database_session() as session:
            row = session.get(CommandIdempotency, (principal_id, operation, key))
            if row is None:
                session.add(
                    CommandIdempotency(
                        principal_id=principal_id,
                        operation=operation,
                        key=key,
                        status="pending",
                        created_at=now,
                        updated_at=now,
                    )
                )
                try:
                    session.commit()
                    return "reserved", None
                except IntegrityError:
                    # Lost a race with a concurrent identical command.
                    session.rollback()
                    row = session.get(
                        CommandIdempotency, (principal_id, operation, key)
                    )
                    if row is None:
                        return "in_progress", None

            if row.status == "completed":
                return "completed", row.result

            if now - _aware(row.updated_at) > PENDING_TAKEOVER_AFTER:
                row.updated_at = now
                session.commit()
                return "reserved", None
            return "in_progress", None

    def complete_idempotency_key(
        self, principal_id: str, operation: str, key: str, result: dict
    ) -> None:
        with self.database_session() as session:
            row = session.get(CommandIdempotency, (principal_id, operation, key))
            if row is None:
                return
            row.status = "completed"
            row.result = result
            row.updated_at = datetime.now(UTC)
            session.commit()

    def release_idempotency_key(
        self, principal_id: str, operation: str, key: str
    ) -> None:
        """Forget a reservation whose command failed, so the client can retry for real."""
        with self.database_session() as session:
            row = session.get(CommandIdempotency, (principal_id, operation, key))
            if row is not None and row.status == "pending":
                session.delete(row)
                session.commit()

    def purge_idempotency_keys(
        self, older_than: timedelta = timedelta(hours=24)
    ) -> int:
        cutoff = datetime.now(UTC) - older_than
        with self.database_session() as session:
            deleted = (
                session.query(CommandIdempotency)
                .filter(CommandIdempotency.created_at < cutoff)
                .delete()
            )
            session.commit()
            return int(deleted or 0)

    # ── bots ───────────────────────────────────────────────────

    def insert_bot(self, bot: Bots) -> None:
        with self.database_session() as session:
            session.add(bot)
            session.commit()

    def get_bot_by_prefix(self, token_prefix: str) -> Bots | None:
        with self.database_session() as session:
            row = session.query(Bots).filter(Bots.token_prefix == token_prefix).first()
            if row is not None:
                session.expunge(row)
            return row

    def get_bot(self, bot_id: str) -> Bots | None:
        with self.database_session() as session:
            row = session.get(Bots, bot_id)
            if row is not None:
                session.expunge(row)
            return row

    def list_bots(self) -> list[Bots]:
        """Every bot, newest first (revoked ones included, flagged by ``revoked_at``)."""
        with self.database_session() as session:
            rows = session.query(Bots).order_by(Bots.created_at.desc()).all()
            for row in rows:
                session.expunge(row)
            return rows

    def update_bot(self, bot_id: str, **fields) -> None:
        """Set columns of a bot's row."""
        with self.database_session() as session:
            row = session.get(Bots, bot_id)
            for name, value in fields.items():
                setattr(row, name, value)
            session.commit()

    def set_bot_seen(self, bot_id: str, seen_at: datetime | None) -> None:
        with self.database_session() as session:
            row = session.get(Bots, bot_id)
            if row is not None:
                row.seen_at = seen_at
                session.commit()

    def replace_bot_commands(
        self, bot_id: str, commands: list[dict], channels: list[str] | None
    ) -> None:
        with self.database_session() as session:
            session.query(BotCommands).filter(BotCommands.bot_id == bot_id).delete()
            session.add_all(BotCommands(bot_id=bot_id, **each) for each in commands)
            session.get(Bots, bot_id).command_channels = channels
            session.commit()

    def get_bot_command(self, bot_id: str, name: str) -> BotCommands | None:
        with self.database_session() as session:
            row = session.get(BotCommands, (bot_id, name))
            if row is not None:
                session.expunge(row)
            return row

    def list_bot_commands(self) -> list[tuple[Bots, BotCommands]]:
        """Every registered command with its bot, by command name."""
        with self.database_session() as session:
            rows = (
                session.query(Bots, BotCommands)
                .join(BotCommands, BotCommands.bot_id == Bots.bot_id)
                .order_by(BotCommands.name, Bots.name)
                .all()
            )
            session.expunge_all()
            return [(bot, command) for bot, command in rows]

    def add_interaction_reply(self, reply: InteractionReplies) -> None:
        """Store a private answer, its text encrypted."""
        reply.content = self.seal_payload(reply.content)
        with self.database_session() as session:
            session.add(reply)
            session.commit()

    def list_interaction_replies(
        self, user_id: str, channel_id: str, limit: int
    ) -> list[tuple[InteractionReplies, str]]:
        """This person's newest private answers in a channel, oldest first, each with its bot's name."""
        with self.database_session() as session:
            rows = (
                session.query(InteractionReplies, Bots.name)
                .join(Bots, Bots.bot_id == InteractionReplies.bot_id)
                .filter(
                    InteractionReplies.user_id == UUID(str(user_id)),
                    InteractionReplies.channel_id == channel_id,
                )
                .order_by(InteractionReplies.created_at.desc())
                .limit(limit)
                .all()
            )
            session.expunge_all()
        for reply, _ in rows:
            reply.content = self.open_payload(reply.content)
        return [(reply, name) for reply, name in reversed(rows)]

    def revoke_bot(self, bot_id: str) -> bool:
        with self.database_session() as session:
            row = session.get(Bots, bot_id)
            if row is None or row.revoked_at is not None:
                return False
            row.revoked_at = datetime.now(UTC)
            row.enabled = False
            session.commit()
            return True
