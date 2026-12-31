"""Private answers to slash commands, kept for the one person each was meant for."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import DateTime, ForeignKey, Index, String
from sqlalchemy.dialects.postgresql import UUID as SA_UUID
from sqlalchemy.orm import Mapped, mapped_column

from pufferblow.database.tables.declarative_base import Base


class InteractionReplies(Base):
    __tablename__ = "interaction_replies"
    __table_args__ = (
        Index("ix_interaction_replies_reader", "user_id", "channel_id", "created_at"),
    )

    reply_id: Mapped[str] = mapped_column(String, primary_key=True)
    user_id: Mapped[UUID] = mapped_column(
        SA_UUID(as_uuid=True), ForeignKey("users.user_id", ondelete="CASCADE")
    )
    channel_id: Mapped[str] = mapped_column(
        String, ForeignKey("channels.channel_id", ondelete="CASCADE")
    )
    bot_id: Mapped[str] = mapped_column(
        String, ForeignKey("bots.bot_id", ondelete="CASCADE")
    )
    command: Mapped[str] = mapped_column(String, nullable=False)
    #: Encrypted (see ``DatabasePayloadMixin``).
    content: Mapped[str] = mapped_column(String, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC)
    )
