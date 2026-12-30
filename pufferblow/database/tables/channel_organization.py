"""What channels carry besides messages: categories, pins, and when each person last spoke (for slow mode)."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import DateTime, Float, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from pufferblow.database.tables.declarative_base import Base


class ChannelCategories(Base):
    """A named group of channels ("Information", "Community"). Instance-wide; channels point at one."""

    __tablename__ = "channel_categories"

    category_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    name: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    #: Order among categories, smallest first.
    position: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    #: ``"text"`` or ``"voice"`` on the category that new channels of that type land in, so it survives being renamed.
    default_for: Mapped[str | None] = mapped_column(String(8), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    def to_dict(self) -> dict:
        return {
            "category_id": self.category_id,
            "name": self.name,
            "position": self.position,
            "default_for": self.default_for,
        }


class PinnedMessages(Base):
    """A message pinned in its channel."""

    __tablename__ = "pinned_messages"

    channel_id: Mapped[str] = mapped_column(String, primary_key=True)
    message_id: Mapped[str] = mapped_column(String, primary_key=True)
    pinned_by: Mapped[str] = mapped_column(String, nullable=False)
    pinned_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


class ChannelSlowMode(Base):
    """When someone last sent a message in a channel that has slow mode on.

    Kept apart from ``messages`` because a client may choose a message's ``sent_at``, and deleting a message
    must not end the wait.
    """

    __tablename__ = "channel_slow_mode"

    channel_id: Mapped[str] = mapped_column(
        String, ForeignKey("channels.channel_id", ondelete="CASCADE"), primary_key=True
    )
    #: The principal's id: a user, or ``bot:<id>``.
    sender_id: Mapped[str] = mapped_column(String, primary_key=True)
    #: Seconds since the epoch, by the server's clock.
    last_sent_at: Mapped[float] = mapped_column(Float, nullable=False)
