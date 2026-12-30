"""Who is banned or timed out right now.

The audit log keeps what happened; this keeps how things stand, one row per person who was ever restricted. Working it
out from the log meant reading only its newest entries, so on a busy server an old ban stopped counting.
"""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import DateTime, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from pufferblow.database.tables.declarative_base import Base
from pufferblow.database.tables.uuid_type import SA_UUID


def _now() -> datetime:
    return datetime.now(UTC)


class MemberRestrictions(Base):
    """``banned_at`` is set while a ban stands. A timeout stands while ``timeout_until`` is in the future."""

    __tablename__ = "member_restrictions"

    user_id: Mapped[UUID] = mapped_column(SA_UUID(as_uuid=True), primary_key=True)
    banned_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    banned_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    ban_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    timeout_until: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    timeout_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    timeout_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_now, onupdate=_now
    )
