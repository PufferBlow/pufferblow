"""Codes that let someone set a new password without the old one (see ``services/auth/account_recovery.py``)."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import DateTime, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from pufferblow.database.tables.declarative_base import Base
from pufferblow.database.tables.uuid_type import SA_UUID


class AccountRecoveryCodes(Base):
    """One single-use code. Only its hash is kept.

    ``kind`` is ``recovery`` for the codes a person keeps, or ``reset`` for one the server owner (or the operator)
    issued, which expires.
    """

    __tablename__ = "account_recovery_codes"

    code_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[UUID] = mapped_column(
        SA_UUID(as_uuid=True),
        ForeignKey("users.user_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    kind: Mapped[str] = mapped_column(String(8), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC)
    )
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
