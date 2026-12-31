"""The email address of an account (see ``services/auth/account_email.py``)."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    LargeBinary,
    String,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from pufferblow.database.tables.declarative_base import Base
from pufferblow.database.tables.uuid_type import SA_UUID


class AccountEmails(Base):
    """A person has at most one verified address and one waiting to be verified.

    The address is encrypted with a key that is not in the database; ``lookup`` is a keyed hash of it, so that one
    address can be verified on one account only.
    """

    __tablename__ = "account_emails"
    __table_args__ = (
        Index(
            "uq_account_emails_verified_address",
            "lookup",
            unique=True,
            postgresql_where=text("verified"),
        ),
    )

    user_id: Mapped[UUID] = mapped_column(
        SA_UUID(as_uuid=True),
        ForeignKey("users.user_id", ondelete="CASCADE"),
        primary_key=True,
    )
    verified: Mapped[bool] = mapped_column(Boolean, primary_key=True, default=False)
    nonce: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    address: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    lookup: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC)
    )
