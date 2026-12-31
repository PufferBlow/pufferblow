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
)
from sqlalchemy.orm import Mapped, mapped_column

from pufferblow.database.tables.declarative_base import Base
from pufferblow.database.tables.uuid_type import SA_UUID


class AccountEmails(Base):
    """A person has at most one verified address and one waiting to be verified.

    The address is encrypted with a key that is not in the database; ``lookup`` is a keyed hash of it, so that an
    address belongs to one account only.
    """

    __tablename__ = "account_emails"
    __table_args__ = (Index("uq_account_emails_address", "lookup", unique=True),)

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


class AccountsAwaitingEmail(Base):
    """A new account that may not sign in until its address is verified.

    Kept apart from the address: losing an unverified claim on an address must not lift the requirement.
    """

    __tablename__ = "accounts_awaiting_email"

    user_id: Mapped[UUID] = mapped_column(
        SA_UUID(as_uuid=True),
        ForeignKey("users.user_id", ondelete="CASCADE"),
        primary_key=True,
    )
