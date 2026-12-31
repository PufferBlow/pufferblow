"""The server as a community other software can follow (the ActivityPub ``Group``), and who followed it.

Members who joined with a Pufferblow identity are not here; they are ordinary members. A row in
``community_followers`` is someone on other software who asked to join with a ``Follow``.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, String
from sqlalchemy.orm import Mapped, mapped_column

from pufferblow.database.tables.declarative_base import Base


class CommunitySettings(Base):
    """One row: whether the server can be followed, and by what name."""

    __tablename__ = "community_settings"

    settings_id: Mapped[str] = mapped_column(
        String(16), primary_key=True, default="global"
    )
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    name: Mapped[str] = mapped_column(String(32), nullable=False, default="community")


class CommunityFollowers(Base):
    """``state`` is ``pending`` (waits for a moderator), ``member``, or ``removed`` (kicked or banned)."""

    __tablename__ = "community_followers"

    actor_uri: Mapped[str] = mapped_column(String(512), primary_key=True)
    user_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    follow_id: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    state: Mapped[str] = mapped_column(String(10), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC)
    )
