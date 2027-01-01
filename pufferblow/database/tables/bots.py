"""Bot identities."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import JSON, Boolean, DateTime, String
from sqlalchemy.orm import Mapped, mapped_column

from pufferblow.database.tables.declarative_base import Base


class Bots(Base):
    """A bot account, owned by a human user.

    The bot token is never stored. Only ``token_hash`` (a keyed SHA-256 digest)
    and a short non-secret ``token_prefix`` used to find the row are kept; the
    secret itself is shown once, when the bot is created.
    """

    __tablename__ = "bots"

    bot_id: Mapped[str] = mapped_column(String, primary_key=True, nullable=False)
    owner_user_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    #: Privilege names the bot is allowed to use, e.g. ["send_messages"]. Empty means nothing.
    scopes: Mapped[list] = mapped_column(JSON(), nullable=False, default=list)

    token_prefix: Mapped[str] = mapped_column(
        String, nullable=False, unique=True, index=True
    )
    token_hash: Mapped[str] = mapped_column(String, nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    #: When its connection was last heard from; NULL when it is not connected.
    seen_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    #: The channels it takes slash commands in; NULL for every channel it can post in.
    command_channels: Mapped[list | None] = mapped_column(
        JSON(none_as_null=True), nullable=True
    )
    #: Commands the owner has switched off, by name. Kept here and not on the command, since a bot replaces its
    #: commands each time it connects.
    disabled_commands: Mapped[list] = mapped_column(
        JSON(), nullable=False, default=list, server_default="[]"
    )
