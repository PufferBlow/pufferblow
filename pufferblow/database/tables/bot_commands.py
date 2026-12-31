"""The slash commands a bot has registered."""

from __future__ import annotations

from sqlalchemy import JSON, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from pufferblow.database.tables.declarative_base import Base


class BotCommands(Base):
    __tablename__ = "bot_commands"

    bot_id: Mapped[str] = mapped_column(
        String, ForeignKey("bots.bot_id", ondelete="CASCADE"), primary_key=True
    )
    name: Mapped[str] = mapped_column(String, primary_key=True)
    description: Mapped[str] = mapped_column(String, nullable=False, default="")
    #: [{"name", "type", "description", "required"}], in the order the bot gave them.
    options: Mapped[list] = mapped_column(JSON(), nullable=False, default=list)
