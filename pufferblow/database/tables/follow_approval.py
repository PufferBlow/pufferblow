"""People who decide who may follow them. A row means they do; without one, follows are accepted as they arrive."""

from __future__ import annotations

from sqlalchemy import String
from sqlalchemy.orm import Mapped, mapped_column

from pufferblow.database.tables.declarative_base import Base


class FollowApproval(Base):
    __tablename__ = "follow_approval"

    user_id: Mapped[str] = mapped_column(String(64), primary_key=True)
