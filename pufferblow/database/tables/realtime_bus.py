"""What the workers of one server share so a realtime event reaches everyone, whichever worker handled the request.

Also here, because every worker must see the same thing: ``RealtimeConnection`` (which worker holds how many of a person's
sockets, so "is this person still connected" is one answer, not one per worker) and the direct-message call tables
(``DmCallLive``, ``DmCallFinished``, ``DmCallRecent``): a call is started on one worker and answered on another.

``RealtimeMeta`` holds the one ``epoch`` every worker uses on its frames (clients resynchronise when it changes, so it
must be the same in all of them). ``RealtimeSpool`` holds the occasional frame too big to travel inside a Postgres
notification (about 8 kB); the notification carries its id and the receivers read it from here.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import JSON, BigInteger, Boolean, DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from pufferblow.database.tables.declarative_base import Base


class RealtimeMeta(Base):
    __tablename__ = "realtime_meta"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(String(255), nullable=False)


class RealtimeSpool(Base):
    __tablename__ = "realtime_spool"

    spool_id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"),
        primary_key=True,
        autoincrement=True,
    )
    frame: Mapped[dict] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
        index=True,
    )


def _now() -> datetime:
    return datetime.now(UTC)


class RealtimeConnection(Base):
    """How many sockets of one person a worker holds. Rows older than a short while belong to a worker that is gone."""

    __tablename__ = "realtime_connections"

    worker_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(String(64), primary_key=True, index=True)
    connections: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    beat_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_now, index=True
    )


class DmCallLive(Base):
    """A direct-message call that is ringing or in progress."""

    __tablename__ = "dm_calls_live"

    call_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    caller_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    callee_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    #: ``ringing`` or ``accepted``.
    status: Mapped[str] = mapped_column(String(12), nullable=False)
    #: False when the callee was never rung (already on a call).
    delivered: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_now
    )
    accepted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class DmCallFinished(Base):
    """A call that ended, waiting for its line in the conversation (whichever worker looks first writes it)."""

    __tablename__ = "dm_calls_finished"

    finished_id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"),
        primary_key=True,
        autoincrement=True,
    )
    call_id: Mapped[str] = mapped_column(String(36), nullable=False)
    caller_id: Mapped[str] = mapped_column(String(64), nullable=False)
    callee_id: Mapped[str] = mapped_column(String(64), nullable=False)
    outcome: Mapped[str] = mapped_column(String(12), nullable=False)
    duration_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    ended_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_now
    )
    logged: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, index=True
    )


class DmCallRecent(Base):
    """When a person last rang another, for the cooldown between rings."""

    __tablename__ = "dm_calls_recent"

    caller_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    callee_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_now
    )
