from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from pufferblow.database.tables.declarative_base import Base
from pufferblow.database.tables.uuid_type import SA_UUID


class ActivityPubActor(Base):
    """ActivityPubActor class."""

    __tablename__ = "activitypub_actors"

    actor_id: Mapped[UUID] = mapped_column(
        SA_UUID(as_uuid=True), primary_key=True, default=uuid4
    )
    user_id: Mapped[UUID | None] = mapped_column(
        SA_UUID(as_uuid=True),
        ForeignKey("users.user_id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    actor_uri: Mapped[str] = mapped_column(
        String(512), unique=True, nullable=False, index=True
    )
    preferred_username: Mapped[str] = mapped_column(
        String(128), nullable=False, index=True
    )
    inbox_uri: Mapped[str] = mapped_column(String(512), nullable=False)
    outbox_uri: Mapped[str] = mapped_column(String(512), nullable=False)
    shared_inbox_uri: Mapped[str | None] = mapped_column(String(512), nullable=True)
    public_key_pem: Mapped[str] = mapped_column(Text, nullable=False)
    private_key_pem: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_local: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, index=True
    )
    fetched_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
        nullable=False,
    )


class ActivityPubFollow(Base):
    """ActivityPubFollow class."""

    __tablename__ = "activitypub_follows"
    __table_args__ = (
        # One row each way: following someone who follows you must not overwrite their follow.
        UniqueConstraint(
            "local_actor_uri",
            "remote_actor_uri",
            "direction",
            name="uq_ap_follow_direction",
        ),
    )

    follow_id: Mapped[UUID] = mapped_column(
        SA_UUID(as_uuid=True), primary_key=True, default=uuid4
    )
    local_actor_uri: Mapped[str] = mapped_column(
        String(512), nullable=False, index=True
    )
    remote_actor_uri: Mapped[str] = mapped_column(
        String(512), nullable=False, index=True
    )
    follow_activity_uri: Mapped[str | None] = mapped_column(
        String(512), nullable=True, unique=True
    )
    accepted: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False, index=True
    )
    # "outgoing" (the local actor follows the remote one, via send_follow) or
    # "incoming" (the remote actor follows the local one, via _handle_follow).
    # Without this, both directions produce the same (local_actor_uri,
    # remote_actor_uri) row shape and a followers/following split is
    # impossible to tell apart. See migrations/versions/0002_* for the
    # upgrade path on instances that predate this column.
    direction: Mapped[str] = mapped_column(
        String(16), default="incoming", server_default="incoming", nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
        nullable=False,
    )


class ActivityPubInboxActivity(Base):
    """ActivityPubInboxActivity class."""

    __tablename__ = "activitypub_inbox_activities"

    record_id: Mapped[UUID] = mapped_column(
        SA_UUID(as_uuid=True), primary_key=True, default=uuid4
    )
    activity_uri: Mapped[str] = mapped_column(
        String(512), nullable=False, unique=True, index=True
    )
    activity_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    actor_uri: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    target_actor_uri: Mapped[str | None] = mapped_column(
        String(512), nullable=True, index=True
    )
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    #: ``pending`` (being handled, or waiting to be retried), ``processed``, ``rejected`` or ``failed``. Only a
    #: processed activity counts as seen. Rows from before the queue existed were all handled.
    status: Mapped[str] = mapped_column(
        String(16), default="processed", server_default="processed", nullable=False
    )
    attempts: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0", nullable=False
    )
    next_attempt_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: The address the request came in on, which the handlers need again on a retry.
    base_url: Mapped[str | None] = mapped_column(String(512), nullable=True)


class ActivityPubOutboxActivity(Base):
    """ActivityPubOutboxActivity class."""

    __tablename__ = "activitypub_outbox_activities"

    record_id: Mapped[UUID] = mapped_column(
        SA_UUID(as_uuid=True), primary_key=True, default=uuid4
    )
    activity_uri: Mapped[str] = mapped_column(
        String(512), nullable=False, unique=True, index=True
    )
    activity_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    actor_uri: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    object_uri: Mapped[str | None] = mapped_column(
        String(512), nullable=True, index=True
    )
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )


class ActivityPubDelivery(Base):
    """One activity on its way to one inbox. The payload is cleared once the delivery is over."""

    __tablename__ = "activitypub_deliveries"

    delivery_id: Mapped[int] = mapped_column(
        Integer, primary_key=True, autoincrement=True
    )
    activity_uri: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    activity_type: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_uri: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    inbox_url: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)
    #: ``pending``, ``delivered`` or ``failed``.
    status: Mapped[str] = mapped_column(
        String(16), default="pending", nullable=False, index=True
    )
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    next_attempt_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
        nullable=False,
    )
