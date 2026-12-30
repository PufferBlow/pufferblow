"""Persistence for the federation queues: deliveries going out and activities coming in.

A row is claimed by moving its ``next_attempt_at`` into the future with an update that only succeeds if the row is
still due, so several server processes can share a queue. A claim that is never finished (a crashed process) simply
becomes due again.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import and_, delete, exists, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import aliased

from pufferblow.database.tables.activitypub import (
    ActivityPubDelivery,
    ActivityPubInboxActivity,
)
from pufferblow.database.tables.messages import Messages
from pufferblow.database.tables.pings import Pings

_Inbox = ActivityPubInboxActivity
_Delivery = ActivityPubDelivery


class DatabaseDeliveryMixin:
    """Queue rows for ``federation/activitypub/delivery.py``."""

    # ─── Outgoing ───

    def enqueue_delivery(
        self,
        *,
        activity_uri: str,
        activity_type: str,
        actor_uri: str,
        inbox_url: str,
        payload_json: str,
        now: datetime,
    ) -> None:
        """Queue one activity for one inbox."""
        with self.database_session() as session:
            session.add(
                _Delivery(
                    activity_uri=activity_uri,
                    activity_type=activity_type,
                    actor_uri=actor_uri,
                    inbox_url=inbox_url,
                    payload_json=self.seal_payload(payload_json),
                    next_attempt_at=now,
                )
            )
            session.commit()

    def due_deliveries(
        self, now: datetime, limit: int = 20
    ) -> list[ActivityPubDelivery]:
        """Deliveries to try now. Only the oldest waiting one per sender and inbox, so they arrive in order."""
        earlier = aliased(_Delivery)
        blocked = exists().where(
            and_(
                earlier.status == "pending",
                earlier.inbox_url == _Delivery.inbox_url,
                earlier.actor_uri == _Delivery.actor_uri,
                earlier.delivery_id < _Delivery.delivery_id,
            )
        )
        stmt = (
            select(_Delivery)
            .where(
                _Delivery.status == "pending",
                _Delivery.next_attempt_at <= now,
                ~blocked,
            )
            .order_by(_Delivery.delivery_id)
            .limit(limit)
        )
        with self.database_session() as session:
            return list(session.execute(stmt).scalars().all())

    def claim_delivery(self, delivery_id: int, now: datetime, until: datetime) -> bool:
        """Take a due delivery for this process."""
        stmt = (
            update(_Delivery)
            .where(
                _Delivery.delivery_id == delivery_id,
                _Delivery.status == "pending",
                _Delivery.next_attempt_at <= now,
            )
            .values(next_attempt_at=until)
        )
        with self.database_session() as session:
            claimed = session.execute(stmt).rowcount == 1
            session.commit()
            return claimed

    def finish_delivery(
        self,
        delivery_id: int,
        *,
        status: str,
        attempts: int,
        error: str | None = None,
        next_attempt_at: datetime | None = None,
    ) -> None:
        """Record how an attempt went. A finished delivery no longer keeps the message."""
        values: dict = {"status": status, "attempts": attempts, "last_error": error}
        if next_attempt_at is not None:
            values["next_attempt_at"] = next_attempt_at
        if status != "pending":
            values["payload_json"] = ""
        with self.database_session() as session:
            session.execute(
                update(_Delivery)
                .where(_Delivery.delivery_id == delivery_id)
                .values(**values)
            )
            session.commit()

    def list_deliveries(
        self, status: str | None = None, limit: int = 50
    ) -> list[ActivityPubDelivery]:
        """The newest deliveries, optionally of one status."""
        stmt = select(_Delivery).order_by(_Delivery.delivery_id.desc()).limit(limit)
        if status:
            stmt = stmt.where(_Delivery.status == status)
        with self.database_session() as session:
            return list(session.execute(stmt).scalars().all())

    def count_deliveries(self) -> dict[str, int]:
        """How many deliveries are in each status."""
        stmt = select(_Delivery.status, func.count()).group_by(_Delivery.status)
        with self.database_session() as session:
            return dict(session.execute(stmt).all())

    def purge_deliveries(self, before: datetime) -> None:
        """Forget finished deliveries last touched before ``before``."""
        with self.database_session() as session:
            session.execute(
                delete(_Delivery).where(
                    _Delivery.status != "pending", _Delivery.updated_at < before
                )
            )
            session.commit()

    # ─── Incoming ───

    def begin_inbox_activity(
        self,
        *,
        activity_uri: str,
        activity_type: str,
        actor_uri: str,
        payload_json: str,
        target_actor_uri: str | None,
        base_url: str,
        now: datetime,
        until: datetime,
    ) -> bool:
        """Claim an activity that has arrived. False if it was already handled or is being handled."""
        row = _Inbox(
            activity_uri=activity_uri,
            activity_type=activity_type,
            actor_uri=actor_uri,
            payload_json=self.seal_payload(payload_json),
            target_actor_uri=target_actor_uri,
            base_url=base_url,
            status="pending",
            next_attempt_at=until,
        )
        with self.database_session() as session:
            try:
                session.add(row)
                session.commit()
                return True
            except IntegrityError:
                session.rollback()
            # Sent again. Take it over unless it was processed or somebody holds it right now.
            stmt = (
                update(_Inbox)
                .where(
                    _Inbox.activity_uri == activity_uri,
                    (_Inbox.status.in_(("rejected", "failed")))
                    | and_(_Inbox.status == "pending", _Inbox.next_attempt_at <= now),
                )
                .values(
                    status="pending",
                    next_attempt_at=until,
                    payload_json=self.seal_payload(payload_json),
                    actor_uri=actor_uri,
                    activity_type=activity_type,
                    target_actor_uri=target_actor_uri,
                    base_url=base_url,
                )
            )
            claimed = session.execute(stmt).rowcount == 1
            session.commit()
            return claimed

    def due_inbox_activities(
        self, now: datetime, limit: int = 20
    ) -> list[ActivityPubInboxActivity]:
        """Activities whose handling failed, or was cut off, and can be tried again."""
        stmt = (
            select(_Inbox)
            .where(_Inbox.status == "pending", _Inbox.next_attempt_at <= now)
            .order_by(_Inbox.received_at)
            .limit(limit)
        )
        with self.database_session() as session:
            return list(session.execute(stmt).scalars().all())

    def claim_inbox_activity(
        self, activity_uri: str, now: datetime, until: datetime
    ) -> bool:
        """Take a due activity for this process."""
        stmt = (
            update(_Inbox)
            .where(
                _Inbox.activity_uri == activity_uri,
                _Inbox.status == "pending",
                _Inbox.next_attempt_at <= now,
            )
            .values(next_attempt_at=until)
        )
        with self.database_session() as session:
            claimed = session.execute(stmt).rowcount == 1
            session.commit()
            return claimed

    def finish_inbox_activity(
        self,
        activity_uri: str,
        *,
        status: str,
        attempts: int,
        error: str | None = None,
        next_attempt_at: datetime | None = None,
    ) -> None:
        """Record how handling went."""
        with self.database_session() as session:
            session.execute(
                update(_Inbox)
                .where(_Inbox.activity_uri == activity_uri)
                .values(
                    status=status,
                    attempts=attempts,
                    last_error=error,
                    next_attempt_at=next_attempt_at,
                )
            )
            session.commit()

    def has_remote_message(self, remote_object_uri: str, conversation_id: str) -> bool:
        """Whether this remote object is already in this conversation."""
        stmt = select(Messages.message_id).where(
            Messages.remote_object_uri == remote_object_uri,
            Messages.conversation_id == conversation_id,
        )
        with self.database_session() as session:
            return session.execute(stmt).first() is not None

    def has_received_ping(self, original_activity_uri: str, user_id: str) -> bool:
        """Whether this person already has the ping another server sent."""
        stmt = select(Pings.ping_id).where(
            Pings.original_activity_uri == original_activity_uri,
            Pings.target_user_id == user_id,
        )
        with self.database_session() as session:
            return session.execute(stmt).first() is not None
