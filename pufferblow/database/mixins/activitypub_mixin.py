"""ActivityPub actors, follows and the outbox. Part of ``DatabaseHandler``."""

from __future__ import annotations

import datetime
import uuid

from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError

from pufferblow.core.config.config_model import instance_id_of
from pufferblow.database.tables.activitypub import (
    ActivityPubActor,
    ActivityPubFollow,
    ActivityPubOutboxActivity,
)
from pufferblow.database.tables.users import Users


class DatabaseActivityPubMixin:
    """ActivityPub actors, follows and the outbox."""

    def upsert_activitypub_actor(self, *args, **kwargs) -> ActivityPubActor:
        """Upsert activitypub actor.

        Two requests can make the same actor at the same moment (the first join of a person, a first DM): the second
        insert loses to the unique address, and is simply done again as an update of the row that won.
        """
        try:
            return self._upsert_activitypub_actor_once(*args, **kwargs)
        except IntegrityError:
            return self._upsert_activitypub_actor_once(*args, **kwargs)

    def _upsert_activitypub_actor_once(
        self,
        actor_uri: str,
        preferred_username: str,
        inbox_uri: str,
        outbox_uri: str,
        public_key_pem: str,
        is_local: bool,
        user_id: str | None = None,
        shared_inbox_uri: str | None = None,
        private_key_pem: str | None = None,
    ) -> ActivityPubActor:
        with self.database_session() as session:
            stmt = select(ActivityPubActor).where(
                ActivityPubActor.actor_uri == actor_uri
            )
            existing = session.execute(stmt).fetchone()
            actor = existing[0] if existing else None

            if actor is None:
                actor = ActivityPubActor(
                    actor_uri=actor_uri,
                    preferred_username=preferred_username,
                    inbox_uri=inbox_uri,
                    outbox_uri=outbox_uri,
                    shared_inbox_uri=shared_inbox_uri,
                    public_key_pem=public_key_pem,
                    private_key_pem=private_key_pem,
                    is_local=is_local,
                    user_id=uuid.UUID(str(user_id)) if user_id else None,
                    fetched_at=(
                        datetime.datetime.now(datetime.UTC) if not is_local else None
                    ),
                )
                session.add(actor)
            elif actor.is_local and not is_local:
                return actor  # nothing fetched may overwrite one of our own
            else:
                actor.preferred_username = preferred_username
                actor.inbox_uri = inbox_uri
                actor.outbox_uri = outbox_uri
                actor.shared_inbox_uri = shared_inbox_uri
                # A local actor's key pair is made once. A second, racing request that made its own pair must not
                # replace the first one's: what was already signed with it would no longer verify.
                keeps_its_keys = bool(actor.is_local and actor.private_key_pem)
                if not keeps_its_keys:
                    actor.public_key_pem = public_key_pem
                actor.is_local = is_local
                if user_id:
                    actor.user_id = uuid.UUID(str(user_id))
                if private_key_pem and not keeps_its_keys:
                    actor.private_key_pem = private_key_pem
                if not is_local:
                    actor.fetched_at = datetime.datetime.now(datetime.UTC)
                session.merge(actor)

            session.commit()
            session.refresh(actor)
            return actor

    def get_activitypub_actor_by_uri(self, actor_uri: str) -> ActivityPubActor | None:
        with self.database_session() as session:
            stmt = select(ActivityPubActor).where(
                ActivityPubActor.actor_uri == actor_uri
            )
            result = session.execute(stmt).fetchone()
            return result[0] if result else None

    def get_activitypub_actor_by_user_id(self, user_id: str) -> ActivityPubActor | None:
        with self.database_session() as session:
            stmt = select(ActivityPubActor).where(
                ActivityPubActor.user_id == uuid.UUID(str(user_id)),
                ActivityPubActor.is_local.is_(True),
            )
            result = session.execute(stmt).fetchone()
            return result[0] if result else None

    def get_dm_actor(self, user_id: str) -> ActivityPubActor | None:
        """The actor a person goes by in direct messages: another server's for someone from there, else our own.

        ``get_activitypub_actor_by_user_id`` only answers for our own actors, which are the ones that can sign.
        """
        stmt = (
            select(ActivityPubActor)
            .where(ActivityPubActor.user_id == uuid.UUID(str(user_id)))
            .order_by(ActivityPubActor.is_local)  # a remote one first
        )
        with self.database_session() as session:
            return session.execute(stmt).scalars().first()

    def get_user_by_address(self, name: str, host: str) -> Users | None:
        """Who ``name@host`` is, among the people known here. Someone from elsewhere is found under the name they
        have there, not the one this server keeps for them."""
        host = host.lower().rstrip(".")
        if host == instance_id_of(self.config).lower():
            return self.get_user(username=name)
        stmt = (
            select(Users)
            .join(ActivityPubActor, ActivityPubActor.user_id == Users.user_id)
            .where(
                ActivityPubActor.is_local.is_(False),
                func.lower(ActivityPubActor.preferred_username) == name.lower(),
                func.rtrim(func.lower(Users.origin_server), ".") == host,
            )
        )
        with self.database_session() as session:
            return session.execute(stmt).scalars().first()

    def get_activitypub_actor_by_local_username(
        self, username: str
    ) -> ActivityPubActor | None:
        with self.database_session() as session:
            stmt = (
                select(ActivityPubActor)
                .join(Users, ActivityPubActor.user_id == Users.user_id)
                .where(
                    Users.username == username,
                    ActivityPubActor.is_local.is_(True),
                )
            )
            result = session.execute(stmt).fetchone()
            return result[0] if result else None

    def create_or_update_activitypub_follow(
        self,
        local_actor_uri: str,
        remote_actor_uri: str,
        follow_activity_uri: str | None = None,
        accepted: bool = False,
        direction: str = "incoming",
    ) -> ActivityPubFollow:
        """Create or update the follow going this way between the two."""
        with self.database_session() as session:
            stmt = select(ActivityPubFollow).where(
                ActivityPubFollow.local_actor_uri == local_actor_uri,
                ActivityPubFollow.remote_actor_uri == remote_actor_uri,
                ActivityPubFollow.direction == direction,
            )
            existing = session.execute(stmt).fetchone()
            follow = existing[0] if existing else None

            if follow is None:
                follow = ActivityPubFollow(
                    local_actor_uri=local_actor_uri,
                    remote_actor_uri=remote_actor_uri,
                    follow_activity_uri=follow_activity_uri,
                    accepted=accepted,
                    direction=direction,
                )
                session.add(follow)
            else:
                follow.accepted = accepted
                if follow_activity_uri:
                    follow.follow_activity_uri = follow_activity_uri
                session.merge(follow)

            session.commit()
            session.refresh(follow)
            return follow

    def get_activitypub_follow(
        self, local_actor_uri: str, remote_actor_uri: str, *, direction: str
    ) -> ActivityPubFollow | None:
        """Fetch a single follow row by actor pair, if one exists."""
        with self.database_session() as session:
            stmt = select(ActivityPubFollow).where(
                ActivityPubFollow.local_actor_uri == local_actor_uri,
                ActivityPubFollow.remote_actor_uri == remote_actor_uri,
                ActivityPubFollow.direction == direction,
            )
            row = session.execute(stmt).fetchone()
            return row[0] if row else None

    def delete_activitypub_follow(
        self, local_actor_uri: str, remote_actor_uri: str, *, direction: str
    ) -> bool:
        """Remove a follow row by actor pair (unfollow). Returns whether a row was removed."""
        with self.database_session() as session:
            stmt = delete(ActivityPubFollow).where(
                ActivityPubFollow.local_actor_uri == local_actor_uri,
                ActivityPubFollow.remote_actor_uri == remote_actor_uri,
                ActivityPubFollow.direction == direction,
            )
            result = session.execute(stmt)
            session.commit()
            return (result.rowcount or 0) > 0

    def accept_activitypub_follow(
        self, local_actor_uri: str, remote_actor_uri: str, *, direction: str
    ) -> bool:
        with self.database_session() as session:
            stmt = (
                update(ActivityPubFollow)
                .values(accepted=True)
                .where(
                    ActivityPubFollow.local_actor_uri == local_actor_uri,
                    ActivityPubFollow.remote_actor_uri == remote_actor_uri,
                    ActivityPubFollow.direction == direction,
                )
            )
            result = session.execute(stmt)
            session.commit()
            return (result.rowcount or 0) > 0

    def list_activitypub_followers(
        self, local_actor_uri: str, accepted_only: bool = True
    ) -> list[ActivityPubFollow]:
        """List remote actors following ``local_actor_uri`` (direction='incoming')."""
        with self.database_session() as session:
            stmt = select(ActivityPubFollow).where(
                ActivityPubFollow.local_actor_uri == local_actor_uri,
                ActivityPubFollow.direction == "incoming",
            )
            if accepted_only:
                stmt = stmt.where(ActivityPubFollow.accepted.is_(True))
            result = session.execute(stmt).fetchall()
            return [row[0] for row in result]

    def list_activitypub_following(
        self, local_actor_uri: str, accepted_only: bool = True
    ) -> list[ActivityPubFollow]:
        """List remote actors ``local_actor_uri`` follows (direction='outgoing')."""
        with self.database_session() as session:
            stmt = select(ActivityPubFollow).where(
                ActivityPubFollow.local_actor_uri == local_actor_uri,
                ActivityPubFollow.direction == "outgoing",
            )
            if accepted_only:
                stmt = stmt.where(ActivityPubFollow.accepted.is_(True))
            result = session.execute(stmt).fetchall()
            return [row[0] for row in result]

    def store_activitypub_outbox_activity(
        self,
        activity_uri: str,
        activity_type: str,
        actor_uri: str,
        payload_json: str,
        object_uri: str | None = None,
    ) -> ActivityPubOutboxActivity:
        with self.database_session() as session:
            existing_stmt = select(ActivityPubOutboxActivity).where(
                ActivityPubOutboxActivity.activity_uri == activity_uri
            )
            existing = session.execute(existing_stmt).fetchone()
            if existing:
                return existing[0]

            activity = ActivityPubOutboxActivity(
                activity_uri=activity_uri,
                activity_type=activity_type,
                actor_uri=actor_uri,
                payload_json=self.seal_payload(payload_json),
                object_uri=object_uri,
            )
            session.add(activity)
            session.commit()
            session.refresh(activity)
            return activity

    def get_outbox_activity(
        self, activity_uri: str
    ) -> ActivityPubOutboxActivity | None:
        stmt = select(ActivityPubOutboxActivity).where(
            ActivityPubOutboxActivity.activity_uri == activity_uri
        )
        with self.database_session() as session:
            return session.execute(stmt).scalars().first()

    def get_outbox_activity_for_object(
        self, object_uri: str, activity_type: str
    ) -> ActivityPubOutboxActivity | None:
        stmt = select(ActivityPubOutboxActivity).where(
            ActivityPubOutboxActivity.object_uri == object_uri,
            ActivityPubOutboxActivity.activity_type == activity_type,
        )
        with self.database_session() as session:
            return session.execute(stmt).scalars().first()

    def get_activitypub_outbox_activities(
        self, actor_uri: str, limit: int = 20, offset: int = 0
    ) -> list[ActivityPubOutboxActivity]:
        with self.database_session() as session:
            stmt = (
                select(ActivityPubOutboxActivity)
                .where(ActivityPubOutboxActivity.actor_uri == actor_uri)
                .order_by(ActivityPubOutboxActivity.created_at.desc())
                .offset(offset)
                .limit(limit)
            )
            result = session.execute(stmt).fetchall()
            return [row[0] for row in result]

    def count_activitypub_outbox_activities(self, actor_uri: str) -> int:
        """Count an actor's outbox activities, for the OrderedCollection wrapper's totalItems."""
        with self.database_session() as session:
            stmt = select(func.count()).where(
                ActivityPubOutboxActivity.actor_uri == actor_uri
            )
            return int(session.execute(stmt).scalar() or 0)
