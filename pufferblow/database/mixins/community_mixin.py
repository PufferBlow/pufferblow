"""The community's settings, followers (``tables/community.py``) and members."""

from __future__ import annotations

from sqlalchemy import select

from pufferblow.database.tables.activitypub import ActivityPubActor
from pufferblow.database.tables.community import CommunityFollowers, CommunitySettings
from pufferblow.database.tables.member_restrictions import MemberRestrictions
from pufferblow.database.tables.users import Users

DEFAULT_COMMUNITY_NAME = "community"


def _follower(row: CommunityFollowers) -> dict:
    return {
        "actor_uri": row.actor_uri,
        "user_id": row.user_id,
        "follow_id": row.follow_id,
        "state": row.state,
    }


class DatabaseCommunityMixin:
    """Part of ``DatabaseHandler``."""

    def get_community(self) -> tuple[bool, str]:
        """``(enabled, name)``. A server that never chose is off."""
        with self.database_session() as session:
            row = session.get(CommunitySettings, "global")
            if row is None:
                return False, DEFAULT_COMMUNITY_NAME
            return bool(row.enabled), row.name

    def set_community(self, *, enabled: bool, name: str) -> None:
        with self.database_session() as session:
            row = session.get(CommunitySettings, "global")
            if row is None:
                row = CommunitySettings(settings_id="global")
                session.add(row)
            row.enabled, row.name = enabled, name
            session.commit()

    def get_community_follower(self, actor_uri: str) -> dict | None:
        with self.database_session() as session:
            row = session.get(CommunityFollowers, actor_uri)
            return None if row is None else _follower(row)

    def community_follower_of(self, user_id: str) -> dict | None:
        with self.database_session() as session:
            row = session.execute(
                select(CommunityFollowers).where(
                    CommunityFollowers.user_id == str(user_id)
                )
            ).scalar()
            return None if row is None else _follower(row)

    def save_community_follower(
        self, *, actor_uri: str, user_id: str, follow_id: str, state: str
    ) -> None:
        with self.database_session() as session:
            row = session.get(CommunityFollowers, actor_uri)
            if row is None:
                row = CommunityFollowers(actor_uri=actor_uri)
                session.add(row)
            row.user_id, row.follow_id, row.state = str(user_id), follow_id, state
            session.commit()

    def delete_community_follower(self, actor_uri: str) -> None:
        with self.database_session() as session:
            row = session.get(CommunityFollowers, actor_uri)
            if row is not None:
                session.delete(row)
                session.commit()

    def community_member_ids(self) -> list[tuple[str, str | None]]:
        """``(user_id, actor_uri_elsewhere)`` for every member; the second is None for our own people."""
        with self.database_session() as session:
            elsewhere = {
                str(user_id): uri
                for user_id, uri in session.execute(
                    select(ActivityPubActor.user_id, ActivityPubActor.actor_uri).where(
                        ActivityPubActor.is_local.is_(False),
                        ActivityPubActor.user_id.is_not(None),
                    )
                )
            }
            rows = session.execute(
                select(Users.user_id)
                .outerjoin(
                    MemberRestrictions, MemberRestrictions.user_id == Users.user_id
                )
                .where(
                    Users.membership_status.in_(("active", "federated")),
                    MemberRestrictions.banned_at.is_(None),
                )
                .order_by(Users.created_at, Users.user_id)
            ).scalars()
            return [(str(row), elsewhere.get(str(row))) for row in rows]

    def community_members(self) -> list[dict]:
        with self.database_session() as session:
            rows = session.execute(
                select(CommunityFollowers)
                .where(CommunityFollowers.state == "member")
                .order_by(CommunityFollowers.created_at, CommunityFollowers.actor_uri)
            ).scalars()
            return [_follower(row) for row in rows]
