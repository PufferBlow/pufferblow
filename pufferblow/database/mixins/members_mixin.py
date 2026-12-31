"""Bans and timeouts as they stand, and the member list one page at a time (``tables/member_restrictions.py``)."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime

from sqlalchemy import String, and_, case, cast, func, or_, select, update
from sqlalchemy.exc import IntegrityError

from pufferblow.database.tables.member_restrictions import MemberRestrictions
from pufferblow.database.tables.users import Users

MEMBER_STATES = ("active", "timed_out", "banned", "removed")
#: Not members, whatever else is true of them: erased accounts, and people still asking to join or declined.
NEVER_LISTED = ("deleted", "pending", "denied")


def holds_role(role_id: str):
    """The people who hold a role, as a condition. The column is a JSON list, so the quotes make this the whole id."""
    return cast(Users.roles_ids, String).contains(json.dumps(role_id), autoescape=True)


def _state_conditions(now: datetime) -> dict:
    """What puts someone in each state. ``timed_out`` people are members too, so they are also ``active``."""
    banned = MemberRestrictions.banned_at.is_not(None)
    active = and_(Users.membership_status.in_(("active", "federated")), ~banned)
    return {
        "active": active,
        "timed_out": and_(active, MemberRestrictions.timeout_until > now),
        "banned": banned,
        "removed": and_(Users.membership_status == "kicked", ~banned),
    }


def _order(sort: str) -> list:
    if sort == "newest":
        return [Users.created_at.desc()]
    if sort == "oldest":
        return [Users.created_at.asc()]
    if sort == "seen":
        # ``last_seen`` is written when someone goes offline, so whoever is here now comes first.
        return [
            case((Users.status == "offline", 1), else_=0),
            Users.last_seen.desc().nulls_last(),
        ]
    return [func.lower(Users.username)]


class DatabaseMembersMixin:
    # ── bans and timeouts ──────────────────────────────────────

    def _write_restriction(self, user_id: str, **values) -> None:
        uid = uuid.UUID(str(user_id))
        change = (
            update(MemberRestrictions)
            .where(MemberRestrictions.user_id == uid)
            .values(**values, updated_at=datetime.now(UTC))
        )
        with self.database_session() as session:
            if not session.execute(change).rowcount:
                session.add(MemberRestrictions(user_id=uid, **values))
            try:
                session.commit()
            except IntegrityError:
                # Someone else restricted the same person for the first time at the same moment.
                session.rollback()
                session.execute(change)
                session.commit()

    def set_ban(self, user_id: str, *, by: str, reason: str | None) -> None:
        self._write_restriction(
            user_id, banned_at=datetime.now(UTC), banned_by=str(by), ban_reason=reason
        )

    def clear_ban(self, user_id: str) -> None:
        self._write_restriction(
            user_id, banned_at=None, banned_by=None, ban_reason=None
        )

    def set_timeout(
        self, user_id: str, *, until: datetime, by: str, reason: str | None
    ) -> None:
        self._write_restriction(
            user_id, timeout_until=until, timeout_by=str(by), timeout_reason=reason
        )

    def clear_timeout(self, user_id: str) -> None:
        self._write_restriction(
            user_id, timeout_until=None, timeout_by=None, timeout_reason=None
        )

    def get_restriction(self, user_id: str) -> MemberRestrictions | None:
        with self.database_session() as session:
            row = session.get(MemberRestrictions, uuid.UUID(str(user_id)))
            if row is not None:
                session.expunge(row)
            return row

    def get_all_restrictions(self) -> dict[str, MemberRestrictions]:
        """Every row by user id: for a caller about to go through everyone."""
        with self.database_session() as session:
            rows = list(session.execute(select(MemberRestrictions)).scalars())
            session.expunge_all()
        return {str(row.user_id): row for row in rows}

    def usernames_of(self, user_ids: set[str]) -> dict[str, str]:
        if not user_ids:
            return {}
        ids = [uuid.UUID(str(user_id)) for user_id in user_ids]
        with self.database_session() as session:
            rows = session.execute(
                select(Users.user_id, Users.username).where(Users.user_id.in_(ids))
            ).all()
        return {str(user_id): username for user_id, username in rows}

    def get_listed_users(self) -> dict[str, Users]:
        """Every account that may be shown to people here, by user id."""
        with self.database_session() as session:
            rows = list(
                session.execute(
                    select(Users).where(Users.membership_status.not_in(NEVER_LISTED))
                ).scalars()
            )
            session.expunge_all()
        return {str(user.user_id): user for user in rows}

    # ── the member list ────────────────────────────────────────

    def members_page(
        self,
        *,
        query: str = "",
        role_id: str | None = None,
        state: str = "active",
        sort: str = "name",
        page: int = 1,
        per_page: int = 50,
    ) -> dict:
        """One page of members as ``(user, restriction)`` pairs, with how many match in each state.

        A page past the end gives the last one, so removing the only person on it does not leave an empty screen.
        """
        states = _state_conditions(datetime.now(UTC))
        wanted = [Users.membership_status.not_in(NEVER_LISTED)]
        text = query.strip().lower()
        if text:
            matches = func.lower(Users.username).contains(text, autoescape=True)
            try:
                matches = or_(matches, Users.user_id == uuid.UUID(text))
            except ValueError:
                pass
            wanted.append(matches)
        if role_id:
            wanted.append(holds_role(role_id))

        joined = Users.__table__.outerjoin(
            MemberRestrictions.__table__, MemberRestrictions.user_id == Users.user_id
        )
        with self.database_session() as session:
            tallies = session.execute(
                select(
                    *(
                        func.count(case((states[name], 1))).label(name)
                        for name in MEMBER_STATES
                    )
                )
                .select_from(joined)
                .where(*wanted)
            ).one()
            counts = {name: int(getattr(tallies, name)) for name in MEMBER_STATES}
            pages = max(1, -(-counts[state] // per_page))
            page = min(max(1, page), pages)
            rows = [
                tuple(row)
                for row in session.execute(
                    select(Users, MemberRestrictions)
                    .select_from(joined)
                    .where(*wanted, states[state])
                    .order_by(*_order(sort), Users.user_id)
                    .limit(per_page)
                    .offset((page - 1) * per_page)
                )
            ]
            session.expunge_all()
        return {"rows": rows, "counts": counts, "page": page, "pages": pages}
