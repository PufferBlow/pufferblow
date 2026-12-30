"""Reading the audit log a page at a time (see ``services/audit``)."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime
from uuid import UUID

from sqlalchemy import func, or_, select

from pufferblow.database.tables.activity_audit import ActivityAudit
from pufferblow.database.tables.users import Users


def _uuid(value: str) -> UUID | None:
    try:
        return UUID(value)
    except ValueError:
        return None


def _escaped(text: str) -> str:
    """``text`` with nothing in it that LIKE would read as a wildcard."""
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class DatabaseAuditMixin:
    def page_audit_log(
        self,
        *,
        actions: Iterable[str] | None = None,
        without: Iterable[str] = (),
        person: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        before: int | None = None,
        limit: int = 50,
    ) -> tuple[list[ActivityAudit], int | None]:
        """The newest ``limit`` entries older than the cursor ``before``, and the cursor for the page after it.

        ``person`` is a user id: what they did, and what was done to them.
        """
        stmt = select(ActivityAudit).order_by(ActivityAudit.id.desc())
        if actions is not None:
            stmt = stmt.where(ActivityAudit.activity_type.in_(list(actions)))
        if without:
            stmt = stmt.where(ActivityAudit.activity_type.not_in(list(without)))
        if person is not None:
            named = f'%"target_user_id": "{_escaped(person)}"%'
            stmt = stmt.where(
                or_(
                    ActivityAudit.user_id == person,
                    ActivityAudit.metadata_json.like(named, escape="\\"),
                )
            )
        if since is not None:
            stmt = stmt.where(ActivityAudit.created_at >= since)
        if until is not None:
            stmt = stmt.where(ActivityAudit.created_at < until)
        if before is not None:
            stmt = stmt.where(ActivityAudit.id < before)
        with self.database_session() as session:
            rows = list(session.execute(stmt.limit(limit + 1)).scalars())
        page = rows[:limit]
        return page, page[-1].id if len(rows) > limit else None

    def people_by_id(self, user_ids: Iterable[str]) -> dict[str, dict]:
        """Name and picture of each of these people, by id. Ids that are nobody's are left out."""
        ids = [found for found in map(_uuid, user_ids) if found is not None]
        if not ids:
            return {}
        with self.database_session() as session:
            rows = session.execute(
                select(Users.user_id, Users.username, Users.avatar_url).where(
                    Users.user_id.in_(ids)
                )
            )
            return {
                str(user_id): {"username": username, "avatar_url": avatar_url}
                for user_id, username, avatar_url in rows
            }

    def audit_log_people(
        self, query: str, *, without: Iterable[str] = (), limit: int = 20
    ) -> list[dict]:
        """People to filter the log by: those whose name holds ``query`` or, with none, whoever acted last."""
        if query:
            pattern = f"%{_escaped(query.lower())}%"
            with self.database_session() as session:
                ids = [
                    str(user_id)
                    for user_id in session.execute(
                        select(Users.user_id)
                        .where(func.lower(Users.username).like(pattern, escape="\\"))
                        .order_by(func.length(Users.username), Users.username)
                        .limit(limit)
                    ).scalars()
                ]
        else:
            with self.database_session() as session:
                ids = list(
                    session.execute(
                        select(ActivityAudit.user_id)
                        .where(ActivityAudit.activity_type.not_in(list(without)))
                        .group_by(ActivityAudit.user_id)
                        .order_by(func.max(ActivityAudit.id).desc())
                        .limit(limit)
                    ).scalars()
                )
        people = self.people_by_id(ids)
        return [{"user_id": i, **people[i]} for i in ids if i in people]
