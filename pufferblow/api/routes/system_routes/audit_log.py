"""The audit log, a page at a time."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, Query

from pufferblow.core.errors import ApiError, ErrorCode
from pufferblow.services.audit.actions import ACTION_GROUPS, QUIET_GROUP
from pufferblow.services.audit.reader import people_in, present

from .shared import require_component, require_privilege

router = APIRouter()


def _utc(moment: datetime | None) -> datetime | None:
    if moment is None:
        return None
    return (moment if moment.tzinfo else moment.replace(tzinfo=UTC)).astimezone(UTC)


@router.get("/api/v1/system/audit-log", status_code=200)
def audit_log_route(
    auth_token: str,
    group: str | None = None,
    person: UUID | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    before: int | None = Query(default=None, ge=1),
    limit: int = Query(default=50, ge=1, le=100),
):
    """Who changed what, newest first (needs ``view_audit_logs``).

    ``before`` is the ``next_cursor`` of the page above. ``group`` narrows it to one kind of action; without it
    everything is listed but sign-ins, which have to be asked for. ``person`` is a user id and finds both what
    they did and what was done to them. ``since`` is included, ``until`` is not.
    """
    reader_id = require_privilege(auth_token, "view_audit_logs")
    if group is not None and group not in ACTION_GROUPS:
        raise ApiError(
            ErrorCode.VALIDATION_FIELD_RANGE,
            message=f"group must be one of {sorted(ACTION_GROUPS)}",
            details={"field": "group"},
        )
    database = require_component("database_handler")
    users = require_component("user_manager")
    rows, next_cursor = database.page_audit_log(
        actions=ACTION_GROUPS[group] if group else None,
        without=() if group else ACTION_GROUPS[QUIET_GROUP],
        person=str(person) if person else None,
        since=_utc(since),
        until=_utc(until),
        before=before,
        limit=limit,
    )
    named = people_in(rows) | ({str(person)} if person else set())
    people = database.people_by_id(named)
    return {
        "status_code": 200,
        "entries": present(
            rows,
            people=people,
            role_names={role.role_id: role.role_name for role in database.list_roles()},
            sees_private=users.has_privilege(reader_id, "view_private_channels"),
            sees_ips=users.has_privilege(reader_id, "manage_blocked_ips"),
        ),
        "next_cursor": next_cursor,
        # Who the log is narrowed to, so a link that only holds an id can show a name.
        "person": (
            {"user_id": str(person), **people[str(person)]}
            if person and str(person) in people
            else None
        ),
    }


@router.get("/api/v1/system/audit-log/people", status_code=200)
def audit_log_people_route(auth_token: str, q: str = Query(default="", max_length=64)):
    """People to narrow the log to: up to 20 whose name holds ``q`` or, without it, whoever acted last."""
    require_privilege(auth_token, "view_audit_logs")
    return {
        "status_code": 200,
        "people": require_component("database_handler").audit_log_people(
            q.strip(), without=ACTION_GROUPS[QUIET_GROUP]
        ),
    }
