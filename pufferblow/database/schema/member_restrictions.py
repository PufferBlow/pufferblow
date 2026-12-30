"""Fill ``member_restrictions`` from the audit log, where bans and timeouts used to be kept.

``create_all`` makes the table. Only people without a row are filled in, and every ban, unban, timeout and cleared
timeout since then writes one, so running this at every boot never undoes a later decision.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime

import sqlalchemy as sa

from pufferblow.database.tables.activity_audit import ActivityAudit
from pufferblow.database.tables.member_restrictions import MemberRestrictions

ACTIONS = ("user_banned", "user_unbanned", "user_timed_out", "user_timeout_cleared")


def _time(value) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def apply(bind) -> None:
    audit, restrictions = ActivityAudit.__table__, MemberRestrictions.__table__
    if not {audit.name, restrictions.name} <= set(sa.inspect(bind).get_table_names()):
        return

    standing: dict[uuid.UUID, dict] = {}
    entries = bind.execute(
        sa.select(
            audit.c.activity_type,
            audit.c.user_id,
            audit.c.metadata_json,
            audit.c.created_at,
        )
        .where(audit.c.activity_type.in_(ACTIONS))
        .order_by(audit.c.created_at, audit.c.id)
    )
    for action, actor, metadata, created_at in entries:
        try:
            details = json.loads(metadata or "{}")
            target = uuid.UUID(str(details.get("target_user_id")))
        except (ValueError, AttributeError):
            continue
        row = standing.setdefault(
            target,
            {
                "user_id": target,
                "banned_at": None,
                "banned_by": None,
                "ban_reason": None,
                "timeout_until": None,
                "timeout_by": None,
                "timeout_reason": None,
                "updated_at": datetime.now(UTC),
            },
        )
        if action == "user_banned":
            row.update(
                banned_at=_time(created_at) or datetime.now(UTC),
                banned_by=actor,
                ban_reason=details.get("reason"),
            )
        elif action == "user_unbanned":
            row.update(banned_at=None, banned_by=None, ban_reason=None)
        elif action == "user_timed_out":
            row.update(
                timeout_until=_time(details.get("expires_at")),
                timeout_by=actor,
                timeout_reason=details.get("reason"),
            )
        else:
            row.update(timeout_until=None, timeout_by=None, timeout_reason=None)

    if not standing:
        return
    known = {
        uuid.UUID(str(found))
        for found in bind.execute(sa.select(restrictions.c.user_id)).scalars()
    }
    missing = [row for target, row in standing.items() if target not in known]
    if missing:
        bind.execute(sa.insert(restrictions), missing)
