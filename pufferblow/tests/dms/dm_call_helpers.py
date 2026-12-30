"""Tests change how old a call is, or forget the cooldown, in the database (where the state now lives)."""

from __future__ import annotations

import datetime

from pufferblow.database.tables.realtime_bus import DmCallLive, DmCallRecent


def _aware(moment):
    return moment if moment.tzinfo else moment.replace(tzinfo=datetime.UTC)


def age_call(manager, call_id, *, created=None, accepted=None) -> None:
    """Make a live call older: it was started (``created``) and/or picked up (``accepted``) this much earlier."""
    with manager._db.database_session() as session:
        row = session.get(DmCallLive, call_id)
        if created is not None:
            row.created_at = _aware(row.created_at) - created
        if accepted is not None:
            row.accepted_at = _aware(row.accepted_at) - accepted
        session.commit()


def forget_cooldowns(manager) -> None:
    with manager._db.database_session() as session:
        session.query(DmCallRecent).delete()
        session.commit()


def age_cooldown(manager, caller, callee, by) -> None:
    with manager._db.database_session() as session:
        row = session.get(DmCallRecent, (str(caller), str(callee)))
        row.started_at = _aware(row.started_at) - by
        session.commit()
