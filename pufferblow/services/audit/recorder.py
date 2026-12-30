"""Writing to the audit log.

An entry says who did what, to whom or what, and what each changed setting was before and after. Call
:func:`record` once the action has succeeded. Never put a secret in an entry: everyone who can read the log
sees it.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterable, Mapping
from typing import Any

from loguru import logger

from pufferblow.database.tables.activity_audit import ActivityAudit

#: Stands for a value that could not be read, which is not the same as one that was empty.
UNKNOWN = object()


def change(field: str, before: Any, after: Any) -> dict | None:
    """One changed field, or ``None`` if it did not change. Two lists are told apart by what was added and removed."""
    if before is UNKNOWN:
        return {"field": field, "after": after}
    if isinstance(before, list | tuple | set) and isinstance(after, list | tuple | set):
        added = [item for item in after if item not in before]
        removed = [item for item in before if item not in after]
        if not added and not removed:
            return None
        return {"field": field, "added": added, "removed": removed}
    before, after = (None if value == "" else value for value in (before, after))
    if before == after:
        return None
    return {"field": field, "before": before, "after": after}


def changes_between(
    before: Mapping[str, Any], after: Mapping[str, Any], fields: Iterable[str]
) -> list[dict]:
    """What differs between two snapshots, field by field and in the order given."""
    found = (
        change(field, before.get(field, UNKNOWN), after.get(field)) for field in fields
    )
    return [item for item in found if item is not None]


def record(
    database_handler: Any,
    action: str,
    actor_id: object,
    title: str,
    description: str = "",
    *,
    changes: list[dict] | None = None,
    private: bool = False,
    **details: Any,
) -> None:
    """Add an entry. It never raises: an action that worked is not undone because it could not be written down.

    ``private`` marks something about a private channel, whose name is kept from readers who cannot see such channels.
    """
    metadata = {key: value for key, value in details.items() if value is not None}
    if changes:
        metadata["changes"] = changes
    if private:
        metadata["private"] = True
    try:
        database_handler.create_activity_audit_entry(
            ActivityAudit(
                activity_id=str(uuid.uuid4()),
                activity_type=action,
                user_id=str(actor_id),
                title=title[:255],
                description=description,
                metadata_json=json.dumps(metadata, default=str),
            )
        )
    except Exception as exc:
        logger.warning("Could not write {} to the audit log: {}", action, exc)
