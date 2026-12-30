"""Reading the audit log: turning stored rows into entries that say who, what and to whom."""

from __future__ import annotations

import json
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from pufferblow.database.tables.activity_audit import ActivityAudit
from pufferblow.services.audit.actions import group_of

#: Kept out of ``details``: they are what ``target`` and ``changes`` are made from, or repeat the entry itself.
_STRUCTURE = {
    "changes",
    "private",
    "is_private",
    "target_user_id",
    "target_username",
    "channel_id",
    "channel_name",
    "category_name",
    "role_id",
    "role_name",
    "sticker_id",
    "sticker_name",
    "bot_id",
    "bot_name",
    "host",
    "ip",
    "reporter_user_id",
    "resolved_by",
    "updated_by",
    "created_by",
    "user_id",
}

#: Which detail names what an entry is about, for everything that is not a person: (kind, id, name).
_TARGETS = (
    ("channel", "channel_id", "channel_name"),
    ("category", "category_id", "category_name"),
    ("role", "role_id", "role_name"),
    ("emoji", "sticker_id", "sticker_name"),
    ("bot", "bot_id", "bot_name"),
    ("peer", "host", "host"),
    ("address", "ip", "ip"),
)

_PRIVATE_CHANNEL = "a private channel"
_HIDDEN_ADDRESS = "an address"


def metadata_of(row: ActivityAudit) -> dict:
    try:
        metadata = json.loads(row.metadata_json or "{}")
    except json.JSONDecodeError:
        return {}
    return metadata if isinstance(metadata, dict) else {}


def _iso(moment: datetime) -> str:
    # SQLite hands back a time without its zone; every stored time is UTC.
    return (moment if moment.tzinfo else moment.replace(tzinfo=UTC)).isoformat()


def hides(metadata: dict, action: str, *, sees_private: bool, sees_ips: bool) -> bool:
    """Whether an entry names something its reader may not see: a private channel, or a blocked address."""
    if action in ("ip_blocked", "ip_unblocked"):
        return not sees_ips
    private = metadata.get("private") or (
        action == "channel_created" and metadata.get("is_private")
    )
    return bool(private) and not sees_private


def _person(user_id: object, name: str | None, people: dict[str, dict]) -> dict:
    known = people.get(str(user_id), {})
    return {
        "kind": "person",
        "id": str(user_id),
        "name": known.get("username") or name,
        "avatar_url": known.get("avatar_url"),
    }


def _target(
    metadata: dict, hidden: bool, people: dict[str, dict], role_names: dict[str, str]
) -> dict | None:
    person = metadata.get("target_user_id")
    if person:
        return _person(person, metadata.get("target_username"), people)
    for kind, id_key, name_key in _TARGETS:
        if metadata.get(id_key) is None and metadata.get(name_key) is None:
            continue
        if hidden:
            name = _HIDDEN_ADDRESS if kind == "address" else _PRIVATE_CHANNEL
            return {"kind": kind, "id": None, "name": name}
        name = metadata.get(name_key)
        if kind == "role":
            name = name or role_names.get(str(metadata.get(id_key)))
        return {"kind": kind, "id": metadata.get(id_key), "name": name}
    return None


def present(
    rows: Iterable[ActivityAudit],
    *,
    people: dict[str, dict],
    role_names: dict[str, str],
    sees_private: bool,
    sees_ips: bool,
) -> list[dict[str, Any]]:
    """Stored rows as the API returns them. Older rows, which hold less, come out with less rather than not at all."""
    entries = []
    for row in rows:
        metadata = metadata_of(row)
        hidden = hides(
            metadata, row.activity_type, sees_private=sees_private, sees_ips=sees_ips
        )
        target = _target(metadata, hidden, people, role_names)
        channel = metadata.get("channel_name")
        entries.append(
            {
                "id": row.activity_id,
                "action": row.activity_type,
                "group": group_of(row.activity_type),
                # The words written at the time, for a reader that has none of its own for this action.
                "title": (
                    row.activity_type.replace("_", " ").capitalize()
                    if hidden
                    else row.title
                ),
                "created_at": _iso(row.created_at),
                "actor": (
                    _person(row.user_id, None, people)
                    if row.user_id and str(row.user_id) != "None"
                    else None
                ),
                "target": target,
                # Where it happened, when what it was done to is a person.
                "channel": (
                    (_PRIVATE_CHANNEL if hidden else channel)
                    if channel and target and target["kind"] == "person"
                    else None
                ),
                "changes": [] if hidden else metadata.get("changes", []),
                "details": (
                    {}
                    if hidden
                    else {
                        key: value
                        for key, value in metadata.items()
                        if key not in _STRUCTURE and value not in (None, "")
                    }
                ),
            }
        )
    return entries


def people_in(rows: Iterable[ActivityAudit]) -> set[str]:
    """Everyone these rows name, so they can be looked up in one go."""
    found = set()
    for row in rows:
        found.add(str(row.user_id))
        found.add(str(metadata_of(row).get("target_user_id")))
    return found - {"None", ""}
