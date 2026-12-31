"""Event names and the transport-independent message view used in payloads."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

MESSAGE_CREATED = "message.created"
INTERACTION_CREATED = "interaction.created"
INTERACTION_REPLIED = "interaction.replied"
MESSAGE_UPDATED = "message.updated"
MESSAGE_DELETED = "message.deleted"
REACTION_ADDED = "reaction.added"
REACTION_REMOVED = "reaction.removed"
CHANNEL_CREATED = "channel.created"
CHANNEL_UPDATED = "channel.updated"
PRESENCE_CHANGED = "presence.changed"
NOTIFICATION_CREATED = "notification.created"
TYPING_STARTED = "typing.started"
JOIN_REQUEST_CREATED = "join_request.created"
JOIN_REQUEST_DECIDED = "join_request.decided"
FRIENDS_CHANGED = "friends.changed"
DM_SETTINGS_UPDATED = "dm.settings.updated"

#: How long a client shows someone as typing after one `typing.started`, unless renewed.
TYPING_EXPIRES_MS = 8_000

EVENT_NAMES = (
    MESSAGE_CREATED,
    MESSAGE_UPDATED,
    MESSAGE_DELETED,
    REACTION_ADDED,
    REACTION_REMOVED,
    CHANNEL_CREATED,
    CHANNEL_UPDATED,
    PRESENCE_CHANGED,
    NOTIFICATION_CREATED,
    TYPING_STARTED,
    JOIN_REQUEST_CREATED,
    JOIN_REQUEST_DECIDED,
    FRIENDS_CHANGED,
    DM_SETTINGS_UPDATED,
)


@dataclass(frozen=True)
class DomainEvent:
    """Something that has already been committed.

    Services return these; they never send anything themselves. The publisher
    turns each one into a v1 ``event`` envelope.
    """

    name: str
    data: dict[str, Any]
    #: Channel the event belongs to; subscription and authorization are checked against it.
    channel_id: str | None = None
    #: Deliver to this user's connections only (e.g. notifications) instead of a channel.
    target_user_id: str | None = None
    #: Connection session that caused the event; its own echo is not suppressed, only labelled.
    origin_command_id: str | None = field(default=None, compare=False)
    #: False for ephemeral channel events (typing) that are not part of the channel's history:
    #: they get no ``seq``, so missing one never makes a client resync.
    sequenced: bool = True


def message_view(raw: dict[str, Any]) -> dict[str, Any]:
    """Map a hydrated/legacy message dict to the v1 message object.

    Accepts both shapes the backend produces: the live/send shape (``username``)
    and the hydrated database shape (``sender_username``).
    """
    return {
        "id": str(raw.get("message_id", "")),
        "channel_id": raw.get("channel_id"),
        "author_id": str(raw.get("sender_user_id") or raw.get("sender_id") or ""),
        "author_name": raw.get("username") or raw.get("sender_username") or "",
        "author_avatar_url": raw.get("sender_avatar_url"),
        "content": raw.get("message") or "",
        "attachments": raw.get("attachments") or [],
        "reactions": [
            {
                "emoji": r.get("emoji"),
                "count": r.get("count", len(r.get("user_ids") or [])),
                "user_ids": r.get("user_ids") or [],
            }
            for r in (raw.get("reactions") or [])
            if isinstance(r, dict)
        ],
        "created_at": raw.get("sent_at"),
        "edit_count": raw.get("edit_count") or 0,
        "last_edited_at": raw.get("last_edited_at"),
        "reply_to_message_id": raw.get("reply_to_message_id"),
        #: The answered message as {message_id, author_id, author_name, author_avatar_url,
        #: content, has_attachments, deleted}, or null for a message that isn't a reply.
        "reply_to": raw.get("reply_to"),
        #: Set when this message was forwarded from another one (its id; clients only need to know it is set).
        "forwarded_from_message_id": raw.get("forwarded_from_message_id"),
    }
