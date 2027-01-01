"""Message operations, independent of any transport.

The WebSocket command handlers and the HTTP routes that remain (send with files) both call this
service, so validation, authorization and persistence rules exist exactly once.
A method returns the value to send back to the caller plus the
:class:`DomainEvent` objects describing what changed. It never publishes: the
caller does that after the work has been committed.
"""

from __future__ import annotations

import math
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from loguru import logger

from pufferblow.core.errors import ApiError, ErrorCode
from pufferblow.realtime.protocol.commands import MAX_EMOJI_LENGTH
from pufferblow.realtime.protocol.events import (
    MESSAGE_CREATED,
    MESSAGE_DELETED,
    MESSAGE_UPDATED,
    NOTIFICATION_CREATED,
    REACTION_ADDED,
    REACTION_REMOVED,
    DomainEvent,
    message_view,
)
from pufferblow.services.audit.recorder import record
from pufferblow.services.notifications.notifications_manager import mentions_everyone
from pufferblow.services.principals.authorizer import Authorizer
from pufferblow.services.principals.principal import Principal
from pufferblow.services.stickers.across_servers import (
    is_outside_sticker,
    refused,
    rule_against,
)

#: Who may use ``@everyone``: the privilege the owner, administrators and moderators share (and
#: regular members lack), so it needs no new role data on instances that already exist.
EVERYONE_PRIVILEGE = "moderate_content"
#: Who slow mode does not hold back.
SLOW_MODE_EXEMPT_PRIVILEGE = "moderate_content"

#: ``(max_message_length, max_total_attachment_mb)``
MessagePolicy = Callable[[], tuple[int, int]]


@dataclass
class ServiceResult:
    value: dict[str, Any]
    events: list[DomainEvent] = field(default_factory=list)


def _iso(value: Any) -> str | None:
    if value is None or isinstance(value, str):
        return value
    return value.isoformat() if isinstance(value, datetime) else str(value)


def _public_reactions(summary: list[dict]) -> list[dict]:
    """Reaction summaries as broadcast to everyone: no per-viewer flag."""
    return [
        {k: v for k, v in entry.items() if k != "viewer_reacted"} for entry in summary
    ]


class MessageService:
    def __init__(
        self,
        *,
        messages_manager,
        channels_manager,
        database_handler,
        user_manager,
        authorizer: Authorizer,
        policy: MessagePolicy,
        stickers_manager=None,
        notifications_manager=None,
    ) -> None:
        self._messages = messages_manager
        self._channels = channels_manager
        self._db = database_handler
        self._users = user_manager
        self._authz = authorizer
        self._policy = policy
        self._stickers = stickers_manager
        self._notifications = notifications_manager

    # ── helpers ────────────────────────────────────────────────

    def _bot_sender_profile(self, bot_id: str) -> dict[str, Any]:
        bot_row = self._db.get_bot(bot_id)
        return {
            "username": bot_row.name if bot_row else "Unknown Bot",
            "avatar_url": None,
            "banner_url": None,
            "status": "online",
            "roles_ids": [],
            "about": None,
            "last_seen": None,
            "created_at": None,
        }

    def _load_message(self, channel_id: str, message_id: str):
        row = self._db.get_message_by_id(message_id=message_id)
        if row is None or str(row.channel_id) != str(channel_id):
            raise ApiError(
                ErrorCode.MESSAGES_NOT_FOUND, details={"message_id": message_id}
            )
        return row

    def _require_slow_mode_turn(self, principal: Principal, channel_id: str) -> None:
        """Hold back a sender who spoke too recently in a channel with slow mode. Moderators are exempt."""
        channel = self._channels.get_channel(channel_id=channel_id)
        wait = int(getattr(channel, "slow_mode_seconds", 0) or 0)
        if wait <= 0 or principal.has(SLOW_MODE_EXEMPT_PRIVILEGE):
            return
        left = self._db.claim_slow_mode_turn(
            channel_id, str(principal.id), wait, time.time()
        )
        if left > 0:
            seconds = math.ceil(left)
            raise ApiError(
                ErrorCode.CHANNELS_SLOW_MODE,
                user_message=f"Slow mode is on. You can send again in {seconds} {'second' if seconds == 1 else 'seconds'}.",
                details={"slow_mode_seconds": wait},
                retry_after_seconds=seconds,
            )

    # ── create ─────────────────────────────────────────────────

    def create(
        self,
        principal: Principal,
        channel_id: str,
        content: str,
        *,
        sticker_ids: Sequence[str] = (),
        attachments: Sequence[dict] = (),
        sent_at: str | None = None,
        reply_to_message_id: str | None = None,
        forwarded_from_message_id: str | None = None,
    ) -> ServiceResult:
        max_length, _ = self._policy()
        if len(content) > max_length:
            raise ApiError(
                ErrorCode.MESSAGES_TOO_LONG,
                user_message=f"Message exceeds the instance limit of {max_length} characters.",
            )
        if not content.strip() and not attachments and not sticker_ids:
            raise ApiError(
                ErrorCode.MESSAGES_EMPTY,
                user_message="Either a message or attachments must be provided.",
            )

        self._authz.require_send(principal, channel_id)

        if self._channels.get_channel_type(channel_id) == "voice":
            raise ApiError(ErrorCode.CHANNELS_VOICE_ONLY_NO_TEXT)

        # A reply can only answer a message in the same channel.
        if reply_to_message_id:
            self._load_message(channel_id, reply_to_message_id)

        attachment_objects = list(attachments) + self._resolve_stickers(sticker_ids)
        # Wherever it came from: a forwarded message can carry one too.
        if any(is_outside_sticker(item) for item in attachment_objects):
            reason = rule_against(principal, self._channels.get_channel(channel_id))
            if reason:
                raise refused(reason)

        # Last of the checks, so a message refused for another reason does not use up the turn.
        self._require_slow_mode_turn(principal, channel_id)

        # ``sender_id`` on the row is always the owning user (bots have no row of
        # their own for that FK to target); ``sender_bot_id`` records which bot, if
        # any, actually sent it.
        bot_id = principal.id.split(":", 1)[1] if principal.is_bot else None
        message_obj = self._messages.send_message(
            channel_id=channel_id,
            user_id=principal.accountable_user_id,
            message=content,
            attachments=attachment_objects,
            sent_at=sent_at if sent_at and sent_at.strip() else None,
            sender_bot_id=bot_id,
            reply_to_message_id=reply_to_message_id or None,
            forwarded_from_message_id=forwarded_from_message_id or None,
        )

        sender = (
            self._bot_sender_profile(bot_id)
            if principal.is_bot
            else self._users.user_profile(user_id=principal.id)
        )
        message_dict = {
            "message_id": str(message_obj.message_id),
            "sender_user_id": principal.id,
            "channel_id": channel_id,
            "message": content,
            "hashed_message": message_obj.hashed_message,
            "username": sender["username"],
            "sender_avatar_url": sender.get("avatar_url"),
            "sender_banner_url": sender.get("banner_url"),
            "sender_status": sender.get("status", "offline"),
            "sender_roles": sender.get("roles_ids", []),
            "sender_about": sender.get("about"),
            "sender_last_seen": sender.get("last_seen"),
            "sender_created_at": sender.get("created_at"),
            "sent_at": _iso(message_obj.sent_at),
            "attachments": attachment_objects,
            "reply_to_message_id": reply_to_message_id or None,
            "reply_to": (
                self._messages.reply_preview(reply_to_message_id)
                if reply_to_message_id
                else None
            ),
            "forwarded_from_message_id": forwarded_from_message_id or None,
        }

        events = [
            DomainEvent(
                name=MESSAGE_CREATED,
                data=message_view(message_dict),
                channel_id=channel_id,
            )
        ]
        events.extend(
            self._mention_events(
                content,
                principal.accountable_user_id,
                channel_id,
                str(message_obj.message_id),
                reply_to_message_id=reply_to_message_id or None,
                may_mention_everyone=principal.has(EVERYONE_PRIVILEGE),
            )
        )

        return ServiceResult(
            value={"message": message_view(message_dict), "raw": message_dict},
            events=events,
        )

    def _resolve_stickers(self, sticker_ids: Sequence[str]) -> list[dict]:
        if not sticker_ids or self._stickers is None:
            return []
        resolved: list[dict] = []
        for sticker_id in sticker_ids:
            row = self._db.get_sticker_by_id(sticker_id)
            if row is None or not row.is_active:
                raise ApiError(
                    ErrorCode.STICKERS_NOT_AVAILABLE,
                    user_message=f"Sticker '{sticker_id}' isn't available.",
                )
            resolved.append(
                {
                    "url": row.sticker_url,
                    "filename": row.filename,
                    "type": "sticker",
                    "size": 0,
                    "sticker_id": row.sticker_id,
                    "display_name": row.display_name,
                    "alias": row.alias,
                }
            )
        return resolved

    def _mention_events(
        self,
        content: str,
        sender_id: str,
        channel_id: str,
        message_id: str,
        reply_to_message_id: str | None = None,
        may_mention_everyone: bool = False,
    ) -> list[DomainEvent]:
        """Mention and reply notifications are best effort: failing here must never fail the send."""
        if self._notifications is None:
            return []
        events: list[DomainEvent] = []
        try:
            notifications = self._notifications.record_mentions_for_message(
                content=content,
                sender_user_id=sender_id,
                channel_id=channel_id,
                message_id=message_id,
                may_read=self._reader(channel_id),
            )
            # ``@everyone`` pings every member who can read the channel, but only when the sender may
            # moderate (owner, admins, moderators). From anyone else it is just text.
            if may_mention_everyone and mentions_everyone(content):
                notifications += self._notifications.record_everyone_for_message(
                    sender_user_id=sender_id,
                    channel_id=channel_id,
                    message_id=message_id,
                    recipient_ids=self._everyone_recipients(channel_id),
                    already_notified={str(n.user_id) for n in notifications},
                )
            if reply_to_message_id:
                notifications += self._notifications.record_reply_for_message(
                    sender_user_id=sender_id,
                    channel_id=channel_id,
                    message_id=message_id,
                    reply_to_message_id=reply_to_message_id,
                    already_notified={str(n.user_id) for n in notifications},
                )
            for notification in notifications:
                frame = self._notifications.serialize_for_broadcast(notification)
                events.append(
                    DomainEvent(
                        name=NOTIFICATION_CREATED,
                        data=frame,
                        target_user_id=str(notification.user_id),
                    )
                )
        except Exception:
            logger.exception(
                f"Mention-notification recording failed for message_id={message_id}"
            )
        return events

    def _everyone_recipients(self, channel_id: str) -> list[str]:
        """Who ``@everyone`` reaches: every member, or in a private channel those allowed to read it."""
        may_read = self._reader(channel_id)
        return [
            uid for uid in (str(u) for u in self._db.get_users_id()) if may_read(uid)
        ]

    def _reader(self, channel_id: str) -> Callable[[str], bool]:
        """Whether a person may read this channel (the rule of ``Authorizer.channel_reader``, by user id)."""
        if not self._channels.is_private(channel_id=channel_id):
            return lambda _user_id: True
        channel = self._channels.get_channel(channel_id=channel_id)
        members = {str(uid) for uid in getattr(channel, "allowed_users", None) or []}
        return lambda user_id: (
            str(user_id) in members
            or "view_private_channels"
            in self._users.get_user_privileges(user_id=user_id)
        )

    # ── edit ───────────────────────────────────────────────────

    def edit(
        self, principal: Principal, channel_id: str, message_id: str, content: str
    ) -> ServiceResult:
        cleaned = (content or "").strip()
        if not cleaned:
            raise ApiError(
                ErrorCode.MESSAGES_EMPTY, user_message="Edited message cannot be empty."
            )
        max_length, _ = self._policy()
        if len(cleaned) > max_length:
            raise ApiError(
                ErrorCode.MESSAGES_TOO_LONG,
                user_message=f"Message exceeds the instance limit of {max_length} characters.",
            )

        self._authz.require_send(principal, channel_id, "edit messages")
        row = self._load_message(channel_id, message_id)
        self._authz.require_edit(
            principal,
            channel_id,
            str(row.sender_id),
            getattr(row, "sender_bot_id", None),
        )

        result = self._messages.edit_message(
            message_id=message_id,
            editor_user_id=principal.accountable_user_id,
            new_body=cleaned,
        )

        data = {
            "id": message_id,
            "channel_id": channel_id,
            "content": result["message"],
            "edit_count": result["edit_count"],
            "last_edited_at": result["last_edited_at"],
        }
        return ServiceResult(
            value=data,
            events=[
                DomainEvent(name=MESSAGE_UPDATED, data=data, channel_id=channel_id)
            ],
        )

    # ── delete ─────────────────────────────────────────────────

    def delete(
        self, principal: Principal, channel_id: str, message_id: str
    ) -> ServiceResult:
        self._authz.require_channel_access(principal, channel_id)

        row = self._db.get_message_by_id(message_id=message_id)
        if row is None:
            # Already gone (for instance a retry after a lost acknowledgment): nothing to do.
            return ServiceResult(
                value={
                    "id": message_id,
                    "channel_id": channel_id,
                    "deleted": False,
                    "already_deleted": True,
                }
            )
        if str(row.channel_id) != str(channel_id):
            raise ApiError(
                ErrorCode.MESSAGES_NOT_FOUND, details={"message_id": message_id}
            )

        self._authz.require_delete(
            principal,
            channel_id,
            str(row.sender_id),
            getattr(row, "sender_bot_id", None),
        )
        self._messages.delete_message(message_id=message_id, channel_id=channel_id)
        if str(row.sender_id) != str(principal.accountable_user_id):
            self._record_deletion(principal, channel_id, str(row.sender_id))

        data = {"id": message_id, "channel_id": channel_id, "deleted_by": principal.id}
        return ServiceResult(
            value={
                "id": message_id,
                "channel_id": channel_id,
                "deleted": True,
                "already_deleted": False,
            },
            events=[
                DomainEvent(name=MESSAGE_DELETED, data=data, channel_id=channel_id)
            ],
        )

    def _record_deletion(
        self, principal: Principal, channel_id: str, author_id: str
    ) -> None:
        """Someone else's message was deleted. Whose and where is written down; what it said is not."""
        channel = self._db.get_channel_data(channel_id=channel_id)
        name = getattr(channel, "channel_name", None)
        record(
            self._db,
            "message_deleted",
            principal.accountable_user_id,
            f"Message deleted in #{name}" if name else "Message deleted",
            private=bool(getattr(channel, "is_private", True)),
            target_user_id=author_id,
            channel_id=channel_id,
            channel_name=name,
        )

    # ── reactions ──────────────────────────────────────────────

    def _normalise_emoji(self, emoji: str) -> str:
        value = (emoji or "").strip()
        if not value:
            raise ApiError(
                ErrorCode.VALIDATION_FIELD_REQUIRED,
                user_message="`emoji` cannot be empty.",
            )
        if len(value) > MAX_EMOJI_LENGTH:
            raise ApiError(
                ErrorCode.VALIDATION_FIELD_RANGE,
                user_message=f"`emoji` exceeds the {MAX_EMOJI_LENGTH}-character maximum.",
            )
        if self._stickers is not None and value.startswith("sticker:"):
            from pufferblow.services.stickers.stickers_manager import StickersError

            try:
                value = self._stickers.validate_reaction_key(value)
            except StickersError as exc:
                raise ApiError(
                    ErrorCode.STICKERS_NOT_AVAILABLE,
                    user_message=str(exc),
                    status=exc.status_code,
                )
        return value

    def add_reaction(
        self, principal: Principal, channel_id: str, message_id: str, emoji: str
    ) -> ServiceResult:
        value = self._normalise_emoji(emoji)

        self._authz.require_send(principal, channel_id, "react to messages")
        self._load_message(channel_id, message_id)

        newly_added = self._messages.add_reaction(
            message_id=message_id,
            user_id=principal.id,
            emoji=value,
            as_bot=principal.is_bot,
        )
        return self._reaction_result(
            principal,
            channel_id,
            message_id,
            value,
            REACTION_ADDED,
            changed=newly_added,
        )

    def remove_reaction(
        self, principal: Principal, channel_id: str, message_id: str, emoji: str
    ) -> ServiceResult:
        value = (emoji or "").strip()
        if not value:
            raise ApiError(
                ErrorCode.VALIDATION_FIELD_REQUIRED,
                user_message="`emoji` cannot be empty.",
            )

        self._authz.require_channel_access(principal, channel_id)
        self._load_message(channel_id, message_id)

        removed = self._messages.remove_reaction(
            message_id=message_id,
            user_id=principal.id,
            emoji=value,
            as_bot=principal.is_bot,
        )
        return self._reaction_result(
            principal, channel_id, message_id, value, REACTION_REMOVED, changed=removed
        )

    def _reaction_result(
        self,
        principal: Principal,
        channel_id: str,
        message_id: str,
        emoji: str,
        event_name: str,
        *,
        changed: bool,
    ) -> ServiceResult:
        summary = self._messages.get_reaction_summary(
            message_id=message_id, viewer_user_id=principal.id
        )
        public = _public_reactions(summary)
        value = {
            "message_id": message_id,
            "channel_id": channel_id,
            "emoji": emoji,
            "reactions": summary,
            "changed": changed,
        }
        if not changed:
            return ServiceResult(value=value)

        data = {
            "message_id": message_id,
            "channel_id": channel_id,
            "user_id": principal.id,
            "emoji": emoji,
            "reactions": public,
        }
        return ServiceResult(
            value=value,
            events=[DomainEvent(name=event_name, data=data, channel_id=channel_id)],
        )

    # ── history (used for resync) ──────────────────────────────

    def recent(self, principal: Principal, channel_id: str, limit: int) -> list[dict]:
        self._authz.require_channel_access(principal, channel_id)
        rows = self._messages.load_messages(
            channel_id=channel_id,
            messages_per_page=limit,
            page=1,
            viewer_user_id=principal.id,
        )
        if isinstance(rows, tuple):
            rows = rows[0]
        views = [message_view(row) for row in rows if isinstance(row, dict)]
        views.sort(key=lambda view: str(view["created_at"] or ""))
        return views
