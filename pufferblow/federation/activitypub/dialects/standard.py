"""Plain ActivityStreams, which every server gets unless it needs something else. No input or output."""

from __future__ import annotations

import datetime
import uuid

from pufferblow.federation.activitypub import events
from pufferblow.federation.activitypub.content import note_text, text_to_html
from pufferblow.federation.activitypub.vocabulary import (
    ACTIVITYSTREAMS,
    extended_context,
    file_document,
)
from pufferblow.services.messages.sealed import sealed_or_none

_THUMBS_UP = "\U0001f44d"


_PEOPLE = ("Person", "Service", "Group", "Application", "Organization")


def files_in(attachment) -> list[events.File]:
    """The files of a note: each an address alone, or a document saying what it is."""
    items = attachment if isinstance(attachment, list) else [attachment]
    files = []
    for item in items:
        if isinstance(item, str):
            item = {"url": item}
        if not isinstance(item, dict) or not (item.get("href") or item.get("url")):
            continue
        files.append(
            events.File(
                url=str(item.get("href") or item.get("url")),
                media_type=str(item.get("mediaType") or ""),
                name=str(item["name"]) if item.get("name") else None,
                sticker_of=str(item.get("pufferblow:sticker") or "") or None,
            )
        )
    return files


class StandardDialect:
    """Reading goes by the shape of an activity, so it does not matter who sent it."""

    name = "standard"

    # ── writing ───────────────────────────────────────────────

    def note(self, message: events.DirectMessage, author: str, to: str) -> dict:
        """A ``Note`` shaped so that other software reads it as a direct message."""
        note = {
            "id": message.id,
            "type": "Note",
            "attributedTo": author,
            "to": [to],
            "published": message.published.isoformat(),
            "content": text_to_html(message.text),
            "source": {"content": message.text, "mediaType": "text/markdown"},
            # Mastodon counts a message as direct only when the people it is for are mentioned.
            "tag": [
                {
                    "type": "Mention",
                    "href": to,
                    "name": f"@{message.recipient_name}@{to.split('/')[2]}",
                }
            ],
            "conversation": message.conversation_id,
            "attachment": [file_document(item) for item in message.files],
            "sensitive": False,
            "pufferblow:visibility": "direct",
            "pufferblow:kind": "dm",
        }
        if message.encrypted:
            note["pufferblow:encrypted"] = message.encrypted
        if message.reply_to:
            note["inReplyTo"] = message.reply_to
        if message.forwarded_from:
            note["pufferblow:forwardedFrom"] = message.forwarded_from
        return note

    def outbound(self, event: events.Outbound) -> list[dict]:
        new_id = f"{event.base_url}/ap/activities/{uuid.uuid4()}"

        def activity(kind: str, obj=None, *, context=ACTIVITYSTREAMS, **extra) -> dict:
            document = {
                "@context": context,
                "id": new_id,
                "type": kind,
                "actor": event.actor,
                **extra,
            }
            if obj is not None:
                document["object"] = obj
            return document

        def message_activity(kind: str, note: dict) -> dict:
            return activity(kind, note, context=extended_context(), to=[event.to])

        match event:
            case events.MessagePosted():
                note = self.note(event.message, event.actor, event.to)
                return [message_activity("Create", note)]
            case events.MessageEdited():
                note = self.note(event.message, event.actor, event.to)
                # Without this, other software takes an edit for the same message sent again and ignores it.
                note["updated"] = datetime.datetime.now(datetime.UTC).isoformat()
                return [message_activity("Update", note)]
            case events.MessageDeleted():
                return [activity("Delete", event.object_id, to=[event.to])]
            case events.ReactionAdded():
                target = {"id": event.object_id, "type": "Note"}
                return [activity("Like", target, content=event.emoji)]
            case events.ReactionRemoved():
                target = {"id": event.object_id, "type": "Note"}
                like = {"type": "Like", "content": event.emoji, "object": target}
                return [activity("Undo", like)]
            case events.ProfileChanged():
                return [activity("Update", event.document, to=[event.to])]
            case events.ProfileRemoved():
                return [activity("Delete", event.actor, to=[event.to])]
            case events.Followed():
                return [activity("Follow", event.to)]
            case events.Unfollowed():
                follow = {
                    "id": event.follow_id,
                    "type": "Follow",
                    "actor": event.actor,
                    "object": event.to,
                }
                return [activity("Undo", follow)]
            case events.FollowAccepted():
                return [activity("Accept", event.follow)]
            case events.FollowRejected():
                return [activity("Reject", event.follow)]
            case events.Pinged():
                ping = activity(
                    "Ping",
                    context=extended_context(),
                    to=[event.to],
                    published=event.published.isoformat(),
                )
                return [
                    {
                        **ping,
                        "id": f"{event.base_url}/ap/activities/ping-{event.ping_id}",
                        "pufferblow:pingId": event.ping_id,
                        "pufferblow:kind": "user_ping",
                        "pufferblow:message": event.text,
                        "pufferblow:expiresAt": event.expires_at.isoformat(),
                    }
                ]
            case events.PingAcknowledged():
                ack = activity(
                    "PingAck",
                    event.ping_uri,
                    context=extended_context(),
                    to=[event.to],
                    published=event.published.isoformat(),
                )
                return [
                    {
                        **ack,
                        "id": f"{event.base_url}/ap/activities/pingack-{uuid.uuid4()}",
                        "pufferblow:latencyMs": event.latency_ms,
                        "pufferblow:originalPingId": event.ping_id,
                        "pufferblow:kind": "user_ping_ack",
                    }
                ]
        raise TypeError(f"No activity for {type(event).__name__}")

    # ── reading ───────────────────────────────────────────────

    def inbound(self, activity: dict) -> events.Inbound:
        author = str(activity.get("actor", "")).strip()
        read = {
            "Create": self._create,
            "Update": self._update,
            "Delete": self._delete,
            "Like": self._like,
            "Undo": self._undo,
            "Follow": self._follow,
            "Accept": self._accept,
            "Reject": self._reject,
            "Ping": self._ping,
            "PingAck": self._ping_ack,
        }.get(str(activity.get("type", "")).strip())
        if read is None:
            return events.Ignored(author=author, action="stored_only")
        return read(activity, author)

    def _create(self, activity: dict, author: str) -> events.Inbound:
        obj = activity.get("object", {})
        if not isinstance(obj, dict):
            return events.Ignored(author=author, action="stored_only")
        if str(obj.get("type", "")) != "Note":
            return events.Ignored(author=author, action="non_note_ignored")

        recipients: list[str] = []
        for key in ("to", "cc"):
            value = obj.get(key) or activity.get(key) or []
            if isinstance(value, str):
                recipients.append(value)
            elif isinstance(value, list):
                recipients.extend(str(item) for item in value)

        attachments = files_in(obj.get("attachment"))

        return events.PostMessage(
            author=author,
            object_id=str(obj.get("id") or "").strip() or None,
            attributed_to=str(obj.get("attributedTo") or author),
            recipients=recipients,
            text=note_text(obj),
            attachments=attachments,
            published=str(obj.get("published") or ""),
            reply_to=str(obj.get("inReplyTo") or "").strip(),
            forwarded_from=str(obj.get("pufferblow:forwardedFrom") or "").strip(),
            encrypted=sealed_or_none(obj.get("pufferblow:encrypted")),
        )

    def _update(self, activity: dict, author: str) -> events.Inbound:
        obj = activity.get("object", {})
        if (
            isinstance(obj, dict)
            and str(obj.get("type", "")) in _PEOPLE
            and str(obj.get("id") or "") == author
        ):
            return events.UpdateProfile(author=author, document=obj)
        if isinstance(obj, dict) and str(obj.get("type", "")) == "Note":
            object_id = str(obj.get("id") or "").strip()
            if object_id:
                return events.EditMessage(
                    author=author,
                    object_id=object_id,
                    text=note_text(obj),
                    encrypted=sealed_or_none(obj.get("pufferblow:encrypted")),
                )
        return events.Ignored(author=author, action="stored_only")

    def _delete(self, activity: dict, author: str) -> events.Inbound:
        object_id = self._id_of(activity.get("object"))
        if not object_id:
            return events.Ignored(author=author, action="stored_only")
        if object_id == author:
            return events.DeleteActor(author=author)
        return events.DeleteMessage(author=author, object_id=object_id)

    def _like(self, activity: dict, author: str) -> events.Inbound:
        object_id = self._id_of(activity.get("object"))
        if not object_id:
            return events.Ignored(author=author, action="stored_only")
        # The emoji rides in `content`, which is not standard for a Like; without it, a thumbs-up.
        emoji = str(activity.get("content") or _THUMBS_UP)
        return events.AddReaction(author=author, object_id=object_id, emoji=emoji)

    def _undo(self, activity: dict, author: str) -> events.Inbound:
        undone = activity.get("object", {})
        kind = str(undone.get("type", "")) if isinstance(undone, dict) else ""
        if kind == "Like":
            return events.RemoveReaction(
                author=author,
                object_id=self._id_of(undone.get("object")),
                emoji=str(undone.get("content") or _THUMBS_UP),
            )
        if kind == "Follow":
            followed = str(undone.get("object", "")).strip()
            if followed:
                return events.Unfollow(author=author, followed=followed)
        return events.Ignored(author=author, action="stored_only")

    def _follow(self, activity: dict, author: str) -> events.Inbound:
        return events.Follow(
            author=author,
            followed=self._id_of(activity.get("object")),
            follow_id=str(activity.get("id") or ""),
            activity=activity,
        )

    def _accept(self, activity: dict, author: str) -> events.Inbound:
        follow = activity.get("object", {})
        if not isinstance(follow, dict):
            return events.Ignored(author=author, action="stored_only")
        return events.AcceptFollow(
            author=author,
            follower=str(follow.get("actor", "")),
            followed=str(follow.get("object", "")),
        )

    def _reject(self, activity: dict, author: str) -> events.Inbound:
        follow = activity.get("object", {})
        if isinstance(follow, dict) and str(follow.get("type", "")) == "Follow":
            follower = str(follow.get("actor", "")).strip()
            if follower:
                return events.RejectFollow(author=author, follower=follower)
        return events.Ignored(author=author, action="stored_only")

    def _ping(self, activity: dict, author: str) -> events.Inbound:
        to = activity.get("to") or []
        return events.Ping(
            author=author,
            activity_id=str(activity.get("id", "")),
            to=[to] if isinstance(to, str) else list(to),
            text=str(activity.get("pufferblow:message") or "").strip() or None,
            expires_at=str(activity.get("pufferblow:expiresAt")),
        )

    def _ping_ack(self, activity: dict, author: str) -> events.Inbound:
        latency = activity.get("pufferblow:latencyMs")
        try:
            latency_ms = int(latency) if latency is not None else None
        except (TypeError, ValueError):
            latency_ms = None
        return events.PingAck(
            author=author,
            ping_uri=str(activity.get("object", "")),
            latency_ms=latency_ms,
        )

    @staticmethod
    def _id_of(value) -> str:
        """An object given whole or only by its id."""
        return str(value.get("id") if isinstance(value, dict) else value or "").strip()
