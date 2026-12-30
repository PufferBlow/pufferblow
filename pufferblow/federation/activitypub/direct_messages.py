"""Direct messages: sending, editing, deleting, forwarding and receiving them."""

from __future__ import annotations

import datetime
import json
import mimetypes
import uuid

from loguru import logger

from pufferblow.federation.activitypub.content import note_text, text_to_html
from pufferblow.federation.activitypub.peer import ActivityPubPeer
from pufferblow.federation.activitypub.vocabulary import extended_context
from pufferblow.federation.peers import host_of


def _attachment_url(item) -> str | None:
    """Coerce an attachment item to its URL string.

    DM attachments live in the database as a JSON list that may hold
    either bare URL strings (the legacy / federation-inbound shape)
    or typed dicts with ``url`` + metadata (the new shape produced
    by the client's file picker). Federation outbound consumes URLs
    only, so the local format normaliser strips the metadata
    before serialisation.
    """
    if isinstance(item, str):
        s = item.strip()
        return s or None
    if isinstance(item, dict):
        url = item.get("url")
        if isinstance(url, str) and url.strip():
            return url.strip()
    return None


class DirectMessageMixin:
    """Part of ``ActivityPubManager``."""

    def _object_uri_for_message(self, row, base_url: str) -> str:
        """The ActivityPub object id a message is addressable as.

        `remote_object_uri` wins when set (the message arrived from a
        remote peer under THEIR id); otherwise falls back to our own
        deterministic `{base_url}/ap/objects/{message_id}` scheme (used for
        anything we authored).
        """
        return row.remote_object_uri or f"{base_url}/ap/objects/{row.message_id}"

    def _build_note(
        self, *, row, author_uri: str, recipient_uri: str, text: str, base_url: str
    ) -> dict:
        """The ``Note`` for one of our messages, shaped so that other software reads it as a direct message."""
        published = row.sent_at or datetime.datetime.now(datetime.UTC)
        if (
            published.tzinfo is None
        ):  # SQLite forgets the zone; everything is stored as UTC
            published = published.replace(tzinfo=datetime.UTC)
        peer = self.database_handler.get_activitypub_actor_by_uri(recipient_uri)
        name = peer.preferred_username if peer else recipient_uri.rsplit("/", 1)[-1]
        note = {
            "id": f"{base_url}/ap/objects/{row.message_id}",
            "type": "Note",
            "attributedTo": author_uri,
            "to": [recipient_uri],
            "published": published.isoformat(),
            "content": text_to_html(text),
            "source": {"content": text, "mediaType": "text/markdown"},
            # Mastodon counts a message as direct only when the people it is for are mentioned.
            "tag": [
                {
                    "type": "Mention",
                    "href": recipient_uri,
                    "name": f"@{name}@{recipient_uri.split('/')[2]}",
                }
            ],
            "conversation": row.conversation_id,
            "attachment": [
                document
                for item in (row.attachments or [])
                if (document := self._attachment_document(item, base_url))
            ],
            "sensitive": False,
            "pufferblow:visibility": "direct",
            "pufferblow:kind": "dm",
        }
        for key, source_id in (
            ("inReplyTo", row.reply_to_message_id),
            ("pufferblow:forwardedFrom", row.forwarded_from_message_id),
        ):
            if source_id:
                source = self.database_handler.get_message_by_id(message_id=source_id)
                if source is not None:
                    note[key] = self._object_uri_for_message(source, base_url)
        return note

    def _attachment_document(self, item, base_url: str) -> dict | None:
        """An attachment as a file other servers can fetch: a full address and what kind of file it is."""
        url = _attachment_url(item)
        if not url:
            return None
        if url.startswith("/"):
            url = f"{base_url}{url}"
        if not url.startswith(("http://", "https://")):
            return None
        details = item if isinstance(item, dict) else {}
        media_type = str(details.get("type") or "")
        if "/" not in media_type:
            media_type = ""
            _, marker, file_hash = url.partition("/storage/")
            if marker:
                stored = self.database_handler.get_file_object_by_hash(
                    file_hash.split("?")[0]
                )
                media_type = getattr(stored, "mime_type", None) or ""
        media_type = (
            media_type
            or mimetypes.guess_type(str(details.get("filename") or url))[0]
            or "application/octet-stream"
        )
        document = {"type": "Document", "mediaType": media_type, "url": url}
        if details.get("filename"):
            document["name"] = str(details["filename"])
        return document

    async def send_direct_message(
        self,
        local_user_id: str,
        peer: str,
        message: str,
        base_url: str,
        sent_at: str | None = None,
        attachments: list[str] | None = None,
        reply_to_message_id: str | None = None,
        forwarded_from_message_id: str | None = None,
    ) -> dict:
        """
        Send a direct message to local or remote peer. Remote delivery uses ActivityPub Create(Note).

        `reply_to_message_id`/`forwarded_from_message_id` are stored locally
        either way. Federated as the Note's `inReplyTo` when the reply target
        resolves to an addressable object id (see `_object_uri_for_message`)
        — always true for a reply to anything previously sent or received
        through this same mechanism, so in practice this just works.
        """
        # Allow attachment-only / sticker-only DMs: the route layer
        # already enforces "at least one of body OR attachments OR
        # sticker_ids must be present" before reaching here. Blocking
        # empty bodies here too would reject legitimate
        # attachment-only sends (the file/sticker IS the message,
        # body is just an a11y hint). The check below also strips
        # noise from the attachments list — entries with no URL
        # don't count as a real attachment.
        has_real_attachment = any(_attachment_url(item) for item in (attachments or []))
        if (
            not isinstance(message, str) or not message.strip()
        ) and not has_real_attachment:
            raise ValueError(
                "Direct message must include a body or at least one attachment"
            )

        local_actor = self.ensure_local_actor(user_id=local_user_id, base_url=base_url)
        peer_info = await self._resolve_peer(peer=peer, base_url=base_url)
        conversation_id = self._conversation_id(
            local_actor.actor_uri, peer_info.actor_uri
        )

        # Persist local copy
        local_message = self.messages_manager.send_direct_message(
            user_id=local_user_id,
            conversation_id=conversation_id,
            message=message,
            attachments=attachments or [],
            sent_at=sent_at,
            reply_to_message_id=reply_to_message_id,
            forwarded_from_message_id=forwarded_from_message_id,
        )
        # Both people are on record from the first message, so the sender's own conversation list
        # shows it before the other person has replied.
        self.database_handler.record_dm_members(
            conversation_id, [str(local_user_id), peer_info.user_id]
        )

        if peer_info.is_local and peer_info.user_id:
            await self.websockets_manager.broadcast_to_user(
                user_id=peer_info.user_id,
                message={
                    "type": "message",
                    "conversation_id": conversation_id,
                    "message_id": str(local_message.message_id),
                    "sender_user_id": str(local_user_id),
                    "message": message,
                    "sent_at": (
                        local_message.sent_at.isoformat()
                        if local_message.sent_at
                        else None
                    ),
                    "attachments": attachments or [],
                    "reply_to_message_id": reply_to_message_id,
                    "reply_to": (
                        self.messages_manager.reply_preview(reply_to_message_id)
                        if reply_to_message_id
                        else None
                    ),
                    "forwarded_from_message_id": forwarded_from_message_id,
                    "federated": False,
                    **self._sender_fields(local_user_id),
                },
            )
            return {
                "conversation_id": conversation_id,
                "message_id": str(local_message.message_id),
                "delivered_local": True,
                "delivered_remote": False,
            }

        # Remote ActivityPub DM delivery
        note_object = self._build_note(
            row=local_message,
            author_uri=local_actor.actor_uri,
            recipient_uri=peer_info.actor_uri,
            text=message,
            base_url=base_url,
        )
        object_uri = note_object["id"]
        activity_uri = f"{base_url}/ap/activities/{uuid.uuid4()}"
        activity = {
            "@context": extended_context(),
            "id": activity_uri,
            "type": "Create",
            "actor": local_actor.actor_uri,
            "to": [peer_info.actor_uri],
            "object": note_object,
        }

        self.database_handler.store_activitypub_outbox_activity(
            activity_uri=activity_uri,
            activity_type="Create",
            actor_uri=local_actor.actor_uri,
            payload_json=json.dumps(activity),
            object_uri=object_uri,
        )
        delivery_target = peer_info.shared_inbox_uri or peer_info.inbox_uri
        self.delivery.enqueue(delivery_target, activity)
        return {
            "conversation_id": conversation_id,
            "message_id": str(local_message.message_id),
            "activity_id": activity_uri,
            "delivered_local": False,
            "delivered_remote": True,
            "delivery_target": delivery_target,
        }

    async def _resolve_dm_peer_actor(
        self, *, conversation_id: str, viewer_user_id: str, base_url: str
    ) -> ActivityPubPeer | None:
        """Resolve the other participant in a DM conversation.

        Same approach `list_dm_conversations` already uses. Returns `None`
        for an outgoing-only conversation (no reply yet) — same known
        limitation noted there: recovering the peer without a
        conversation_members table isn't possible when the viewer is the
        only sender so far.
        """
        peer_user_id = self.database_handler.get_conversation_other_sender(
            conversation_id=conversation_id, viewer_user_id=viewer_user_id
        )
        if peer_user_id is None:
            return None

        peer_actor_row = self.database_handler.get_dm_actor(peer_user_id)
        if peer_actor_row is not None:
            return ActivityPubPeer(
                actor_uri=peer_actor_row.actor_uri,
                preferred_username=peer_actor_row.preferred_username,
                is_local=peer_actor_row.is_local,
                user_id=peer_user_id,
                inbox_uri=peer_actor_row.inbox_uri,
                outbox_uri=peer_actor_row.outbox_uri,
                shared_inbox_uri=peer_actor_row.shared_inbox_uri,
            )
        local_peer_actor = self.ensure_local_actor(
            user_id=peer_user_id, base_url=base_url
        )
        return ActivityPubPeer(
            actor_uri=local_peer_actor.actor_uri,
            preferred_username=local_peer_actor.preferred_username,
            is_local=True,
            user_id=peer_user_id,
            inbox_uri=local_peer_actor.inbox_uri,
            outbox_uri=local_peer_actor.outbox_uri,
            shared_inbox_uri=local_peer_actor.shared_inbox_uri,
        )

    async def send_update(
        self, local_user_id: str, message_id: str, new_content: str, base_url: str
    ) -> dict | None:
        """Federate a DM edit as an ActivityPub Update(Note).

        Returns `None` (nothing to federate) when the message isn't a DM,
        the peer is local, or the peer can't be resolved (see
        `_resolve_dm_peer_actor`) — the edit itself already happened via the
        existing local edit path before this is called; this only handles
        telling a remote peer about it.
        """
        message_row = self.database_handler.get_message_by_id(message_id=message_id)
        if message_row is None or not message_row.conversation_id:
            return None

        local_actor = self.ensure_local_actor(user_id=local_user_id, base_url=base_url)
        peer = await self._resolve_dm_peer_actor(
            conversation_id=message_row.conversation_id,
            viewer_user_id=local_user_id,
            base_url=base_url,
        )
        if peer is None or peer.is_local:
            return None

        note_object = self._build_note(
            row=message_row,
            author_uri=local_actor.actor_uri,
            recipient_uri=peer.actor_uri,
            text=new_content,
            base_url=base_url,
        )
        # Without this, other software takes an edit for the same message sent again and ignores it.
        note_object["updated"] = datetime.datetime.now(datetime.UTC).isoformat()
        object_uri = note_object["id"]
        activity_uri = f"{base_url}/ap/activities/{uuid.uuid4()}"
        activity = {
            "@context": extended_context(),
            "id": activity_uri,
            "type": "Update",
            "actor": local_actor.actor_uri,
            "to": [peer.actor_uri],
            "object": note_object,
        }
        self.database_handler.store_activitypub_outbox_activity(
            activity_uri=activity_uri,
            activity_type="Update",
            actor_uri=local_actor.actor_uri,
            payload_json=json.dumps(activity),
            object_uri=object_uri,
        )
        delivery_target = peer.shared_inbox_uri or peer.inbox_uri
        self.delivery.enqueue(delivery_target, activity)
        return {"activity_id": activity_uri, "delivery_target": delivery_target}

    async def send_delete(
        self, local_user_id: str, message_id: str, base_url: str
    ) -> dict | None:
        """Federate a DM deletion as an ActivityPub Delete.

        Same "nothing to federate" cases as `send_update`. Must be called
        BEFORE the local row is actually deleted — it needs the message's
        `conversation_id` to resolve the peer.
        """
        message_row = self.database_handler.get_message_by_id(message_id=message_id)
        if message_row is None or not message_row.conversation_id:
            return None

        local_actor = self.ensure_local_actor(user_id=local_user_id, base_url=base_url)
        peer = await self._resolve_dm_peer_actor(
            conversation_id=message_row.conversation_id,
            viewer_user_id=local_user_id,
            base_url=base_url,
        )
        if peer is None or peer.is_local:
            return None

        object_uri = f"{base_url}/ap/objects/{message_id}"
        activity_uri = f"{base_url}/ap/activities/{uuid.uuid4()}"
        activity = {
            "@context": self.ACTIVITYSTREAMS_CONTEXT,
            "id": activity_uri,
            "type": "Delete",
            "actor": local_actor.actor_uri,
            "to": [peer.actor_uri],
            "object": object_uri,
        }
        self.database_handler.store_activitypub_outbox_activity(
            activity_uri=activity_uri,
            activity_type="Delete",
            actor_uri=local_actor.actor_uri,
            payload_json=json.dumps(activity),
            object_uri=object_uri,
        )
        delivery_target = peer.shared_inbox_uri or peer.inbox_uri
        self.delivery.enqueue(delivery_target, activity)
        return {"activity_id": activity_uri, "delivery_target": delivery_target}

    async def forward_message(
        self, local_user_id: str, source_message, peer: str, base_url: str
    ) -> dict:
        """Forward an existing message (channel or DM) to a DM peer.

        Re-sends the source's decrypted content and attachments through
        `send_direct_message`, so forwarding a channel message into a DM or
        forwarding between two DMs both get full attachment/reply/federation
        handling for free. Caller is responsible for authorizing that
        `local_user_id` may read `source_message` (channel access or DM
        participation) BEFORE calling this — see the route for the actual
        check, kept there since it already has an `Authorizer` / `Principal`
        to check channel access with.
        """
        import base64

        plaintext = self.messages_manager.decrypt_message(
            user_id=str(source_message.sender_id),
            message_id=source_message.message_id,
            encrypted_message=base64.b64decode(source_message.hashed_message),
        )
        return await self.send_direct_message(
            local_user_id=local_user_id,
            peer=peer,
            message=plaintext,
            base_url=base_url,
            attachments=source_message.attachments or [],
            forwarded_from_message_id=source_message.message_id,
        )

    def _sender_fields(self, user_id: str) -> dict:
        """Author name and avatar for a live DM frame, so a client can draw the row."""
        try:
            user = self.database_handler.get_user(user_id=str(user_id))
        except Exception:
            user = None
        return {
            "username": getattr(user, "username", None) or "Unknown User",
            "sender_avatar_url": getattr(user, "avatar_url", None),
        }

    async def _handle_create(self, activity: dict, base_url: str) -> dict:
        """Handle create."""
        obj = activity.get("object", {})
        if not isinstance(obj, dict):
            return {
                "processed": True,
                "activity_type": "Create",
                "action": "stored_only",
            }

        if str(obj.get("type", "")) != "Note":
            return {
                "processed": True,
                "activity_type": "Create",
                "action": "non_note_ignored",
            }

        remote_actor_uri = str(activity.get("actor"))
        remote_object_uri = str(obj.get("id") or "").strip() or None
        if str(obj.get("attributedTo") or remote_actor_uri) != remote_actor_uri or (
            host_of(remote_object_uri or "") not in ("", host_of(remote_actor_uri))
        ):
            return {
                "processed": True,
                "activity_type": "Create",
                "action": "not_the_senders_object",
            }

        remote_actor = await self.fetch_remote_actor(actor_uri=remote_actor_uri)
        sender_user_id = self._ensure_remote_shadow_user(remote_actor=remote_actor)

        recipients = []
        for key in ("to", "cc"):
            value = obj.get(key) or activity.get(key) or []
            if isinstance(value, str):
                recipients.append(value)
            elif isinstance(value, list):
                recipients.extend([str(item) for item in value])

        local_targets = []
        for uri in recipients:
            actor = self.database_handler.get_activitypub_actor_by_uri(actor_uri=uri)
            if actor is not None and actor.is_local and actor.user_id:
                local_targets.append(actor)

        if not local_targets:
            return {
                "processed": True,
                "activity_type": "Create",
                "action": "no_local_recipient",
            }

        text_message = note_text(obj)
        # A peer whose media switch is off can send words but not pictures or files.
        raw_attachments = (
            (obj.get("attachment", []) or [])
            if self.peer_policy.policy_for(host_of(remote_actor_uri))["media"]
            else []
        )
        attachments: list[str] = []
        for item in raw_attachments:
            if isinstance(item, str):
                attachments.append(item)
            elif isinstance(item, dict) and item.get("href"):
                attachments.append(str(item["href"]))
            elif isinstance(item, dict) and item.get("url"):
                attachments.append(str(item["url"]))

        # Resolve inReplyTo back to a local row when it points at something
        # addressable via `_object_uri_for_message` (anything we've sent or
        # received before) — None otherwise, same best-effort posture as
        # everywhere else that crosses the remote-object-id boundary.
        reply_to_uri = str(obj.get("inReplyTo") or "").strip()
        parent = None
        if reply_to_uri:
            parent = self.database_handler.get_message_by_remote_object_uri(
                reply_to_uri
            )
            if parent is None:
                parent = self._local_message_from_object_uri(reply_to_uri, base_url)

        # A forward is only marked when its source was between the sender and one of ours, so that nobody can
        # point at a message they never had.
        source = self._local_message_from_object_uri(
            str(obj.get("pufferblow:forwardedFrom") or "").strip(), base_url
        )
        forwarded_from_message_id = (
            source.message_id
            if source is not None and self._sent_to(source, remote_actor_uri)
            else None
        )

        delivered = 0
        for target in local_targets:
            # Always derived from the two people, never taken from the sender: otherwise a peer could
            # write into any conversation whose id it can work out.
            conversation_id = self._conversation_id(
                remote_actor.actor_uri, target.actor_uri
            )
            # A reply may only quote a message from this same conversation.
            reply_to_message_id = (
                parent.message_id
                if parent is not None and parent.conversation_id == conversation_id
                else None
            )
            # A retry after a partial failure must not post the message twice.
            if remote_object_uri and self.database_handler.has_remote_message(
                remote_object_uri, conversation_id
            ):
                continue
            message_obj = self.messages_manager.send_direct_message(
                user_id=sender_user_id,
                conversation_id=conversation_id,
                message=text_message,
                attachments=attachments,
                sent_at=str(obj.get("published") or ""),
                reply_to_message_id=reply_to_message_id,
                forwarded_from_message_id=forwarded_from_message_id,
                remote_object_uri=remote_object_uri,
            )
            self.database_handler.record_dm_members(
                conversation_id, [str(sender_user_id), str(target.user_id)]
            )
            await self.websockets_manager.broadcast_to_user(
                user_id=str(target.user_id),
                message={
                    "type": "message",
                    "conversation_id": conversation_id,
                    "message_id": str(message_obj.message_id),
                    "sender_user_id": str(sender_user_id),
                    "message": text_message,
                    "sent_at": (
                        message_obj.sent_at.isoformat() if message_obj.sent_at else None
                    ),
                    "attachments": attachments,
                    "reply_to_message_id": reply_to_message_id,
                    "reply_to": (
                        self.messages_manager.reply_preview(reply_to_message_id)
                        if reply_to_message_id
                        else None
                    ),
                    "forwarded_from_message_id": forwarded_from_message_id,
                    **self._sender_fields(sender_user_id),
                    "federated": True,
                    "remote_actor_uri": remote_actor.actor_uri,
                },
            )
            delivered += 1

        return {
            "processed": True,
            "activity_type": "Create",
            "action": "dm_delivered",
            "delivered_count": delivered,
        }

    def _handle_update(self, activity: dict) -> dict:
        """Handle Update(Note) — resolves via `remote_object_uri` and applies
        the new body to the local row, same mechanism as `_handle_delete`.
        """
        obj = activity.get("object", {})
        if not isinstance(obj, dict) or str(obj.get("type", "")) != "Note":
            return {
                "processed": True,
                "activity_type": "Update",
                "action": "stored_only",
            }

        object_uri = str(obj.get("id") or "").strip()
        if not object_uri:
            return {
                "processed": True,
                "activity_type": "Update",
                "action": "stored_only",
            }

        row = self.database_handler.get_message_by_remote_object_uri(object_uri)
        if row is None or not self._authored_by(row, str(activity.get("actor", ""))):
            return {
                "processed": True,
                "activity_type": "Update",
                "action": "message_not_found",
            }

        new_content = note_text(obj)
        try:
            self.messages_manager.edit_message(
                message_id=row.message_id,
                editor_user_id=str(row.sender_id),
                new_body=new_content,
            )
        except (PermissionError, ValueError) as exc:
            logger.warning(
                f"Inbound Update could not be applied to {row.message_id}: {exc}"
            )
            return {
                "processed": True,
                "activity_type": "Update",
                "action": "edit_rejected",
            }
        return {
            "processed": True,
            "activity_type": "Update",
            "action": "message_updated",
        }

    def _handle_delete(self, activity: dict) -> dict:
        """Handle Delete — resolves the target via `remote_object_uri`
        (persisted by `_handle_create` since the object-tracking fix) and
        actually removes the local row.
        """
        obj = activity.get("object")
        object_uri = str(obj.get("id") if isinstance(obj, dict) else obj or "").strip()
        if not object_uri:
            return {
                "processed": True,
                "activity_type": "Delete",
                "action": "stored_only",
            }

        row = self.database_handler.get_message_by_remote_object_uri(object_uri)
        if row is None or not self._authored_by(row, str(activity.get("actor", ""))):
            return {
                "processed": True,
                "activity_type": "Delete",
                "action": "message_not_found",
            }

        self.messages_manager.delete_message(
            message_id=row.message_id, channel_id=row.channel_id
        )
        return {
            "processed": True,
            "activity_type": "Delete",
            "action": "message_deleted",
        }
