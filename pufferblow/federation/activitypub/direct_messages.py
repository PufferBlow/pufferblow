"""Direct messages: sending, editing, deleting, forwarding and receiving them."""

from __future__ import annotations

import datetime
import mimetypes

from fastapi.concurrency import run_in_threadpool
from loguru import logger

from pufferblow.core.config.config_model import instance_id_of
from pufferblow.federation.activitypub.content import address_channel_tags
from pufferblow.federation.activitypub.conversations import CANNOT_WRITE
from pufferblow.federation.activitypub.events import (
    DeleteMessage,
    DirectMessage,
    EditMessage,
    File,
    MessageDeleted,
    MessageEdited,
    MessagePosted,
    PostMessage,
)
from pufferblow.federation.activitypub.peer import ActivityPubPeer
from pufferblow.federation.peers import PeerError, host_of, normalize_host
from pufferblow.federation.remote_files import local_attachment
from pufferblow.services.messages.sealed import ATTACHMENT_TYPE, PLACEHOLDER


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

    def _message_of(
        self, *, row, recipient_uri: str, text: str, base_url: str
    ) -> DirectMessage:
        """One of our messages, with everything in it resolved to addresses other servers understand."""
        published = row.sent_at or datetime.datetime.now(datetime.UTC)
        if published.tzinfo is None:  # a time without a zone is UTC
            published = published.replace(tzinfo=datetime.UTC)
        peer = self.database_handler.get_activitypub_actor_by_uri(recipient_uri)

        def address_of(message_id) -> str | None:
            source = (
                self.database_handler.get_message_by_id(message_id=message_id)
                if message_id
                else None
            )
            return (
                None
                if source is None
                else self._object_uri_for_message(source, base_url)
            )

        return DirectMessage(
            id=f"{base_url}/ap/objects/{row.message_id}",
            conversation_id=row.conversation_id,
            text=text,
            published=published,
            recipient_name=(
                peer.preferred_username if peer else recipient_uri.rsplit("/", 1)[-1]
            ),
            encrypted=row.encrypted,
            reply_to=address_of(row.reply_to_message_id),
            forwarded_from=address_of(row.forwarded_from_message_id),
            files=[
                file
                for item in (row.attachments or [])
                if (file := self._file_of(item, base_url))
            ],
        )

    def _file_of(self, item, base_url: str) -> File | None:
        """An attachment as a file other servers can fetch: a full address and what kind of file it is."""
        url = _attachment_url(item)
        if not url:
            return None
        if url.startswith("/"):
            url = f"{base_url}{url}"
        if not url.startswith(("http://", "https://")):
            return None
        details = item if isinstance(item, dict) else {}
        is_sticker = details.get("type") == "sticker"
        media_type = str(details.get("media_type") or details.get("type") or "")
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
        name = (details.get("display_name") if is_sticker else None) or details.get(
            "filename"
        )
        return File(
            url=url,
            media_type=media_type,
            name=str(name) if name else None,
            sticker_of=(
                details.get("server") or host_of(base_url) if is_sticker else None
            ),
        )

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
        nonce: str | None = None,
        encrypted: dict | None = None,
    ) -> dict:
        """
        Send a direct message to local or remote peer. Remote delivery uses ActivityPub Create(Note).

        `reply_to_message_id`/`forwarded_from_message_id` are stored locally
        either way. Federated as the Note's `inReplyTo` when the reply target
        resolves to an addressable object id (see `_object_uri_for_message`)
        — always true for a reply to anything previously sent or received
        through this same mechanism, so in practice this just works.

        The sender's own devices get the message live as well. ``nonce`` is given back to them (only) in that
        frame, so the device that sent it recognises its own message.

        ``encrypted`` is the message sealed by the sender's app for the two people's devices. Nothing here can read
        it; ``message`` is then replaced by a placeholder.
        """
        if encrypted:
            message = PLACEHOLDER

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
        if self._is_blocked_between(local_user_id, peer_info.user_id):
            raise PermissionError(CANNOT_WRITE)
        if not peer_info.is_local and not peer_info.user_id:
            # On record from the first message, or an edit or a deletion before they answer would not reach them.
            peer_info.user_id = await run_in_threadpool(
                self._ensure_remote_shadow_user,
                await self.fetch_remote_actor(actor_uri=peer_info.actor_uri),
            )
        conversation_id = self._conversation_id(
            local_actor.actor_uri, peer_info.actor_uri
        )

        if encrypted and encrypted["conversation"] != conversation_id:
            raise ValueError("That message was encrypted for another conversation.")

        # Persist local copy
        local_message = self.messages_manager.send_direct_message(
            user_id=local_user_id,
            conversation_id=conversation_id,
            message=message,
            attachments=attachments or [],
            sent_at=sent_at,
            reply_to_message_id=reply_to_message_id,
            forwarded_from_message_id=forwarded_from_message_id,
            encrypted=encrypted,
        )
        # Both people are on record from the first message, so the sender's own conversation list
        # shows it before the other person has replied.
        self.database_handler.record_dm_members(
            conversation_id, [str(local_user_id), peer_info.user_id]
        )

        frame = {
            "type": "message",
            "conversation_id": conversation_id,
            "message_id": str(local_message.message_id),
            "sender_user_id": str(local_user_id),
            "message": message,
            "encrypted": encrypted,
            "sent_at": (
                local_message.sent_at.isoformat() if local_message.sent_at else None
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
        }
        await self.websockets_manager.broadcast_to_user(
            user_id=str(local_user_id),
            message={**frame, **({"nonce": nonce} if nonce else {})},
        )

        if peer_info.is_local and peer_info.user_id:
            if str(peer_info.user_id) != str(local_user_id):
                await self.websockets_manager.broadcast_to_user(
                    user_id=peer_info.user_id, message=frame
                )
            return {
                "conversation_id": conversation_id,
                "message_id": str(local_message.message_id),
                "attachments": attachments or [],
                "delivered_local": True,
                "delivered_remote": False,
            }

        # Remote ActivityPub DM delivery
        message_document = self._message_of(
            row=local_message,
            recipient_uri=peer_info.actor_uri,
            text=message,
            base_url=base_url,
        )
        activities = self.compose(
            MessagePosted(
                actor=local_actor.actor_uri,
                to=peer_info.actor_uri,
                base_url=base_url,
                message=message_document,
            )
        )
        delivery_target = peer_info.shared_inbox_uri or peer_info.inbox_uri
        self.send(activities, delivery_target, message_document.id)
        return {
            "conversation_id": conversation_id,
            "message_id": str(local_message.message_id),
            "attachments": attachments or [],
            "activity_id": activities[0]["id"],
            "delivered_local": False,
            "delivered_remote": True,
            "delivery_target": delivery_target,
        }

    async def _resolve_dm_peer_actor(
        self, *, conversation_id: str, viewer_user_id: str, base_url: str
    ) -> ActivityPubPeer | None:
        """Resolve the other participant in a DM conversation.

        Works before the peer has replied too. Returns `None` only for a
        conversation from before members were recorded that was never answered.
        """
        peer_user_id = self._other_dm_member(conversation_id, viewer_user_id)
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

        message_document = self._message_of(
            row=message_row,
            recipient_uri=peer.actor_uri,
            text=new_content,
            base_url=base_url,
        )
        activities = self.compose(
            MessageEdited(
                actor=local_actor.actor_uri,
                to=peer.actor_uri,
                base_url=base_url,
                message=message_document,
            )
        )
        delivery_target = peer.shared_inbox_uri or peer.inbox_uri
        self.send(activities, delivery_target, message_document.id)
        return {"activity_id": activities[0]["id"], "delivery_target": delivery_target}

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
        activities = self.compose(
            MessageDeleted(
                actor=local_actor.actor_uri,
                to=peer.actor_uri,
                base_url=base_url,
                object_id=object_uri,
            )
        )
        delivery_target = peer.shared_inbox_uri or peer.inbox_uri
        self.send(activities, delivery_target, object_uri)
        return {"activity_id": activities[0]["id"], "delivery_target": delivery_target}

    async def forward_message(
        self,
        local_user_id: str,
        source_message,
        peer: str,
        base_url: str,
        message: str | None = None,
        attachments: list | None = None,
        encrypted: dict | None = None,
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

        When either side of it is encrypted only the sender's app can do the re-sending: it gives the ``message`` or the
        ``encrypted`` one, and the ``attachments``, which are sent as they are.
        """
        import base64

        if message is not None or encrypted:
            return await self.send_direct_message(
                local_user_id=local_user_id,
                peer=peer,
                message=message or "",
                base_url=base_url,
                attachments=attachments or [],
                forwarded_from_message_id=source_message.message_id,
                encrypted=encrypted,
            )

        plaintext = self.messages_manager.decrypt_message(
            user_id=str(source_message.sender_id),
            message_id=source_message.message_id,
            encrypted_message=base64.b64decode(source_message.hashed_message),
        )
        if source_message.channel_id:
            plaintext = address_channel_tags(
                plaintext, instance_id_of(self.database_handler.config)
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

    def _takes_sticker_of(self, host: str | None) -> bool:
        """Whether a sticker of ``host`` may be shown here. True for a file that is not a sticker."""
        if host is None:
            return True
        try:
            return self.peer_policy.may_exchange(normalize_host(host), media=True)
        except PeerError:
            return False

    async def _handle_create(self, request: PostMessage, base_url: str) -> dict:
        remote_actor_uri = request.author
        remote_object_uri = request.object_id
        if request.attributed_to != remote_actor_uri or (
            host_of(remote_object_uri or "") not in ("", host_of(remote_actor_uri))
        ):
            return {
                "processed": True,
                "activity_type": "Create",
                "action": "not_the_senders_object",
            }

        remote_actor = await self.fetch_remote_actor(actor_uri=remote_actor_uri)
        sender_user_id = self._ensure_remote_shadow_user(remote_actor=remote_actor)

        local_targets = []
        for uri in request.recipients:
            actor = self.database_handler.get_activitypub_actor_by_uri(actor_uri=uri)
            if actor is not None and actor.is_local and actor.user_id:
                local_targets.append(actor)

        if not local_targets:
            return {
                "processed": True,
                "activity_type": "Create",
                "action": "no_local_recipient",
            }

        text_message = PLACEHOLDER if request.encrypted else request.text
        # A peer whose media switch is off can send words but not pictures or files.
        sender_host = host_of(remote_actor_uri)
        shown = self.peer_policy.policy_for(sender_host)["media"]
        attachments = [
            attachment
            for file in (request.attachments if shown else [])
            if self._takes_sticker_of(file.sticker_of)
            and (
                attachment := local_attachment(
                    file,
                    base_url=base_url,
                    secret=self.database_handler.config.JWT_SECRET,
                )
            )
        ]

        if request.encrypted:
            # Whatever their server calls them: what these files are is inside the message.
            attachments = [
                (
                    item
                    if item["type"] == "sticker"
                    else {**item, "type": ATTACHMENT_TYPE}
                )
                for item in attachments
            ]

        if (
            not attachments
            and not text_message.strip()
            and any(file.sticker_of for file in request.attachments)
        ):
            return {
                "processed": True,
                "activity_type": "Create",
                "action": "sticker_not_taken",
            }

        # Resolve inReplyTo back to a local row when it points at something
        # addressable via `_object_uri_for_message` (anything we've sent or
        # received before) — None otherwise, same best-effort posture as
        # everywhere else that crosses the remote-object-id boundary.
        reply_to_uri = request.reply_to
        parent = None
        if reply_to_uri:
            parent = self.database_handler.get_message_by_remote_object_uri(
                reply_to_uri
            )
            if parent is None:
                parent = self._local_message_from_object_uri(reply_to_uri, base_url)

        # A forward is only marked when its source was between the sender and one of ours, so that nobody can
        # point at a message they never had.
        source = self._local_message_from_object_uri(request.forwarded_from, base_url)
        forwarded_from_message_id = (
            source.message_id
            if source is not None and self._sent_to(source, remote_actor_uri)
            else None
        )

        delivered = 0
        for target in local_targets:
            # Their server is not told: a block is never announced to the one it is about.
            if self._is_blocked_between(sender_user_id, target.user_id):
                continue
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
                sent_at=request.published,
                reply_to_message_id=reply_to_message_id,
                forwarded_from_message_id=forwarded_from_message_id,
                remote_object_uri=remote_object_uri,
                encrypted=request.encrypted,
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
                    "encrypted": request.encrypted,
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

    async def _show_remote_change(self, row, payload: dict) -> None:
        """Tell our person in this conversation about an edit or delete by the other one. Best effort: it is done."""
        try:
            member = self.database_handler.get_dm_other_member(
                row.conversation_id, str(row.sender_id)
            )
            if member is None:
                return
            await self.websockets_manager.broadcast_to_user(
                user_id=member,
                message={
                    **payload,
                    "conversation_id": row.conversation_id,
                    "message_id": str(row.message_id),
                },
            )
        except Exception as exc:
            logger.warning(f"Showing a remote change to a DM failed: {exc}")

    async def _handle_update(self, request: EditMessage) -> dict:
        """Apply the new text to the message it names, if the sender wrote it."""
        row = self.database_handler.get_message_by_remote_object_uri(request.object_id)
        if row is None or not self._authored_by(row, request.author):
            return {
                "processed": True,
                "activity_type": "Update",
                "action": "message_not_found",
            }

        if self._is_blocked_in(row.conversation_id, str(row.sender_id)):
            return {
                "processed": True,
                "activity_type": "Update",
                "action": "edit_rejected",
            }

        try:
            result = self.messages_manager.edit_message(
                message_id=row.message_id,
                editor_user_id=str(row.sender_id),
                new_body=request.text,
                encrypted=request.encrypted,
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
        await self._show_remote_change(
            row,
            {
                "type": "message_edited",
                "message": result["message"],
                "encrypted": result["encrypted"],
                "edit_count": result["edit_count"],
                "last_edited_at": result["last_edited_at"],
            },
        )
        return {
            "processed": True,
            "activity_type": "Update",
            "action": "message_updated",
        }

    async def _handle_delete(self, request: DeleteMessage) -> dict:
        """Remove the message it names, if the sender wrote it."""
        row = self.database_handler.get_message_by_remote_object_uri(request.object_id)
        if row is None or not self._authored_by(row, request.author):
            return {
                "processed": True,
                "activity_type": "Delete",
                "action": "message_not_found",
            }

        self.messages_manager.delete_message(
            message_id=row.message_id, channel_id=row.channel_id
        )
        await self._show_remote_change(row, {"type": "message_deleted"})
        return {
            "processed": True,
            "activity_type": "Delete",
            "action": "message_deleted",
        }
