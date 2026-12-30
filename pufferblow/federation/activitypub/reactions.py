"""Reactions on direct messages (Like, and undoing it)."""

from __future__ import annotations

import json
import uuid

from loguru import logger


class ReactionMixin:
    """Part of ``ActivityPubManager``."""

    async def _federate_dm_reaction(
        self, *, row, local_user_id: str, emoji: str, added: bool, base_url: str
    ) -> None:
        """Best-effort: tell the DM peer about a reaction add/remove.

        No-op when the peer is local. The object is the message's id as its author knows it, so a peer can place a
        reaction to their own message, or one of ours.
        """
        object_uri = self._object_uri_for_message(row, base_url)
        peer = await self._resolve_dm_peer_actor(
            conversation_id=row.conversation_id,
            viewer_user_id=local_user_id,
            base_url=base_url,
        )
        if peer is None or peer.is_local:
            return

        local_actor = self.ensure_local_actor(user_id=local_user_id, base_url=base_url)
        like_object = {"id": object_uri, "type": "Note"}
        if added:
            activity_uri = f"{base_url}/ap/activities/{uuid.uuid4()}"
            activity: dict = {
                "@context": self.ACTIVITYSTREAMS_CONTEXT,
                "id": activity_uri,
                "type": "Like",
                "actor": local_actor.actor_uri,
                "content": emoji,
                "object": like_object,
            }
            activity_type = "Like"
        else:
            activity_uri = f"{base_url}/ap/activities/{uuid.uuid4()}"
            activity = {
                "@context": self.ACTIVITYSTREAMS_CONTEXT,
                "id": activity_uri,
                "type": "Undo",
                "actor": local_actor.actor_uri,
                "object": {"type": "Like", "content": emoji, "object": like_object},
            }
            activity_type = "Undo"

        self.database_handler.store_activitypub_outbox_activity(
            activity_uri=activity_uri,
            activity_type=activity_type,
            actor_uri=local_actor.actor_uri,
            payload_json=json.dumps(activity),
            object_uri=object_uri,
        )
        self.delivery.enqueue(peer.shared_inbox_uri or peer.inbox_uri, activity)

    async def _notify_dm_reaction(
        self,
        *,
        row,
        local_user_id: str,
        emoji: str,
        added: bool,
        base_url: str,
        reactions: list[dict],
    ) -> None:
        """Tell the OTHER participant about a reaction add/remove.

        Local peer gets a WS broadcast (same shape family as the message
        broadcast in `send_direct_message`); remote peer gets Like/Undo(Like)
        federation via `_federate_dm_reaction`. Both are best-effort — a
        failure here never unwinds the reaction itself, which already
        committed.
        """
        peer = await self._resolve_dm_peer_actor(
            conversation_id=row.conversation_id,
            viewer_user_id=local_user_id,
            base_url=base_url,
        )
        if peer is not None and peer.is_local and peer.user_id:
            try:
                await self.websockets_manager.broadcast_to_user(
                    user_id=peer.user_id,
                    message={
                        "type": "reaction",
                        "conversation_id": row.conversation_id,
                        "message_id": row.message_id,
                        "emoji": emoji,
                        "added": added,
                        "reactor_user_id": str(local_user_id),
                        "reactions": reactions,
                    },
                )
            except Exception as exc:
                logger.warning(f"DM reaction WS broadcast failed: {exc}")
            return
        try:
            await self._federate_dm_reaction(
                row=row,
                local_user_id=local_user_id,
                emoji=emoji,
                added=added,
                base_url=base_url,
            )
        except Exception as exc:
            logger.warning(f"DM reaction federation failed: {exc}")

    async def add_dm_reaction(
        self, local_user_id: str, message_id: str, emoji: str, base_url: str
    ) -> dict:
        """Add a reaction to a DM message, authorized by conversation membership."""
        row = self.database_handler.get_message_by_id(message_id=message_id)
        if row is None or not row.conversation_id:
            raise ValueError("Message not found or is not a direct message")
        if not self.user_can_access_dm_message(local_user_id, row, base_url):
            raise PermissionError("Not a participant in this conversation")

        changed = self.messages_manager.add_reaction(
            message_id=message_id, user_id=local_user_id, emoji=emoji
        )
        summary = self.messages_manager.get_reaction_summary(
            message_id=message_id, viewer_user_id=local_user_id
        )
        if changed:
            await self._notify_dm_reaction(
                row=row,
                local_user_id=local_user_id,
                emoji=emoji,
                added=True,
                base_url=base_url,
                reactions=summary,
            )
        return {"changed": changed, "emoji": emoji, "reactions": summary}

    async def remove_dm_reaction(
        self, local_user_id: str, message_id: str, emoji: str, base_url: str
    ) -> dict:
        """Remove a reaction from a DM message, authorized by conversation membership."""
        row = self.database_handler.get_message_by_id(message_id=message_id)
        if row is None or not row.conversation_id:
            raise ValueError("Message not found or is not a direct message")
        if not self.user_can_access_dm_message(local_user_id, row, base_url):
            raise PermissionError("Not a participant in this conversation")

        changed = self.messages_manager.remove_reaction(
            message_id=message_id, user_id=local_user_id, emoji=emoji
        )
        summary = self.messages_manager.get_reaction_summary(
            message_id=message_id, viewer_user_id=local_user_id
        )
        if changed:
            await self._notify_dm_reaction(
                row=row,
                local_user_id=local_user_id,
                emoji=emoji,
                added=False,
                base_url=base_url,
                reactions=summary,
            )
        return {"changed": changed, "emoji": emoji, "reactions": summary}

    def _reaction_targets(self, object_uri: str, actor_uri: str, base_url: str) -> list:
        """The messages here that ``actor_uri`` may react to as ``object_uri``.

        Either one of our people's messages that was sent to them, or their own message, as we received it (a copy for
        each of our people it was addressed to).
        """
        ours = self._local_message_from_object_uri(object_uri, base_url)
        if ours is not None:
            return [ours] if self._sent_to(ours, actor_uri) else []
        return [
            row
            for row in self.database_handler.get_messages_by_remote_object_uri(
                object_uri
            )
            if self._authored_by(row, actor_uri)
        ]

    async def _show_remote_reaction(
        self, row, reactor_user_id: str, emoji: str, added: bool
    ) -> None:
        """Update the screen of our person in this conversation. Best effort: the reaction is already stored."""
        try:
            member = str(row.sender_id)
            if member == reactor_user_id:  # their own message, so ours is the other one
                member = self.database_handler.get_dm_other_member(
                    row.conversation_id, reactor_user_id
                )
            if member is None:
                return
            await self.websockets_manager.broadcast_to_user(
                user_id=member,
                message={
                    "type": "reaction",
                    "conversation_id": row.conversation_id,
                    "message_id": row.message_id,
                    "emoji": emoji,
                    "added": added,
                    "reactor_user_id": reactor_user_id,
                    "reactions": self.messages_manager.get_reaction_summary(
                        message_id=row.message_id, viewer_user_id=member
                    ),
                },
            )
        except Exception as exc:
            logger.warning(f"DM reaction WS broadcast failed: {exc}")

    async def _handle_like(self, activity: dict, base_url: str) -> dict:
        """Handle Like: a reaction from another server.

        The emoji rides in a non-standard `content` field (Pufferblow reactions are free-form strings); without it,
        a thumbs-up.
        """
        obj = activity.get("object")
        object_uri = str(obj.get("id") if isinstance(obj, dict) else obj or "").strip()
        if not object_uri:
            return {"processed": True, "activity_type": "Like", "action": "stored_only"}

        actor_uri = str(activity.get("actor", "")).strip()
        rows = self._reaction_targets(object_uri, actor_uri, base_url)
        if not rows:
            return {
                "processed": True,
                "activity_type": "Like",
                "action": "message_not_found",
            }

        emoji = str(activity.get("content") or "\U0001f44d")
        remote_actor = await self.fetch_remote_actor(actor_uri=actor_uri)
        reactor_user_id = self._ensure_remote_shadow_user(remote_actor=remote_actor)
        for row in rows:
            if self.messages_manager.add_reaction(
                message_id=row.message_id, user_id=reactor_user_id, emoji=emoji
            ):
                await self._show_remote_reaction(row, reactor_user_id, emoji, True)
        return {"processed": True, "activity_type": "Like", "action": "reaction_added"}

    async def _handle_unlike(self, activity: dict, base_url: str) -> dict:
        """Handle Undo(Like): take a reaction from another server back."""
        obj = activity.get("object", {})
        target = obj.get("object")
        object_uri = str(
            target.get("id") if isinstance(target, dict) else target or ""
        ).strip()
        actor_uri = str(activity.get("actor", "")).strip()
        rows = (
            self._reaction_targets(object_uri, actor_uri, base_url)
            if object_uri
            else []
        )
        if not rows:
            return {
                "processed": True,
                "activity_type": "Undo",
                "action": "message_not_found",
            }
        actor = self.database_handler.get_activitypub_actor_by_uri(actor_uri)
        if actor is None or not actor.user_id:
            return {"processed": True, "activity_type": "Undo", "action": "stored_only"}

        emoji = str(obj.get("content") or "\U0001f44d")
        removed = False
        for row in rows:
            if self.messages_manager.remove_reaction(
                message_id=row.message_id, user_id=str(actor.user_id), emoji=emoji
            ):
                removed = True
                await self._show_remote_reaction(row, str(actor.user_id), emoji, False)
        return {
            "processed": True,
            "activity_type": "Undo",
            "action": "reaction_removed" if removed else "reaction_not_found",
        }
