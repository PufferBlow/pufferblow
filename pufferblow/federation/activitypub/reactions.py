"""Reactions on direct messages (Like, and undoing it)."""

from __future__ import annotations

import json
import uuid

# Avoid circular import — PingManager is resolved at runtime via TYPE_CHECKING
from typing import TYPE_CHECKING

from loguru import logger

if TYPE_CHECKING:
    pass


class ReactionMixin:
    """Part of ``ActivityPubManager``."""

    async def _federate_dm_reaction(
        self, *, row, local_user_id: str, emoji: str, added: bool, base_url: str
    ) -> None:
        """Best-effort: tell the DM peer about a reaction add/remove.

        No-ops when the peer is local (nothing to federate) or the message
        isn't addressable via our own deterministic object id scheme — a
        reaction on a message the PEER authored can't be federated back to
        them this way (same `_local_message_from_object_uri` restriction
        `_handle_like` documents: we can only tell a remote about a
        reaction to something WE sent them).
        """
        object_uri = self._object_uri_for_message(row, base_url)
        if not object_uri.startswith(f"{base_url}/ap/objects/"):
            return  # the message was THEIRS; nothing to federate here

        local_actor = self.ensure_local_actor(user_id=local_user_id, base_url=base_url)
        peer = await self._resolve_dm_peer_actor(
            conversation_id=row.conversation_id,
            viewer_user_id=local_user_id,
            base_url=base_url,
        )
        if peer is None or peer.is_local:
            return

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

    async def _handle_like(self, activity: dict, base_url: str) -> dict:
        """Handle Like — a remote peer reacting to a message of ours.

        The emoji rides in a non-standard `content` field (Pufferblow
        reactions are free-form strings, not the fixed `Like` semantic);
        absent that, defaults to a thumbs-up. Only resolves against our own
        deterministic object ids (`_local_message_from_object_uri`) — a
        remote can only React to something WE sent them, never to their own
        message via this path.
        """
        obj = activity.get("object")
        object_uri = str(obj.get("id") if isinstance(obj, dict) else obj or "").strip()
        if not object_uri:
            return {"processed": True, "activity_type": "Like", "action": "stored_only"}

        row = self._local_message_from_object_uri(object_uri, base_url)
        if row is None or not self._sent_to(row, str(activity.get("actor", ""))):
            return {
                "processed": True,
                "activity_type": "Like",
                "action": "message_not_found",
            }

        emoji = str(
            (activity.get("content") if isinstance(activity, dict) else None)
            or "\U0001f44d"
        )
        remote_actor_uri = str(activity.get("actor", "")).strip()
        remote_actor = await self.fetch_remote_actor(actor_uri=remote_actor_uri)
        reactor_user_id = self._ensure_remote_shadow_user(remote_actor=remote_actor)

        self.messages_manager.add_reaction(
            message_id=row.message_id, user_id=reactor_user_id, emoji=emoji
        )
        return {"processed": True, "activity_type": "Like", "action": "reaction_added"}
