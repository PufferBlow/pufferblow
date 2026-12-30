"""Follow, Accept, Reject and Undo."""

from __future__ import annotations

import json
import uuid

# Avoid circular import — PingManager is resolved at runtime via TYPE_CHECKING
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    pass


class FollowMixin:
    """Part of ``ActivityPubManager``."""

    async def send_follow(
        self, local_user_id: str, remote_handle: str, base_url: str
    ) -> dict:
        """
        Send ActivityPub Follow from a local user to a remote actor.
        """
        local_actor = self.ensure_local_actor(user_id=local_user_id, base_url=base_url)
        remote_peer = await self._resolve_peer(peer=remote_handle, base_url=base_url)
        if remote_peer.is_local:
            raise ValueError("Follow target must be remote for federation follow flow")

        activity_uri = f"{base_url}/ap/activities/{uuid.uuid4()}"
        activity = {
            "@context": self.ACTIVITYSTREAMS_CONTEXT,
            "id": activity_uri,
            "type": "Follow",
            "actor": local_actor.actor_uri,
            "object": remote_peer.actor_uri,
        }

        self.database_handler.create_or_update_activitypub_follow(
            local_actor_uri=local_actor.actor_uri,
            remote_actor_uri=remote_peer.actor_uri,
            follow_activity_uri=activity_uri,
            accepted=False,
            direction="outgoing",
        )
        self.database_handler.store_activitypub_outbox_activity(
            activity_uri=activity_uri,
            activity_type="Follow",
            actor_uri=local_actor.actor_uri,
            payload_json=json.dumps(activity),
            object_uri=remote_peer.actor_uri,
        )

        delivery_target = remote_peer.shared_inbox_uri or remote_peer.inbox_uri
        self.delivery.enqueue(delivery_target, activity)
        return {
            "activity_id": activity_uri,
            "target_actor": remote_peer.actor_uri,
            "delivery_target": delivery_target,
        }

    async def send_undo_follow(
        self, local_user_id: str, remote_handle: str, base_url: str
    ) -> dict:
        """Unfollow: send Undo(Follow) and drop the local follow row.

        Mirrors `send_follow`'s peer resolution. Raises if there's no
        existing follow row for this pair — mirroring `send_follow`'s own
        "target must be remote" guard, there's nothing sensible to undo.
        """
        local_actor = self.ensure_local_actor(user_id=local_user_id, base_url=base_url)
        remote_peer = await self._resolve_peer(peer=remote_handle, base_url=base_url)
        if remote_peer.is_local:
            raise ValueError(
                "Unfollow target must be remote for federation follow flow"
            )

        existing = self.database_handler.get_activitypub_follow(
            local_actor_uri=local_actor.actor_uri,
            remote_actor_uri=remote_peer.actor_uri,
        )
        if existing is None or existing.direction != "outgoing":
            raise ValueError("No outgoing follow found for this peer to undo")

        activity_uri = f"{base_url}/ap/activities/{uuid.uuid4()}"
        activity = {
            "@context": self.ACTIVITYSTREAMS_CONTEXT,
            "id": activity_uri,
            "type": "Undo",
            "actor": local_actor.actor_uri,
            "object": {
                "id": existing.follow_activity_uri,
                "type": "Follow",
                "actor": local_actor.actor_uri,
                "object": remote_peer.actor_uri,
            },
        }
        self.database_handler.store_activitypub_outbox_activity(
            activity_uri=activity_uri,
            activity_type="Undo",
            actor_uri=local_actor.actor_uri,
            payload_json=json.dumps(activity),
            object_uri=existing.follow_activity_uri,
        )
        self.database_handler.delete_activitypub_follow(
            local_actor_uri=local_actor.actor_uri,
            remote_actor_uri=remote_peer.actor_uri,
        )
        delivery_target = remote_peer.shared_inbox_uri or remote_peer.inbox_uri
        self.delivery.enqueue(delivery_target, activity)
        return {
            "activity_id": activity_uri,
            "target_actor": remote_peer.actor_uri,
            "delivery_target": delivery_target,
        }

    async def _handle_follow(
        self, activity: dict, base_url: str, target_actor_uri: str | None
    ) -> dict:
        """Handle follow."""
        remote_actor_uri = str(activity.get("actor"))
        object_actor_uri = str(activity.get("object") or target_actor_uri or "").strip()
        if not object_actor_uri:
            raise ValueError("Follow activity missing local target actor")

        local_actor = self.database_handler.get_activitypub_actor_by_uri(
            object_actor_uri
        )
        if local_actor is None or not local_actor.is_local or not local_actor.user_id:
            raise ValueError("Target actor not found on this instance")

        remote_actor = await self.fetch_remote_actor(actor_uri=remote_actor_uri)
        self.database_handler.create_or_update_activitypub_follow(
            local_actor_uri=local_actor.actor_uri,
            remote_actor_uri=remote_actor.actor_uri,
            follow_activity_uri=str(activity.get("id") or ""),
            accepted=True,
            direction="incoming",
        )

        accept_id = f"{base_url}/ap/activities/{uuid.uuid4()}"
        accept_activity = {
            "@context": self.ACTIVITYSTREAMS_CONTEXT,
            "id": accept_id,
            "type": "Accept",
            "actor": local_actor.actor_uri,
            "object": activity,
        }
        self.database_handler.store_activitypub_outbox_activity(
            activity_uri=accept_id,
            activity_type="Accept",
            actor_uri=local_actor.actor_uri,
            payload_json=json.dumps(accept_activity),
            object_uri=str(activity.get("id") or ""),
        )
        self.delivery.enqueue(
            remote_actor.shared_inbox_uri or remote_actor.inbox_uri, accept_activity
        )
        return {"processed": True, "activity_type": "Follow", "action": "accepted"}

    def _handle_accept(self, activity: dict) -> dict:
        """Handle accept."""
        actor_uri = str(activity.get("actor", ""))
        obj = activity.get("object", {})
        if not isinstance(obj, dict):
            return {
                "processed": True,
                "activity_type": "Accept",
                "action": "stored_only",
            }

        follow_object_uri = str(obj.get("object", ""))
        follower_uri = str(obj.get("actor", ""))
        if follow_object_uri and follower_uri:
            self.database_handler.accept_activitypub_follow(
                local_actor_uri=follower_uri,
                remote_actor_uri=actor_uri,
            )
        return {
            "processed": True,
            "activity_type": "Accept",
            "action": "follow_marked_accepted",
        }

    def _handle_reject(self, activity: dict) -> dict:
        """Handle Reject. Currently only `Reject(Follow)` — a remote peer
        declined a Follow we sent. Removes our outgoing follow row.
        Pufferblow still auto-accepts every inbound follow (no
        pending-approval UX yet), so there's nothing to reciprocate here.
        """
        obj = activity.get("object", {})
        if not isinstance(obj, dict) or str(obj.get("type", "")) != "Follow":
            return {
                "processed": True,
                "activity_type": "Reject",
                "action": "stored_only",
            }

        remote_actor_uri = str(activity.get("actor", "")).strip()  # who rejected us
        local_actor_uri = str(obj.get("actor", "")).strip()  # us, the original follower
        if not local_actor_uri or not remote_actor_uri:
            return {
                "processed": True,
                "activity_type": "Reject",
                "action": "stored_only",
            }

        removed = self.database_handler.delete_activitypub_follow(
            local_actor_uri=local_actor_uri, remote_actor_uri=remote_actor_uri
        )
        return {
            "processed": True,
            "activity_type": "Reject",
            "action": "follow_removed" if removed else "follow_not_found",
        }

    def _handle_undo(self, activity: dict, base_url: str) -> dict:
        """Handle Undo — `Undo(Follow)` (an unfollow) or `Undo(Like)` (un-react)."""
        obj = activity.get("object", {})
        if not isinstance(obj, dict):
            return {"processed": True, "activity_type": "Undo", "action": "stored_only"}
        inner_type = str(obj.get("type", ""))

        if inner_type == "Like":
            target_uri = str(obj.get("object", "")).strip()
            row = (
                self._local_message_from_object_uri(target_uri, base_url)
                if target_uri
                else None
            )
            if row is None or not self._sent_to(row, str(activity.get("actor", ""))):
                return {
                    "processed": True,
                    "activity_type": "Undo",
                    "action": "message_not_found",
                }
            emoji = str(obj.get("content") or "\U0001f44d")
            remote_actor_uri = str(activity.get("actor", "")).strip()
            remote_actor_row = self.database_handler.get_activitypub_actor_by_uri(
                remote_actor_uri
            )
            reactor_user_id = (
                str(remote_actor_row.user_id)
                if remote_actor_row and remote_actor_row.user_id
                else None
            )
            if not reactor_user_id:
                return {
                    "processed": True,
                    "activity_type": "Undo",
                    "action": "stored_only",
                }
            removed = self.messages_manager.remove_reaction(
                message_id=row.message_id, user_id=reactor_user_id, emoji=emoji
            )
            return {
                "processed": True,
                "activity_type": "Undo",
                "action": "reaction_removed" if removed else "reaction_not_found",
            }

        if inner_type != "Follow":
            return {"processed": True, "activity_type": "Undo", "action": "stored_only"}

        remote_actor_uri = str(activity.get("actor", "")).strip()
        local_actor_uri = str(obj.get("object", "")).strip()
        if not local_actor_uri or not remote_actor_uri:
            return {"processed": True, "activity_type": "Undo", "action": "stored_only"}

        removed = self.database_handler.delete_activitypub_follow(
            local_actor_uri=local_actor_uri, remote_actor_uri=remote_actor_uri
        )
        return {
            "processed": True,
            "activity_type": "Undo",
            "action": "follow_removed" if removed else "follow_not_found",
        }
