"""Follow, Accept, Reject and Undo."""

from __future__ import annotations

from pufferblow.federation.activitypub.events import (
    AcceptFollow,
    Follow,
    FollowAccepted,
    Followed,
    FollowRejected,
    RejectFollow,
    Unfollow,
    Unfollowed,
)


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

        activities = self.compose(
            Followed(
                actor=local_actor.actor_uri,
                to=remote_peer.actor_uri,
                base_url=base_url,
            )
        )
        activity_uri = activities[0]["id"]

        self.database_handler.create_or_update_activitypub_follow(
            local_actor_uri=local_actor.actor_uri,
            remote_actor_uri=remote_peer.actor_uri,
            follow_activity_uri=activity_uri,
            accepted=False,
            direction="outgoing",
        )
        delivery_target = remote_peer.shared_inbox_uri or remote_peer.inbox_uri
        self.send(activities, delivery_target, remote_peer.actor_uri)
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
            direction="outgoing",
        )
        if existing is None:
            raise ValueError("No outgoing follow found for this peer to undo")

        activities = self.compose(
            Unfollowed(
                actor=local_actor.actor_uri,
                to=remote_peer.actor_uri,
                base_url=base_url,
                follow_id=existing.follow_activity_uri,
            )
        )
        activity_uri = activities[0]["id"]
        self.database_handler.delete_activitypub_follow(
            local_actor_uri=local_actor.actor_uri,
            remote_actor_uri=remote_peer.actor_uri,
            direction="outgoing",
        )
        delivery_target = remote_peer.shared_inbox_uri or remote_peer.inbox_uri
        self.send(activities, delivery_target, existing.follow_activity_uri)
        return {
            "activity_id": activity_uri,
            "target_actor": remote_peer.actor_uri,
            "delivery_target": delivery_target,
        }

    async def _handle_follow(
        self, request: Follow, base_url: str, target_actor_uri: str | None
    ) -> dict:
        """Handle follow."""
        object_actor_uri = request.followed or str(target_actor_uri or "").strip()
        if not object_actor_uri:
            raise ValueError("Follow activity missing local target actor")
        if self.is_community_uri(object_actor_uri):
            return await self._join_community(request)

        local_actor = self.database_handler.get_activitypub_actor_by_uri(
            object_actor_uri
        )
        if local_actor is None or not local_actor.is_local or not local_actor.user_id:
            raise ValueError("Target actor not found on this instance")

        remote_actor = await self.fetch_remote_actor(actor_uri=request.author)
        existing = self.database_handler.get_activitypub_follow(
            local_actor_uri=local_actor.actor_uri,
            remote_actor_uri=remote_actor.actor_uri,
            direction="incoming",
        )
        waits = self.database_handler.approves_followers(local_actor.user_id) and not (
            existing and existing.accepted
        )
        self.database_handler.create_or_update_activitypub_follow(
            local_actor_uri=local_actor.actor_uri,
            remote_actor_uri=remote_actor.actor_uri,
            follow_activity_uri=request.follow_id,
            accepted=not waits,
            direction="incoming",
        )
        if waits:
            return {"processed": True, "activity_type": "Follow", "action": "waiting"}

        self._answer_person_follow(
            FollowAccepted,
            local_actor.actor_uri,
            remote_actor,
            request.activity,
            base_url,
        )
        return {"processed": True, "activity_type": "Follow", "action": "accepted"}

    def _answer_person_follow(
        self, event, ours: str, remote_actor, follow: dict, base_url: str
    ) -> None:
        activities = self.compose(
            event(
                actor=ours,
                to=remote_actor.actor_uri,
                base_url=base_url,
                follow=follow,
            )
        )
        self.send(
            activities,
            remote_actor.shared_inbox_uri or remote_actor.inbox_uri,
            str(follow.get("id") or ours),
        )

    def decide_follow(self, user_id: str, follower: str, *, approve: bool) -> bool:
        """A person answers someone waiting to follow them. False if nobody by that address is waiting."""
        ours = self.database_handler.get_activitypub_actor_by_user_id(user_id=user_id)
        if ours is None:
            return False
        pair = {
            "local_actor_uri": ours.actor_uri,
            "remote_actor_uri": follower,
            "direction": "incoming",
        }
        row = self.database_handler.get_activitypub_follow(**pair)
        if row is None or row.accepted:
            return False
        if approve:
            self.database_handler.accept_activitypub_follow(**pair)
        else:
            self.database_handler.delete_activitypub_follow(**pair)
        self._answer_person_follow(
            FollowAccepted if approve else FollowRejected,
            ours.actor_uri,
            self.database_handler.get_activitypub_actor_by_uri(follower),
            {
                "id": row.follow_activity_uri,
                "type": "Follow",
                "actor": follower,
                "object": ours.actor_uri,
            },
            self.canonical_base_url(),
        )
        return True

    def _handle_accept(self, request: AcceptFollow) -> dict:
        """Handle accept."""
        if request.followed and request.follower:
            self.database_handler.accept_activitypub_follow(
                local_actor_uri=request.follower,
                remote_actor_uri=request.author,
                direction="outgoing",
            )
        return {
            "processed": True,
            "activity_type": "Accept",
            "action": "follow_marked_accepted",
        }

    def _handle_reject(self, request: RejectFollow) -> dict:
        """A remote peer declined a Follow we sent: drop our outgoing follow."""
        removed = self.database_handler.delete_activitypub_follow(
            local_actor_uri=request.follower,
            remote_actor_uri=request.author,
            direction="outgoing",
        )
        return {
            "processed": True,
            "activity_type": "Reject",
            "action": "follow_removed" if removed else "follow_not_found",
        }

    def _handle_undo(self, request: Unfollow) -> dict:
        """An unfollow."""
        if self.is_community_uri(request.followed):
            return self._leave_community(request.author)
        removed = self.database_handler.delete_activitypub_follow(
            local_actor_uri=request.followed,
            remote_actor_uri=request.author,
            direction="incoming",
        )
        return {
            "processed": True,
            "activity_type": "Undo",
            "action": "follow_removed" if removed else "follow_not_found",
        }
