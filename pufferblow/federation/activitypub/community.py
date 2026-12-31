"""The server as a community: its ``Group`` actor, and who may join, leave or be removed.

A follower from other software is the shadow user that stands for them, with the membership status ``federated``.
That is not ``active`` on purpose: they never sign in here, and must not be presented as one of our own people.
"""

from __future__ import annotations

import re

from fastapi.concurrency import run_in_threadpool

from pufferblow.federation.activitypub.content import text_to_html
from pufferblow.federation.activitypub.events import (
    Follow,
    FollowAccepted,
    FollowRejected,
)
from pufferblow.federation.activitypub.http_signatures import signer_of
from pufferblow.federation.peers import host_of
from pufferblow.services.instance.join_policy import ACTIVE, PENDING, JoinPolicy

#: The membership status of someone who is here only by following the community.
FEDERATED = "federated"
_NAME = re.compile(r"^[a-z0-9_.-]{2,32}$")
#: Who the community names as its moderators: anyone who may let people in or put them out.
_MODERATING = ("manage_join_requests", "kick_users", "ban_users")


class CommunityMixin:
    """Part of ``ActivityPubManager``."""

    # ── settings and documents ────────────────────────────────

    def community_uri(self) -> str:
        return f"{self.canonical_base_url()}/ap/community"

    def is_community_uri(self, uri: str) -> bool:
        # The path first: our own address is only worked out for something that could be it.
        return uri.endswith("/ap/community") and uri == self.community_uri()

    def is_community_name(self, name: str) -> bool:
        """Whether ``name`` is the address of the community, which no person may then take."""
        _, taken = self.database_handler.get_community()
        return name.strip().lower() == taken and self.community_is_served()

    def set_community(self, *, enabled: bool, name: str) -> None:
        name = name.strip().lower()
        if not _NAME.match(name):
            raise ValueError(
                "Use 2 to 32 letters, digits, dots, dashes or underscores."
            )
        host = self.canonical_base_url().split("://", 1)[-1]
        usernames = {
            str(item).lower() for item in self.database_handler.get_usernames()
        }
        if name == host or name in usernames:
            raise ValueError(f"'{name}' is already in use here.")
        self.database_handler.set_community(enabled=enabled, name=name)

    def community_is_served(self) -> bool:
        """Switched off, nobody new can find or join it; those who already did can still reach it."""
        enabled, _ = self.database_handler.get_community()
        return enabled or bool(self.database_handler.community_members())

    def community_actor(self) -> object:
        uri = self.community_uri()
        _, name = self.database_handler.get_community()
        existing = self.database_handler.get_activitypub_actor_by_uri(uri)
        if existing is not None and existing.preferred_username == name:
            return existing
        if existing is None:
            public_key_pem, private_key_pem = self._generate_keypair()
        else:
            public_key_pem = existing.public_key_pem
            private_key_pem = existing.private_key_pem
        return self.database_handler.upsert_activitypub_actor(
            actor_uri=uri,
            preferred_username=name,
            inbox_uri=f"{uri}/inbox",
            outbox_uri=f"{uri}/outbox",
            shared_inbox_uri=f"{self.canonical_base_url()}/ap/inbox",
            public_key_pem=public_key_pem,
            private_key_pem=private_key_pem,
            is_local=True,
        )

    def build_community_document(self) -> dict:
        document = self.build_actor_document(self.community_actor())
        del document["following"]
        server = self.database_handler.get_server()
        document.update(
            {
                "type": "Group",
                "name": getattr(server, "server_name", None)
                or document["preferredUsername"],
                "attributedTo": f"{self.community_uri()}/moderators",
                "manuallyApprovesFollowers": JoinPolicy(self.database_handler).mode()
                != "open",
            }
        )
        if description := getattr(server, "description", None):
            document["summary"] = text_to_html(description)
        picture = self._file_of(
            getattr(server, "avatar_url", None) or "", self.canonical_base_url()
        )
        if picture:
            document["icon"] = {
                "type": "Image",
                "mediaType": picture.media_type,
                "url": picture.url,
            }
        return document

    def community_moderators(self) -> list[str]:
        ids: set[str] = set()
        for privilege in _MODERATING:
            ids.update(
                str(item)
                for item in self.database_handler.user_ids_with_privilege(privilege)
            )
        uris = []
        for user_id in sorted(ids):
            try:
                actor = self.ensure_local_actor(user_id, self.canonical_base_url())
            except ValueError:
                continue
            uris.append(actor.actor_uri)
        return uris

    async def may_list_members(self, *, path: str, headers) -> bool:
        """Names go only to a signed request from a server that has a member here."""
        signer = signer_of(headers.get("signature", ""))
        hosts = {
            host_of(remote)
            for _, remote in self.database_handler.community_member_ids()
            if remote
        }
        if not signer or host_of(signer) not in hosts:
            return False
        try:
            await self.verify_fetch_signature(
                path=path, headers=headers, readers={signer}
            )
        except ValueError:
            return False
        return True

    # ── joining and leaving ───────────────────────────────────

    def _status_of(self, user_id: str) -> str:
        user = self.database_handler.get_user(user_id=str(user_id))
        return (getattr(user, "membership_status", None) or ACTIVE) if user else ""

    def _shut_out(self, user_id: str) -> bool:
        banned = self.user_manager.get_user_moderation_state(user_id).get("is_banned")
        return bool(banned) or self._status_of(user_id) == "kicked"

    def _answer_follow(
        self, event, actor: object, follow_id: str, follow: dict | None = None
    ) -> None:
        """Send Accept or Reject from the community. ``follow`` is rebuilt when the original is not at hand."""
        ours = self.community_actor()
        follow = follow or {
            "id": follow_id,
            "type": "Follow",
            "actor": actor.actor_uri,
            "object": ours.actor_uri,
        }
        activities = self.compose(
            event(
                actor=ours.actor_uri,
                to=actor.actor_uri,
                base_url=self.canonical_base_url(),
                follow=follow,
            )
        )
        self.send(activities, actor.shared_inbox_uri or actor.inbox_uri, follow_id)

    def _admit(
        self, actor: object, user_id: str, follow_id: str, follow: dict | None = None
    ) -> None:
        self.database_handler.save_community_follower(
            actor_uri=actor.actor_uri,
            user_id=user_id,
            follow_id=follow_id,
            state="member",
        )
        # Someone who already joined with their Pufferblow identity stays as they are: one member, not two.
        if self._status_of(user_id) != ACTIVE:
            self.database_handler.set_membership_status(user_id, FEDERATED)
        self._answer_follow(FollowAccepted, actor, follow_id, follow)

    async def _join_community(self, request: Follow) -> dict:
        def result(action: str) -> dict:
            return {"processed": True, "activity_type": "Follow", "action": action}

        enabled, _ = self.database_handler.get_community()
        actor = await self.fetch_remote_actor(actor_uri=request.author)
        row = self.database_handler.get_community_follower(actor.actor_uri)
        if not enabled and not (row and row["state"] == "member"):
            self._answer_follow(
                FollowRejected, actor, request.follow_id, request.activity
            )
            return result("community_closed")

        user_id = self._ensure_remote_shadow_user(remote_actor=actor)
        status = self._status_of(user_id)
        if self._shut_out(user_id):
            self._answer_follow(
                FollowRejected, actor, request.follow_id, request.activity
            )
            return result("refused")
        if status == ACTIVE or (row and row["state"] == "member"):
            self._admit(actor, user_id, request.follow_id, request.activity)
            return result("accepted")

        mode = JoinPolicy(self.database_handler).mode()
        if mode == "open":
            self._admit(actor, user_id, request.follow_id, request.activity)
            return result("accepted")
        if mode == "invite":  # a Follow cannot carry a code yet
            self._answer_follow(
                FollowRejected, actor, request.follow_id, request.activity
            )
            return result("invite_required")

        waiting = bool(row and row["state"] == PENDING)
        self.database_handler.save_community_follower(
            actor_uri=actor.actor_uri,
            user_id=user_id,
            follow_id=request.follow_id,
            state=PENDING,
        )
        if not waiting:
            host = host_of(actor.actor_uri)
            asked = await run_in_threadpool(
                self.database_handler.create_join_request,
                kind="follow",
                handle=f"{actor.preferred_username}@{host}",
                user_id=user_id,
                home_host=host,
                actor_uri=actor.actor_uri,
            )
            # Imported here: that module reads the running server, which is still being built when this one loads.
            from pufferblow.services.instance.join_announce import (
                announce_join_request,
            )

            await announce_join_request(asked)
        return result("waiting")

    def decide_community_follow(self, request: dict, *, approved: bool) -> None:
        """A moderator answered a waiting follow."""
        row = self.database_handler.community_follower_of(request["user_id"])
        if row is None or row["state"] != PENDING:
            return
        actor = self.database_handler.get_activitypub_actor_by_uri(row["actor_uri"])
        if approved and not self._shut_out(row["user_id"]):
            self._admit(actor, row["user_id"], row["follow_id"])
        else:
            self.database_handler.delete_community_follower(row["actor_uri"])
            self._answer_follow(FollowRejected, actor, row["follow_id"])

    def _withdraw_requests(self, user_id: str) -> None:
        for asked in self.database_handler.list_join_requests(PENDING):
            if asked["kind"] == "follow" and asked["user_id"] == user_id:
                self.database_handler.decide_join_request(
                    asked["request_id"], status="denied", decided_by="withdrawn"
                )

    def _leave_community(self, actor_uri: str) -> dict:
        row = self.database_handler.get_community_follower(actor_uri)
        # A removed person's row stays, so that "leaving" does not wipe the record of it.
        if row is None or row["state"] == "removed":
            action = "follow_not_found"
        else:
            self.database_handler.delete_community_follower(actor_uri)
            if self._status_of(row["user_id"]) == FEDERATED:
                self.database_handler.set_membership_status(row["user_id"], "remote")
            if row["state"] == PENDING:
                for asked in self.database_handler.list_join_requests(PENDING):
                    if asked["kind"] == "follow" and asked["user_id"] == row["user_id"]:
                        self.database_handler.decide_join_request(
                            asked["request_id"],
                            status="denied",
                            decided_by="withdrawn",
                        )
            action = "follow_removed"
        return {"processed": True, "activity_type": "Undo", "action": action}

    def remove_community_member(self, user_id: str) -> None:
        """Someone is being kicked or banned: tell their server, if they follow the community.

        Call it before their status changes. For someone who is here only by following, the row stays as
        ``removed``, so that reinstating them does not turn them into one of our own people.
        """
        row = self.database_handler.community_follower_of(user_id)
        if row is None or row["state"] == "removed":
            return
        actor = self.database_handler.get_activitypub_actor_by_uri(row["actor_uri"])
        if row["state"] == PENDING:
            self._withdraw_requests(row["user_id"])
        if self._status_of(user_id) == ACTIVE:
            self.database_handler.delete_community_follower(row["actor_uri"])
        else:
            self.database_handler.save_community_follower(**{**row, "state": "removed"})
        self._answer_follow(FollowRejected, actor, row["follow_id"])

    # ── the member list ───────────────────────────────────────

    def community_member_uris(self) -> list[str]:
        """Everyone who is a member, however they joined: their actor where they live."""
        base = self.canonical_base_url()
        return [
            remote or f"{base}/ap/users/{user_id}"
            for user_id, remote in self.database_handler.community_member_ids()
        ]
