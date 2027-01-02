"""Reading conversations back: their ids, their messages and the list of them."""

from __future__ import annotations

import hashlib

from loguru import logger

#: The same words whichever of the two blocked the other, so nobody learns that they were blocked.
CANNOT_WRITE = "You can't message this person."


def call_preview(call: dict) -> str:
    """What the conversation list shows for a call's line: the same for both people, in a few words."""
    outcome = call.get("outcome")
    if outcome == "completed":
        seconds = int(call.get("duration_seconds") or 0)
        minutes, rest = divmod(seconds, 60)
        hours, minutes = divmod(minutes, 60)
        length = (
            f"{hours} hr {minutes} min"
            if hours
            else f"{minutes} min" if minutes else f"{rest} sec"
        )
        return f"Voice call · {length}"
    if outcome == "declined":
        return "Call declined"
    return "Missed call"


class ConversationMixin:
    """Part of ``ActivityPubManager``."""

    @staticmethod
    def _conversation_id(actor_a: str, actor_b: str) -> str:
        """
        Stable conversation id for a pair of actor URIs.
        """
        key = "::".join(sorted([actor_a, actor_b]))
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return f"dm-{digest[:32]}"

    def _local_conversation_id(self, user_a: str, user_b: str) -> str | None:
        """The conversation two local people share, from their existing actors. None until both have one.

        Nothing is created here: this runs for people other than whoever's request happened to notice the call,
        so no address a request carried may decide where it goes. Both actors are made when the call starts
        (``prepare_dm_call``), the same way sending a direct message makes them.
        """
        actors = [
            self.database_handler.get_activitypub_actor_by_user_id(user_id=str(u))
            for u in (user_a, user_b)
        ]
        if not all(actors):
            return None
        return self._conversation_id(actors[0].actor_uri, actors[1].actor_uri)

    def _other_dm_member(self, conversation_id: str, viewer_user_id: str) -> str | None:
        """The other person in a DM: whoever else wrote in it, or who it was sent to when they have not answered."""
        return self.database_handler.get_conversation_other_sender(
            conversation_id=conversation_id, viewer_user_id=viewer_user_id
        ) or self.database_handler.get_dm_other_member(conversation_id, viewer_user_id)

    def _is_blocked_between(self, user_a: str, user_b: str | None) -> bool:
        """Whether one of the two blocked the other, so that nothing new passes between them."""
        return bool(
            self.friends_manager is not None
            and user_b
            and self.friends_manager.either_blocked(str(user_a), str(user_b))
        )

    def _is_blocked_in(self, conversation_id: str, user_id: str) -> bool:
        return self.friends_manager is not None and self._is_blocked_between(
            user_id, self._other_dm_member(conversation_id, user_id)
        )

    def require_may_write(self, conversation_id: str, user_id: str) -> None:
        """Raise ``PermissionError`` when a block stands between the two people in this conversation."""
        if self._is_blocked_in(conversation_id, user_id):
            raise PermissionError(CANNOT_WRITE)

    def local_dm_peer(self, conversation_id: str, viewer_user_id: str) -> str | None:
        """The other participant of a DM, if ``viewer_user_id`` is in it and the peer is local.

        A conversation id is derived from both participants' actor URIs, so recomputing it
        proves the viewer belongs to the conversation without trusting the caller. Returns
        ``None`` for a conversation the viewer is not in, a remote peer, or when one blocked the other.
        """
        peer_user_id = self._other_dm_member(conversation_id, viewer_user_id)
        if peer_user_id is None or self._is_blocked_between(
            viewer_user_id, peer_user_id
        ):
            return None
        viewer = self.database_handler.get_activitypub_actor_by_user_id(
            user_id=viewer_user_id
        )
        peer = self.database_handler.get_activitypub_actor_by_user_id(
            user_id=peer_user_id
        )
        if viewer is None or peer is None or not peer.is_local:
            return None
        if self._conversation_id(viewer.actor_uri, peer.actor_uri) != conversation_id:
            return None
        return str(peer_user_id)

    async def notify_local_dm_peer(
        self, local_user_id: str, message_id: str, payload: dict, base_url: str
    ) -> None:
        """Tell this person's other devices about an edit, delete or pin, and the other side of
        the DM when they are on this instance (a remote peer hears through federation instead).
        Best effort: the change itself has already happened."""
        try:
            row = self.database_handler.get_message_by_id(message_id=message_id)
            if row is None or not row.conversation_id:
                return
            peer = await self._resolve_dm_peer_actor(
                conversation_id=row.conversation_id,
                viewer_user_id=local_user_id,
                base_url=base_url,
            )
            to = {str(local_user_id)}
            if peer is not None and peer.is_local and peer.user_id:
                to.add(str(peer.user_id))
            for user_id in to:
                await self.websockets_manager.broadcast_to_user(
                    user_id=user_id,
                    message={
                        **payload,
                        "conversation_id": row.conversation_id,
                        "message_id": str(message_id),
                    },
                )
        except Exception as exc:
            logger.warning(f"Local DM peer notification failed: {exc}")

    def user_can_access_dm_message(self, user_id: str, row, base_url: str) -> bool:
        """Is `user_id` one of the two participants in `row`'s conversation?

        The sender always qualifies. Otherwise recomputes the conversation
        id for (this user's actor, the row's sender's actor) and checks it
        matches — the same verification `list_dm_conversations` already
        does, which guards against a conversation_id collision or a random
        uninvolved user passing in someone else's conversation.
        """
        if not row.conversation_id:
            return False
        if str(row.sender_id) == str(user_id):
            return True

        my_actor = self.ensure_local_actor(user_id=user_id, base_url=base_url)
        sender_actor_row = self.database_handler.get_dm_actor(str(row.sender_id))
        sender_actor_uri = (
            sender_actor_row.actor_uri
            if sender_actor_row is not None
            else self._actor_uri_for_user(str(row.sender_id), base_url)
        )
        expected = self._conversation_id(my_actor.actor_uri, sender_actor_uri)
        return expected == row.conversation_id

    async def load_direct_messages(
        self,
        viewer_user_id: str,
        peer: str,
        base_url: str,
        page: int,
        messages_per_page: int,
    ) -> dict:
        """
        Resolve peer and load conversation messages.
        """
        viewer_actor = self.ensure_local_actor(
            user_id=viewer_user_id, base_url=base_url
        )
        peer_actor = await self._resolve_peer(peer=peer, base_url=base_url)
        conversation_id = self._conversation_id(
            viewer_actor.actor_uri, peer_actor.actor_uri
        )
        messages = self.messages_manager.load_direct_messages(
            conversation_id=conversation_id,
            messages_per_page=messages_per_page,
            page=page,
        )
        return {
            "conversation_id": conversation_id,
            "peer_actor_uri": peer_actor.actor_uri,
            "messages": messages,
        }

    def _recover_dm_peer(
        self,
        conversation_id: str,
        viewer_user_id: str,
        viewer_actor_uri: str,
        base_url: str,
    ) -> str | None:
        """Find who a conversation is with by trying each local user against its hash, and remember the answer.

        For conversations the viewer started before participants were recorded. Remote people cannot be
        recovered this way (their address is not known from here).
        """
        for user_id in self.database_handler.local_user_ids():
            if user_id == str(viewer_user_id):
                continue
            if (
                self._conversation_id(viewer_actor_uri, self._actor_uri_of(user_id))
                == conversation_id
            ):
                self.database_handler.record_dm_members(
                    conversation_id, [str(viewer_user_id), user_id]
                )
                return user_id
        return None

    def list_dm_conversations(
        self,
        viewer_user_id: str,
        base_url: str,
    ) -> list[dict]:
        """List DM conversations the viewer participates in.

        Powers the conversation-list sidebar on the client. Returns
        an ordered (most-recent-first) list of conversation entries,
        each hydrated with the peer's identity, the last message
        preview, and the last-message timestamp so the UI can
        render the row without a second round-trip per conversation.

        Algorithm:

          1. Pull the universe of candidate conversation_ids from
             the DB — conversations where the viewer has either
             sent or received a message.
          2. For each candidate, find the OTHER participant
             (some sender_id in the conversation that isn't us).
          3. Verify the conversation truly involves the viewer by
             recomputing ``sha256(sorted([viewer_actor, peer_actor]))``
             — guards against junk rows or hash collisions on
             unrelated conversations.
          4. Hydrate peer info from the ``users`` table (covers
             both local users and federation shadow rows) and
             decrypt the last message body for preview.

        Returns list of dicts:

            {
              "conversation_id": str,
              "peer_user_id": str,
              "peer_username": str,
              "peer_origin_server": str,
              "peer_avatar_url": str | None,
              "peer_status": str,
              "last_message_at": str (ISO 8601),
              "last_message_preview": str (truncated to 120 chars),
              "last_message_id": str,
              "last_message_encrypted": dict | None (the preview is then a placeholder),
              "last_message_sender_is_me": bool,
            }
        """
        import base64

        viewer_actor_uri = self._actor_uri_of(viewer_user_id)
        candidates = self.database_handler.list_user_dm_conversation_candidates(
            viewer_user_id
        )

        conversations: list[dict] = []
        for candidate in candidates:
            conv_id = candidate["conversation_id"]

            # Find the peer = first sender in this conversation that
            # isn't us. None means the only sender was the viewer
            # (an outgoing-only conversation that never got a
            # reply); in that case we still want to surface it but
            # need to find the peer differently — for the v1
            # implementation we skip these since we can't recover
            # the peer's identity without a conversation_members
            # table.
            peer_user_id = self._other_dm_member(conv_id, viewer_user_id)
            if peer_user_id is None:
                # Sent before members were recorded, and never answered: matched by hash.
                peer_user_id = self._recover_dm_peer(
                    conv_id, viewer_user_id, viewer_actor_uri, base_url
                )
            if peer_user_id is None:
                continue

            # Resolve the peer's actor_uri. Local users have a
            # deterministic uri pattern; shadow users (federated)
            # have a row in activitypub_actors with the remote uri.
            peer_actor_row = self.database_handler.get_dm_actor(peer_user_id)
            if peer_actor_row is not None:
                peer_actor_uri = peer_actor_row.actor_uri
            else:
                peer_actor_uri = self._actor_uri_for_user(peer_user_id, base_url)

            # Verify the conversation_id matches the hash of
            # viewer + peer. Mismatches are conversations that
            # involve OTHER users; the candidates list is broad
            # (any conv where the viewer received a message
            # there could also be a junk row where another user
            # happens to be a sender). Verification protects us.
            expected = self._conversation_id(viewer_actor_uri, peer_actor_uri)
            if expected != conv_id:
                continue

            # Hydrate peer info from the users table.
            peer_user = self.database_handler.get_user(user_id=peer_user_id)
            if peer_user is None:
                # Shouldn't happen if the actor was found above,
                # but defensive — log and skip.
                logger.warning(
                    "DM conversation peer user_id={peer_id} missing from users table",
                    peer_id=peer_user_id,
                )
                continue

            # Decrypt the last message for the preview. Best-effort —
            # a decryption failure shouldn't drop the whole row,
            # we just show "[unavailable]" instead.
            last_msg = self.database_handler.get_message_by_id(
                message_id=candidate["last_message_id"]
            )
            preview = ""
            if last_msg is not None and last_msg.hashed_message:
                try:
                    decoded = self.messages_manager.decrypt_message(
                        user_id=str(last_msg.sender_id),
                        message_id=last_msg.message_id,
                        encrypted_message=base64.b64decode(last_msg.hashed_message),
                    )
                    preview = decoded.strip()
                except Exception as exc:
                    logger.warning(
                        "DM preview decrypt failed for message_id={mid}: {err}",
                        mid=candidate["last_message_id"],
                        err=str(exc),
                    )
                    preview = "[message unavailable]"

            if not preview and last_msg is not None:
                for attachment in last_msg.attachments or []:
                    if (
                        isinstance(attachment, dict)
                        and attachment.get("type") == "call"
                    ):
                        preview = call_preview(attachment.get("call") or {})
                        break
                    if (
                        isinstance(attachment, dict)
                        and attachment.get("type") == "sticker"
                    ):
                        preview = f"Sticker: {attachment.get('display_name') or attachment.get('filename')}"
                        break

            # Truncate the preview so the sidebar row stays one-line.
            # The dashboard CSS truncates with ellipsis too, but
            # capping server-side saves bytes on huge messages.
            if len(preview) > 120:
                preview = preview[:117] + "…"

            sender_is_me = last_msg is not None and str(last_msg.sender_id) == str(
                viewer_user_id
            )

            conversations.append(
                {
                    "conversation_id": conv_id,
                    "peer_user_id": str(peer_user.user_id),
                    "peer_username": peer_user.username,
                    "peer_origin_server": peer_user.origin_server or "",
                    "peer_avatar_url": peer_user.avatar_url,
                    "peer_status": peer_user.status or "offline",
                    "last_message_at": (
                        candidate["last_message_at"].isoformat()
                        if candidate["last_message_at"]
                        else None
                    ),
                    "last_message_preview": preview,
                    "last_message_id": str(candidate["last_message_id"]),
                    "last_message_encrypted": (
                        last_msg.encrypted if last_msg is not None else None
                    ),
                    "last_message_sender_is_me": sender_is_me,
                }
            )

        # Already sorted by last_message_at desc from the DB layer;
        # keep that order so the most-recent-first conversation is
        # at the top of the sidebar.
        return conversations
