"""The record of a direct call in its conversation."""

from __future__ import annotations

# Avoid circular import — PingManager is resolved at runtime via TYPE_CHECKING
from typing import TYPE_CHECKING

from loguru import logger

if TYPE_CHECKING:
    pass


class CallMixin:
    """Part of ``ActivityPubManager``."""

    def prepare_dm_call(self, caller_id: str, callee_id: str) -> None:
        """Make sure both people of a call have an actor, so the call's line has a conversation to go into."""
        base_url = self.canonical_base_url()
        for user_id in (caller_id, callee_id):
            self.ensure_local_actor(user_id=str(user_id), base_url=base_url)

    async def log_dm_call(self, call: dict) -> None:
        """Keep a line in the conversation about a call that finished.

        It is an ordinary direct message from the caller with no text and one attachment of type ``call``
        (``outcome``: completed, missed, cancelled or declined; ``duration_seconds`` for a completed one), so it
        is stored, listed in history, searched past and delivered live like any other, and each client words it
        for whoever is reading. Best effort: the call is over either way, so a failure only costs the line.
        """
        try:
            caller, callee = str(call["caller_id"]), str(call["callee_id"])
            conversation_id = self._local_conversation_id(caller, callee)
            if conversation_id is None:
                return
            entry = {
                "url": f"call:{call['call_id']}",
                "type": "call",
                "call": {
                    "call_id": call["call_id"],
                    "caller_id": caller,
                    "callee_id": callee,
                    "caller_name": self._sender_fields(caller)["username"],
                    "callee_name": self._sender_fields(callee)["username"],
                    "outcome": call["outcome"],
                    "duration_seconds": int(call.get("duration_seconds") or 0),
                },
            }
            row = self.messages_manager.send_direct_message(
                user_id=caller,
                conversation_id=conversation_id,
                message="",
                attachments=[entry],
            )
            self.database_handler.record_dm_members(conversation_id, [caller, callee])
            frame = {
                "type": "message",
                "conversation_id": conversation_id,
                "message_id": str(row.message_id),
                "sender_user_id": caller,
                "message": "",
                "sent_at": row.sent_at.isoformat() if row.sent_at else None,
                "attachments": [entry],
                "reply_to_message_id": None,
                "reply_to": None,
                "forwarded_from_message_id": None,
                "federated": False,
                **self._sender_fields(caller),
            }
            for user_id in (caller, callee):
                await self.websockets_manager.broadcast_to_user(
                    user_id=user_id, message=frame
                )
        except Exception as exc:
            logger.warning(f"Could not record a DM call in its conversation: {exc}")
