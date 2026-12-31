"""What this server has sent, served back at its ID to the people it was sent to."""

from __future__ import annotations

import base64
import json


class PublishedMixin:
    """Part of ``ActivityPubManager``.

    Nothing here is public. Each lookup returns the document together with the actors who may read it; anyone else
    is told it does not exist.
    """

    def published_object(
        self, object_uri: str, base_url: str
    ) -> tuple[dict, set[str]] | None:
        """A message as it reads now. ``None`` once it is deleted."""
        created = self.database_handler.get_outbox_activity_for_object(
            object_uri, "Create"
        )
        row = self.database_handler.get_message_by_id(
            message_id=object_uri.rsplit("/", 1)[-1]
        )
        if created is None or row is None:
            return None
        activity = json.loads(self.database_handler.open_payload(created.payload_json))
        recipients = list(activity.get("to") or [])
        if not recipients:
            return None
        text = self.messages_manager.decrypt_message(
            user_id=str(row.sender_id),
            message_id=row.message_id,
            encrypted_message=base64.b64decode(row.hashed_message),
        )
        message = self._message_of(
            row=row, recipient_uri=recipients[0], text=text, base_url=base_url
        )
        dialect = self.dialect_for(recipients[0])
        note = dialect.note(message, created.actor_uri, recipients[0])
        return note, {created.actor_uri, *recipients}

    def published_activity(
        self, activity_uri: str, base_url: str
    ) -> tuple[dict, set[str]] | None:
        stored = self.database_handler.get_outbox_activity(activity_uri)
        if stored is None:
            return None
        activity = json.loads(self.database_handler.open_payload(stored.payload_json))
        readers = {stored.actor_uri, *(activity.get("to") or [])}
        obj = activity.get("object")
        if isinstance(obj, str):
            readers.add(obj)  # a Follow is for the person followed
        elif isinstance(obj, dict) and obj.get("actor"):
            readers.add(obj["actor"])  # an Accept or Undo is for whoever it answers
        if stored.activity_type in ("Create", "Update"):
            # The text as it is now, never as it was sent: what has since been edited or deleted stays that way.
            current = self.published_object(stored.object_uri, base_url)
            if current is None:
                return None
            activity["object"] = current[0]
        return activity, readers
