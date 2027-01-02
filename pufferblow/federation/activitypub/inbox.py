"""Receiving activities: handling each once, and handing it to the module for its type."""

from __future__ import annotations

import datetime
import json
import uuid

from loguru import logger

from pufferblow.federation.activitypub import events
from pufferblow.federation.activitypub.delivery import (
    LEASE,
    next_attempt,
)
from pufferblow.federation.peers import FederationRefused, host_of


class InboxMixin:
    """Part of ``ActivityPubManager``."""

    async def process_inbox_activity(
        self, activity: dict, base_url: str, target_actor_uri: str | None = None
    ) -> dict:
        """
        Process incoming ActivityPub activity.

        Replay protection: if the inbox already contains a row for
        ``activity.id`` we short-circuit and return ``action='duplicate'``
        instead of re-running side effects. Activities arriving without an
        ``id`` get a synthetic uuid (which is by definition unique) so they
        fall through to the normal handlers exactly once.
        """
        activity_type = str(activity.get("type", "")).strip()
        actor_uri = str(activity.get("actor", "")).strip()
        if not activity_type or not actor_uri:
            raise ValueError("Incoming activity must include 'type' and 'actor'")

        # The instance decides who it federates with before anything is stored or acted on.
        decision = self.peer_policy.decide_inbound(host_of(actor_uri))
        if not decision.allowed:
            logger.info(
                "Refused {activity_type} from {host}: {reason}",
                activity_type=activity_type,
                host=host_of(actor_uri),
                reason=decision.reason,
            )
            raise FederationRefused(host_of(actor_uri), decision.reason)

        # Nobody outside speaks for our own people, and nobody takes another server's activity ids
        # (which would make the real activity look like a replay).
        actor_host = host_of(actor_uri)
        if actor_host and self._is_local_host(actor_host):
            raise ValueError("Incoming activity claims to be from this instance")

        provided_activity_id = str(activity.get("id") or "").strip()
        if host_of(provided_activity_id) not in ("", actor_host):
            raise ValueError("Activity id does not belong to the actor's instance")

        activity_uri = provided_activity_id or f"urn:uuid:{uuid.uuid4()}"
        now = datetime.datetime.now(datetime.UTC)
        claimed = self.database_handler.begin_inbox_activity(
            activity_uri=activity_uri,
            activity_type=activity_type,
            actor_uri=actor_uri,
            payload_json=json.dumps(activity),
            target_actor_uri=target_actor_uri,
            base_url=base_url,
            now=now,
            until=now + LEASE,
        )
        if not claimed:
            logger.info(
                "Replay short-circuit: activity_uri={activity_uri} already "
                "processed or in hand (type={activity_type})",
                activity_uri=activity_uri,
                activity_type=activity_type,
            )
            return {
                "processed": True,
                "activity_type": activity_type,
                "action": "duplicate",
            }

        return await self._handle_claimed(
            activity, activity_uri, base_url, target_actor_uri, attempts=0, now=now
        )

    async def retry_inbox_activity(self, row, now: datetime.datetime) -> None:
        """Handle again an activity the queue has claimed."""
        actor_host = host_of(row.actor_uri)
        try:
            # The peer rules may have changed since it arrived.
            decision = self.peer_policy.decide_inbound(actor_host)
            if not decision.allowed:
                raise FederationRefused(actor_host, decision.reason)
            await self._handle_claimed(
                json.loads(self.database_handler.open_payload(row.payload_json)),
                row.activity_uri,
                row.base_url or self.canonical_base_url(),
                row.target_actor_uri,
                attempts=row.attempts,
                now=now,
            )
        except (ValueError, PermissionError, FederationRefused) as exc:
            self.database_handler.finish_inbox_activity(
                row.activity_uri,
                status="rejected",
                attempts=row.attempts + 1,
                error=str(exc)[:500],
            )

    async def _handle_claimed(
        self,
        activity: dict,
        activity_uri: str,
        base_url: str,
        target_actor_uri: str | None,
        *,
        attempts: int,
        now: datetime.datetime,
    ) -> dict:
        """Handle a claimed activity and record the outcome.

        A refusal is passed on to the sender. Any other failure is ours: the activity is kept and retried.
        """
        activity_type = str(activity.get("type", "")).strip()
        try:
            result = await self._dispatch(activity, base_url, target_actor_uri)
        except (ValueError, PermissionError, FederationRefused) as exc:
            self.database_handler.finish_inbox_activity(
                activity_uri,
                status="rejected",
                attempts=attempts + 1,
                error=str(exc)[:500],
            )
            raise
        except Exception as exc:
            retry_at = next_attempt(attempts + 1, now)
            logger.exception(
                "Could not handle {type} {uri}", type=activity_type, uri=activity_uri
            )
            self.database_handler.finish_inbox_activity(
                activity_uri,
                status="pending" if retry_at else "failed",
                attempts=attempts + 1,
                error=str(exc)[:500],
                next_attempt_at=retry_at,
            )
            return {
                "processed": False,
                "activity_type": activity_type,
                "action": "queued" if retry_at else "failed",
            }
        self.database_handler.finish_inbox_activity(
            activity_uri, status="processed", attempts=attempts + 1
        )
        return result

    async def _dispatch(
        self, activity: dict, base_url: str, target_actor_uri: str | None
    ) -> dict:
        """Run the handler for one activity type. Handling the same activity twice must change nothing."""
        sender = str(activity.get("actor", "")).strip()
        match self.dialect_for(sender).inbound(activity):
            case events.PostMessage() as request:
                return await self._handle_create(request, base_url)
            case events.EditMessage() as request:
                return await self._handle_update(request)
            case events.DeleteMessage() as request:
                return await self._handle_delete(request)
            case events.AddReaction() as request:
                return await self._handle_like(request, base_url)
            case events.RemoveReaction() as request:
                return await self._handle_unlike(request, base_url)
            case events.Follow() as request:
                return await self._handle_follow(request, base_url, target_actor_uri)
            case events.AcceptFollow() as request:
                return self._handle_accept(request)
            case events.RejectFollow() as request:
                return self._handle_reject(request)
            case events.Unfollow() as request:
                return self._handle_undo(request)
            case events.Ping() as request:
                return await self._handle_ping(request, base_url, target_actor_uri)
            case events.PingAck() as request:
                return await self._handle_ping_ack(request, base_url)
            case events.UpdateProfile() as request:
                return self._handle_profile_update(request)
            case events.DeleteActor() as request:
                return self._handle_actor_delete(request)
            case events.Ignored() as request:
                action = request.action
        return {
            "processed": True,
            "activity_type": str(activity.get("type", "")).strip(),
            "action": action,
        }

    def _authored_by(self, row, actor_uri: str) -> bool:
        """Whether ``row`` is a message this remote actor sent here (only its author may edit or delete it)."""
        actor = self.database_handler.get_activitypub_actor_by_uri(actor_uri)
        return bool(
            actor is not None
            and not actor.is_local
            and actor.user_id
            and str(actor.user_id) == str(row.sender_id)
        )

    def _sent_to(self, row, actor_uri: str) -> bool:
        """Whether ``row`` is a direct message one of our people sent to this actor (only they may react to it)."""
        if not row.conversation_id:
            return False
        sender = self.database_handler.get_activitypub_actor_by_user_id(
            user_id=str(row.sender_id)
        )
        return bool(
            sender is not None
            and sender.is_local
            and row.conversation_id
            == self._conversation_id(sender.actor_uri, actor_uri)
        )

    def _local_message_from_object_uri(self, object_uri: str, base_url: str):
        """Reverse `_object_uri_for_message`'s local-object branch.

        Only matches our own deterministic `{base_url}/ap/objects/{id}`
        scheme — i.e. a remote peer referencing something WE sent them
        (they're replying to / reacting to our message). Returns None for
        anything else, including the remote's own object ids (those are
        looked up via `get_message_by_remote_object_uri` instead, which
        this does not duplicate).
        """
        prefix = f"{base_url}/ap/objects/"
        if not object_uri.startswith(prefix):
            return None
        candidate_id = object_uri[len(prefix) :]
        if not candidate_id:
            return None
        return self.database_handler.get_message_by_id(message_id=candidate_id)
