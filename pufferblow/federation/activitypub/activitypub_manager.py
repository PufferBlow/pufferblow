"""ActivityPub: ``ActivityPubManager``, put together from one module per concern.

- ``addresses``: Which addresses are this server's, and what its identities are built on.
- ``actors``: This server's actors: its users', its own, and the documents that describe them.
- ``remote``: Other servers' actors: finding them, fetching them, checking their signatures.
- ``inbox``: Receiving activities: handling each once, and handing it to the module for its type.
- ``follows``: Follow, Accept, Reject and Undo.
- ``community``: The server's ``Group`` actor, and who may join, leave or be removed.
- ``direct_messages``: Direct messages: sending, editing, deleting, forwarding and receiving them.
- ``published``: What was sent, served back at its ID to those it was sent to.
- ``content``: Message text as HTML and back.
- ``conversations``: Reading conversations back: their ids, their messages and the list of them.
- ``reactions``: Reactions on direct messages (Like, and undoing it).
- ``calls``: The record of a direct call in its conversation.
- ``profiles``: Profiles that change and accounts that are deleted.
- ``pings``: Ping and PingAck, which the ping manager handles.
- ``events`` and ``dialects``: what happened, and how each kind of server writes and reads it.
- ``delivery``: the queue that posts activities and retries them.
- ``http_signatures``: signing and verifying requests.
"""

from __future__ import annotations

import asyncio
import json

# Avoid circular import — PingManager is resolved at runtime via TYPE_CHECKING
from typing import TYPE_CHECKING

from loguru import logger

from pufferblow.database.database_handler import DatabaseHandler
from pufferblow.federation.activitypub.delivery import (
    DeliveryQueue,
)
from pufferblow.federation.nodeinfo import (
    fetch_peer_info,
)
from pufferblow.federation.peers import PeerPolicy, host_of
from pufferblow.realtime.websocket_manager import WebSocketsManager
from pufferblow.services.messages.messages_manager import MessagesManager
from pufferblow.services.users.user_manager import UserManager

if TYPE_CHECKING:
    from pufferblow.services.friends.friends_manager import FriendsManager
    from pufferblow.services.pings.ping_manager import PingManager

from pufferblow.federation.activitypub.actors import ActorMixin
from pufferblow.federation.activitypub.addresses import AddressMixin
from pufferblow.federation.activitypub.calls import CallMixin
from pufferblow.federation.activitypub.community import CommunityMixin
from pufferblow.federation.activitypub.conversations import ConversationMixin
from pufferblow.federation.activitypub.device_keys import DeviceKeysMixin
from pufferblow.federation.activitypub.dialects import Dialect, dialect_for_software
from pufferblow.federation.activitypub.direct_messages import DirectMessageMixin
from pufferblow.federation.activitypub.events import Outbound
from pufferblow.federation.activitypub.follows import FollowMixin
from pufferblow.federation.activitypub.inbox import InboxMixin
from pufferblow.federation.activitypub.pings import PingMixin
from pufferblow.federation.activitypub.profiles import ProfileMixin
from pufferblow.federation.activitypub.published import PublishedMixin
from pufferblow.federation.activitypub.reactions import ReactionMixin
from pufferblow.federation.activitypub.remote import RemoteActorMixin


class ActivityPubManager(
    AddressMixin,
    ActorMixin,
    RemoteActorMixin,
    InboxMixin,
    FollowMixin,
    DirectMessageMixin,
    PublishedMixin,
    ConversationMixin,
    ReactionMixin,
    CallMixin,
    PingMixin,
    CommunityMixin,
    ProfileMixin,
    DeviceKeysMixin,
):
    """ActivityPub manager for cross-instance identity and direct messaging."""

    ACTIVITYSTREAMS_CONTEXT = "https://www.w3.org/ns/activitystreams"

    def __init__(
        self,
        database_handler: DatabaseHandler,
        user_manager: UserManager,
        messages_manager: MessagesManager,
        websockets_manager: WebSocketsManager,
    ) -> None:
        self.database_handler = database_handler
        self.user_manager = user_manager
        self.messages_manager = messages_manager
        self.websockets_manager = websockets_manager
        # Injected after bootstrap to avoid circular construction
        self.ping_manager: PingManager | None = None
        self.friends_manager: FriendsManager | None = None
        # Who may federate with this instance (mode, blocked and pending hosts, per-peer switches).
        self._background_tasks: set[asyncio.Task] = set()
        #: What other servers last said their people's device keys are, and when (see ``device_keys.py``).
        self._device_keys_seen: dict[str, tuple[float, list[dict]]] = {}
        self.delivery = DeliveryQueue(self)
        self.peer_policy = PeerPolicy(
            database_handler,
            is_local=lambda host: self._is_local_host(host),
            on_new_peer=self._learn_peer,
        )

    def dialect_for(self, actor_uri: str) -> Dialect:
        """How to write to, and read from, the server this actor is on."""
        peer = None
        if self.peer_policy.available:
            peer = self.database_handler.get_peer(host_of(actor_uri))
        return dialect_for_software(peer.get("software") if peer else None)

    def compose(self, event: Outbound) -> list[dict]:
        """The activities that tell the server ``event`` is for."""
        return self.dialect_for(event.to).outbound(event)

    def send(self, activities: list[dict], inbox_url: str, object_uri: str) -> None:
        """Record what is being sent, and queue it."""
        for activity in activities:
            self.database_handler.store_activitypub_outbox_activity(
                activity_uri=activity["id"],
                activity_type=activity["type"],
                actor_uri=activity["actor"],
                payload_json=json.dumps(activity),
                object_uri=object_uri,
            )
            self.delivery.enqueue(inbox_url, activity)

    def _learn_peer(self, host: str) -> None:
        """Ask a host we have just met what it is (software, version, users), in the background.

        Without a running event loop (a test, a script) there is nothing to schedule and the admin can still
        use "Check now".
        """
        try:
            task = asyncio.get_running_loop().create_task(self._fetch_peer_info(host))
        except RuntimeError:
            return
        self._background_tasks.add(task)
        task.add_done_callback(self._background_tasks.discard)

    async def _fetch_peer_info(self, host: str) -> None:
        try:
            info = await fetch_peer_info(host)
            if info is not None:
                self.database_handler.set_peer_info(
                    host,
                    software=info["software"],
                    version=info["version"],
                    users=info["users"],
                )
        except Exception as exc:  # an unreachable or unsafe host just stays unlabelled
            logger.debug("No nodeinfo for {host}: {error}", host=host, error=exc)
