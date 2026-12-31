"""Telling both people, as it happens, that a friend request was sent, accepted or withdrawn."""

from __future__ import annotations

from typing import Literal

from loguru import logger

from pufferblow.core.bootstrap import api_initializer
from pufferblow.realtime.protocol.events import FRIENDS_CHANGED, DomainEvent


async def announce_friends_changed(
    actor_user_id: str,
    other_user_id: str,
    change: Literal["requested", "accepted", "removed"],
) -> None:
    """A realtime event to each of the two, naming the other one and who did it.

    It says that something changed, not what the lists hold now: the client reads those again.
    """
    actor, other = str(actor_user_id), str(other_user_id)
    try:
        await api_initializer.event_publisher.publish_all(
            [
                DomainEvent(
                    name=FRIENDS_CHANGED,
                    data={"change": change, "user_id": them, "by": actor},
                    target_user_id=person,
                    sequenced=False,
                )
                for person, them in ((actor, other), (other, actor))
            ]
        )
    except Exception:
        # Telling people is a courtesy; the change is saved and shows up in the lists either way.
        logger.exception("Could not announce a change between friends")
