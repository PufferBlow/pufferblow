"""Who an activity is for or from."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class ActivityPubPeer:
    """ActivityPubPeer class."""

    actor_uri: str
    preferred_username: str
    is_local: bool
    user_id: str | None
    inbox_uri: str
    outbox_uri: str
    shared_inbox_uri: str | None
