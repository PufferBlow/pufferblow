"""What passes between the core and a dialect, with nothing of the wire format in it.

The core raises an :class:`Outbound` event for something that happened here; a dialect turns it into activities. A
dialect reads an incoming activity as an :class:`Inbound` request; the core decides whether to honour it.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass, field


@dataclass(frozen=True)
class File:
    """A file other servers can fetch."""

    url: str
    media_type: str
    name: str | None = None
    #: The server it is a sticker of, if it is one.
    sticker_of: str | None = None


@dataclass(frozen=True, kw_only=True)
class DirectMessage:
    """One of our direct messages, with every reference in it already resolved to an address."""

    id: str
    conversation_id: str
    text: str
    published: datetime.datetime
    recipient_name: str
    reply_to: str | None = None
    forwarded_from: str | None = None
    files: list[File] = field(default_factory=list)
    #: The message as its author's app sealed it; ``text`` is then only a placeholder.
    encrypted: dict | None = None


# ── from here to elsewhere ────────────────────────────────────


@dataclass(frozen=True, kw_only=True)
class Outbound:
    actor: str  #: who did it
    to: str  #: the actor it is for
    base_url: str  #: what new activity ids are built on


@dataclass(frozen=True, kw_only=True)
class MessagePosted(Outbound):
    message: DirectMessage


@dataclass(frozen=True, kw_only=True)
class MessageEdited(Outbound):
    message: DirectMessage


@dataclass(frozen=True, kw_only=True)
class MessageDeleted(Outbound):
    object_id: str


@dataclass(frozen=True, kw_only=True)
class ReactionAdded(Outbound):
    object_id: str
    emoji: str


@dataclass(frozen=True, kw_only=True)
class ReactionRemoved(Outbound):
    object_id: str
    emoji: str


@dataclass(frozen=True, kw_only=True)
class Followed(Outbound):
    pass


@dataclass(frozen=True, kw_only=True)
class Unfollowed(Outbound):
    follow_id: str


@dataclass(frozen=True, kw_only=True)
class FollowAccepted(Outbound):
    follow: dict  #: what they sent, which the answer quotes


@dataclass(frozen=True, kw_only=True)
class FollowRejected(Outbound):
    """A follow refused, or one that had been accepted and is now ended."""

    follow: dict


@dataclass(frozen=True, kw_only=True)
class Pinged(Outbound):
    ping_id: str
    text: str
    published: datetime.datetime
    expires_at: datetime.datetime


@dataclass(frozen=True, kw_only=True)
class PingAcknowledged(Outbound):
    ping_uri: str  #: the activity being answered
    ping_id: str
    latency_ms: int
    published: datetime.datetime


# ── from elsewhere to here ────────────────────────────────────


@dataclass(frozen=True, kw_only=True)
class Inbound:
    author: str  #: the actor who signed it; nothing else in a request is to be believed on its own


@dataclass(frozen=True, kw_only=True)
class Ignored(Inbound):
    action: str  #: why there is nothing to do


@dataclass(frozen=True, kw_only=True)
class PostMessage(Inbound):
    object_id: str | None
    attributed_to: str
    recipients: list[str]
    text: str
    attachments: list[File]
    published: str
    reply_to: str
    forwarded_from: str
    encrypted: dict | None = None


@dataclass(frozen=True, kw_only=True)
class EditMessage(Inbound):
    object_id: str
    text: str
    encrypted: dict | None = None


@dataclass(frozen=True, kw_only=True)
class DeleteMessage(Inbound):
    object_id: str


@dataclass(frozen=True, kw_only=True)
class AddReaction(Inbound):
    object_id: str
    emoji: str


@dataclass(frozen=True, kw_only=True)
class RemoveReaction(Inbound):
    object_id: str
    emoji: str


@dataclass(frozen=True, kw_only=True)
class Follow(Inbound):
    followed: str  #: may be empty, when only the inbox it came to says who is meant
    follow_id: str
    activity: dict


@dataclass(frozen=True, kw_only=True)
class AcceptFollow(Inbound):
    follower: str
    followed: str


@dataclass(frozen=True, kw_only=True)
class RejectFollow(Inbound):
    follower: str


@dataclass(frozen=True, kw_only=True)
class Unfollow(Inbound):
    followed: str


@dataclass(frozen=True, kw_only=True)
class Ping(Inbound):
    activity_id: str
    to: list[str]
    text: str | None
    expires_at: str


@dataclass(frozen=True, kw_only=True)
class PingAck(Inbound):
    ping_uri: str
    latency_ms: int | None


@dataclass(frozen=True, kw_only=True)
class ProfileChanged(Outbound):
    """Our person's profile as it is now; ``document`` is their actor."""

    document: dict


@dataclass(frozen=True, kw_only=True)
class ProfileRemoved(Outbound):
    """Our person deleted their account."""


@dataclass(frozen=True, kw_only=True)
class UpdateProfile(Inbound):
    document: dict


@dataclass(frozen=True, kw_only=True)
class DeleteActor(Inbound):
    """Someone deleted their account where they live."""
