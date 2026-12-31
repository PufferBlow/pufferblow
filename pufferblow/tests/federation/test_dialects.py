"""What one dialect writes it can read back, and which dialect a server gets."""

from __future__ import annotations

import datetime

import pytest

from pufferblow.federation.activitypub import events
from pufferblow.federation.activitypub.dialects import STANDARD, dialect_for_software

ALICE = "https://here.example/ap/users/1"
BOB = "https://there.example/users/bob"
WHEN = datetime.datetime(2026, 1, 2, 3, 4, 5, tzinfo=datetime.UTC)
ADDRESSES = {"actor": ALICE, "to": BOB, "base_url": "https://here.example"}
MESSAGE = events.DirectMessage(
    id="https://here.example/ap/objects/m1",
    conversation_id="dm-1",
    text="**hi** <there>",
    published=WHEN,
    recipient_name="bob",
    reply_to="https://there.example/notes/1",
    files=[events.File(url="https://here.example/cat.png", media_type="image/png")],
)


def _round_trip(event) -> events.Inbound:
    (activity,) = STANDARD.outbound(event)
    return STANDARD.inbound(activity)


def test_a_message_reads_back_as_it_was_written():
    request = _round_trip(events.MessagePosted(**ADDRESSES, message=MESSAGE))
    assert request == events.PostMessage(
        author=ALICE,
        object_id=MESSAGE.id,
        attributed_to=ALICE,
        recipients=[BOB],
        text=MESSAGE.text,
        attachments=["https://here.example/cat.png"],
        published=WHEN.isoformat(),
        reply_to=MESSAGE.reply_to,
        forwarded_from="",
    )


@pytest.mark.parametrize(
    "event, request_",
    [
        (
            events.MessageEdited(**ADDRESSES, message=MESSAGE),
            events.EditMessage(author=ALICE, object_id=MESSAGE.id, text=MESSAGE.text),
        ),
        (
            events.MessageDeleted(**ADDRESSES, object_id=MESSAGE.id),
            events.DeleteMessage(author=ALICE, object_id=MESSAGE.id),
        ),
        (
            events.ReactionAdded(**ADDRESSES, object_id=MESSAGE.id, emoji="x"),
            events.AddReaction(author=ALICE, object_id=MESSAGE.id, emoji="x"),
        ),
        (
            events.ReactionRemoved(**ADDRESSES, object_id=MESSAGE.id, emoji="x"),
            events.RemoveReaction(author=ALICE, object_id=MESSAGE.id, emoji="x"),
        ),
        (
            events.Unfollowed(**ADDRESSES, follow_id="https://here.example/f/1"),
            events.Unfollow(author=ALICE, followed=BOB),
        ),
        (
            events.PingAcknowledged(
                **ADDRESSES,
                ping_uri="https://there.example/p/1",
                ping_id="p1",
                latency_ms=5,
                published=WHEN,
            ),
            events.PingAck(
                author=ALICE, ping_uri="https://there.example/p/1", latency_ms=5
            ),
        ),
    ],
    ids=lambda value: type(value).__name__,
)
def test_each_event_reads_back_as_its_request(event, request_):
    assert _round_trip(event) == request_


def test_a_follow_can_be_accepted():
    (follow,) = STANDARD.outbound(events.Followed(**ADDRESSES))
    request = STANDARD.inbound(follow)
    assert (request.author, request.followed) == (ALICE, BOB)

    (accept,) = STANDARD.outbound(
        events.FollowAccepted(
            actor=BOB, to=ALICE, base_url="https://there.example", follow=follow
        )
    )
    assert STANDARD.inbound(accept) == events.AcceptFollow(
        author=BOB, follower=ALICE, followed=BOB
    )


def test_an_unknown_activity_is_ignored():
    assert STANDARD.inbound({"type": "Announce", "actor": BOB}) == events.Ignored(
        author=BOB, action="stored_only"
    )


@pytest.mark.parametrize("software", [None, "", "mastodon", "something-new"])
def test_unknown_software_gets_the_standard_dialect(software):
    assert dialect_for_software(software) is STANDARD
