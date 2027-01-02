"""What another server may and may not do through the inbox: it speaks for its own people, about their own things."""

from __future__ import annotations

import asyncio
import json

import pytest

from pufferblow.core.bootstrap import api_initializer
from pufferblow.database.tables.activitypub import (
    ActivityPubActor,
    ActivityPubFollow,
    ActivityPubInboxActivity,
    ActivityPubOutboxActivity,
)

BASE = "http://testserver"


class World:
    """Two local people, and actors on two other servers."""

    def __init__(self, monkeypatch):
        self.db = api_initializer.database_handler
        for table in (
            ActivityPubActor,
            ActivityPubFollow,
            ActivityPubInboxActivity,
            ActivityPubOutboxActivity,
        ):
            table.__table__.create(self.db.database_engine, checkfirst=True)
        self.manager = api_initializer.activitypub_manager
        self.alice, self.bob = (self._local(name) for name in ("alice", "bob"))

        async def known_actor(actor_uri, **_):
            return self.db.get_activitypub_actor_by_uri(actor_uri=actor_uri)

        monkeypatch.setattr(self.manager, "fetch_remote_actor", known_actor)
        self.mallory = self._remote("evil.example")
        self.carol = self._remote("third.example")
        self.sent = 0

    def _local(self, name):
        user = api_initializer.user_manager.sign_up(
            username=name, password="pw-123456789"
        )
        return self.manager.ensure_local_actor(str(user.user_id), BASE)

    def _remote(self, host):
        uri = f"https://{host}/users/x"
        self.db.upsert_activitypub_actor(
            actor_uri=uri,
            preferred_username=host.split(".")[0],
            inbox_uri=f"{uri}/inbox",
            outbox_uri=f"{uri}/outbox",
            shared_inbox_uri=None,
            public_key_pem="key",
            is_local=False,
        )
        return uri

    def deliver(self, actor: str, kind: str, obj, **extra):
        self.sent += 1
        host = actor.split("/")[2]
        activity = {
            "id": f"https://{host}/activities/{self.sent}",
            "type": kind,
            "actor": actor,
            "object": obj,
            **extra,
        }
        return asyncio.run(self.manager.process_inbox_activity(activity, base_url=BASE))

    def note(self, actor: str, number: int, text: str, **extra) -> dict:
        host = actor.split("/")[2]
        return {
            "id": f"https://{host}/notes/{number}",
            "type": "Note",
            "attributedTo": actor,
            "to": [self.alice.actor_uri],
            "content": text,
            **extra,
        }

    def conversation(self, a: str, b: str) -> str:
        return self.manager._conversation_id(a, b)

    def texts(self, conversation_id: str) -> list[str]:
        rows = api_initializer.messages_manager.load_direct_messages(
            conversation_id=conversation_id, messages_per_page=50, page=1
        )
        return [row.get("message") for row in rows]


@pytest.fixture
def world(client, monkeypatch) -> World:
    return World(monkeypatch)


def test_a_sender_cannot_choose_which_conversation_to_write_into(world):
    private = world.conversation(world.alice.actor_uri, world.bob.actor_uri)

    world.deliver(
        world.mallory,
        "Create",
        world.note(world.mallory, 1, "hello", conversation=private),
    )

    assert world.texts(private) == []
    own = world.conversation(world.mallory, world.alice.actor_uri)
    assert world.texts(own) == ["hello"]


@pytest.mark.parametrize(
    "forged",
    [
        {"attributedTo": "https://third.example/users/x"},
        {"id": "https://third.example/notes/9"},
    ],
)
def test_a_note_must_be_the_senders_own(world, forged):
    note = {**world.note(world.mallory, 1, "forged"), **forged}

    result = world.deliver(world.mallory, "Create", note)

    assert result["action"] == "not_the_senders_object"
    assert world.texts(world.conversation(world.mallory, world.alice.actor_uri)) == []


def test_only_the_author_may_edit_or_delete(world):
    note = world.note(world.carol, 1, "carol's words")
    world.deliver(world.carol, "Create", note)
    conversation = world.conversation(world.carol, world.alice.actor_uri)

    edit = world.deliver(world.mallory, "Update", {**note, "content": "rewritten"})
    removal = world.deliver(world.mallory, "Delete", note["id"])

    assert edit["action"] == removal["action"] == "message_not_found"
    assert world.texts(conversation) == ["carol's words"]
    assert (
        world.deliver(world.carol, "Update", {**note, "content": "mine"})["action"]
        == "message_updated"
    )
    assert world.deliver(world.carol, "Delete", note["id"])["action"] == (
        "message_deleted"
    )


def test_an_edit_and_a_delete_from_elsewhere_show_at_once(world, monkeypatch):
    shown = []

    async def broadcast(user_id, message):
        shown.append((user_id, message))

    monkeypatch.setattr(
        world.manager.websockets_manager, "broadcast_to_user", broadcast
    )
    note = world.note(world.carol, 1, "frist")
    world.deliver(world.carol, "Create", note)
    world.deliver(world.carol, "Update", {**note, "content": "first"})
    world.deliver(world.carol, "Delete", note["id"])

    assert {user_id for user_id, _ in shown} == {str(world.alice.user_id)}
    created, edited, deleted = (message for _, message in shown)
    assert (edited["type"], edited["message"]) == ("message_edited", "first")
    assert deleted["type"] == "message_deleted"
    assert created["sent_at"].endswith("+00:00")
    assert created["message_id"] == edited["message_id"] == deleted["message_id"]


def test_a_reply_cannot_quote_someone_elses_conversation(world):
    secret = world.note(world.carol, 1, "carol to alice")
    world.deliver(world.carol, "Create", secret)

    world.deliver(
        world.mallory,
        "Create",
        world.note(world.mallory, 2, "quoting", inReplyTo=secret["id"]),
    )

    conversation = world.conversation(world.mallory, world.alice.actor_uri)
    rows = api_initializer.messages_manager.load_direct_messages(
        conversation_id=conversation, messages_per_page=50, page=1
    )
    assert rows[0].get("reply_to_message_id") is None


def test_only_the_recipient_may_react_to_our_message(world):
    conversation = world.conversation(world.alice.actor_uri, world.carol)
    message = api_initializer.messages_manager.send_direct_message(
        user_id=str(world.alice.user_id),
        conversation_id=conversation,
        message="for carol",
    )
    target = f"{BASE}/ap/objects/{message.message_id}"

    refused = world.deliver(world.mallory, "Like", target)
    accepted = world.deliver(world.carol, "Like", target)
    undone_by_other = world.deliver(
        world.mallory, "Undo", {"type": "Like", "object": target}
    )

    assert refused["action"] == "message_not_found"
    assert accepted["action"] == "reaction_added"
    assert undone_by_other["action"] == "message_not_found"


def test_a_server_cannot_use_another_servers_activity_ids(world):
    with pytest.raises(ValueError, match="does not belong"):
        asyncio.run(
            world.manager.process_inbox_activity(
                {
                    "id": "https://third.example/activities/next",
                    "type": "Like",
                    "actor": world.mallory,
                    "object": "x",
                },
                base_url=BASE,
            )
        )


def test_nobody_outside_speaks_for_a_local_person(world):
    host = world.manager.canonical_base_url().split("/")[2]
    with pytest.raises(ValueError, match="from this instance"):
        asyncio.run(
            world.manager.process_inbox_activity(
                {"type": "Delete", "actor": f"http://{host}/ap/users/1", "object": "x"},
                base_url=BASE,
            )
        )


def test_only_a_local_actor_can_be_followed(world):
    with pytest.raises(ValueError, match="not found on this instance"):
        world.deliver(world.mallory, "Follow", world.carol)


def test_the_recipient_can_act_on_a_message_from_another_server(world):
    """The sender has no actor here but their remote one, and every "who is the other side" question must use it."""
    world.deliver(world.mallory, "Create", world.note(world.mallory, 1, "hello"))
    conversation = world.conversation(world.mallory, world.alice.actor_uri)
    database, manager = world.db, world.manager
    alice = str(world.alice.user_id)
    sender = str(database.get_activitypub_actor_by_uri(world.mallory).user_id)
    (received,) = api_initializer.messages_manager.load_direct_messages(
        conversation_id=conversation, messages_per_page=50, page=1
    )
    message_id = received["message_id"]
    row = database.get_message_by_id(message_id=message_id)

    assert manager.user_can_access_dm_message(alice, row, BASE)
    listed = manager.list_dm_conversations(alice, BASE)
    assert [entry["peer_user_id"] for entry in listed] == [sender]

    peer = asyncio.run(
        manager._resolve_dm_peer_actor(
            conversation_id=conversation, viewer_user_id=alice, base_url=BASE
        )
    )
    by_id = asyncio.run(manager._resolve_peer(sender, BASE))
    for found in (peer, by_id):
        assert (found.is_local, found.actor_uri) == (False, world.mallory)
    assert database.get_activitypub_actor_by_user_id(sender) is None


def test_reacting_to_a_message_from_another_server_tells_that_server(world):
    note = world.note(world.mallory, 1, "hello")
    world.deliver(world.mallory, "Create", note)
    conversation = world.conversation(world.mallory, world.alice.actor_uri)
    (received,) = api_initializer.messages_manager.load_direct_messages(
        conversation_id=conversation, messages_per_page=50, page=1
    )

    asyncio.run(
        world.manager.add_dm_reaction(
            str(world.alice.user_id), received["message_id"], "+1", BASE
        )
    )

    (sent,) = world.db.get_activitypub_outbox_activities(
        actor_uri=world.alice.actor_uri, limit=5, offset=0
    )
    like = json.loads(world.db.open_payload(sent.payload_json))
    assert (like["type"], like["object"]["id"]) == ("Like", note["id"])


def test_only_the_senders_own_conversations_can_be_named_as_a_forward_source(world):
    def send(peer: str, text: str) -> str:
        sent = asyncio.run(
            world.manager.send_direct_message(
                local_user_id=str(world.alice.user_id),
                peer=peer,
                message=text,
                base_url=BASE,
            )
        )
        return sent["message_id"]

    with_mallory = send(world.mallory, "for mallory")
    with_carol = send(world.carol, "for carol")

    for number, source in enumerate((with_mallory, with_carol), start=1):
        note = world.note(world.mallory, number, f"forward {number}")
        note["pufferblow:forwardedFrom"] = f"{BASE}/ap/objects/{source}"
        world.deliver(world.mallory, "Create", note)

    conversation = world.conversation(world.mallory, world.alice.actor_uri)
    marks = {
        row["message"]: row["forwarded_from_message_id"]
        for row in api_initializer.messages_manager.load_direct_messages(
            conversation_id=conversation, messages_per_page=50, page=1
        )
    }
    assert marks["forward 1"] == with_mallory
    assert marks["forward 2"] is None


def test_an_author_on_another_server_can_react_to_their_own_message(world, monkeypatch):
    note = world.note(world.mallory, 1, "hello")
    world.deliver(world.mallory, "Create", note)
    conversation = world.conversation(world.mallory, world.alice.actor_uri)
    pushed = []

    async def push(user_id, message):
        pushed.append((user_id, message["type"], message["added"]))

    monkeypatch.setattr(world.manager.websockets_manager, "broadcast_to_user", push)

    def reactions() -> list[str]:
        (row,) = api_initializer.messages_manager.load_direct_messages(
            conversation_id=conversation, messages_per_page=50, page=1
        )
        return [r["emoji"] for r in row.get("reactions", [])]

    like = {"type": "Like", "content": "+1", "object": note["id"]}
    world.deliver(world.mallory, "Like", note["id"], content="+1")
    assert reactions() == ["+1"]
    world.deliver(world.mallory, "Undo", like)
    assert reactions() == []
    alice = str(world.alice.user_id)
    assert pushed == [(alice, "reaction", True), (alice, "reaction", False)]


def test_nobody_else_can_react_through_an_authors_message(world):
    note = world.note(world.mallory, 1, "hello")
    world.deliver(world.mallory, "Create", note)

    result = world.deliver(world.carol, "Like", note["id"], content="+1")

    assert result["action"] == "message_not_found"


def test_nothing_new_arrives_from_someone_who_was_blocked(world):
    first = world.note(world.mallory, 1, "before")
    world.deliver(world.mallory, "Create", first)
    conversation = world.conversation(world.alice.actor_uri, world.mallory)
    shadow = world.db.get_activitypub_actor_by_uri(actor_uri=world.mallory).user_id
    api_initializer.friends_manager.block_user(
        blocker_id=str(world.alice.user_id), blocked_id=str(shadow)
    )

    world.deliver(world.mallory, "Create", world.note(world.mallory, 2, "after"))
    world.deliver(world.mallory, "Update", {**first, "content": "rewritten"})
    world.deliver(world.mallory, "Like", first["id"])

    assert world.texts(conversation) == ["before"]
    [row] = world.db.get_messages_by_remote_object_uri(first["id"])
    assert not api_initializer.messages_manager.get_reaction_summary(
        message_id=row.message_id, viewer_user_id=str(world.alice.user_id)
    )


def test_someone_from_another_server_is_mentioned_by_their_address(world, monkeypatch):
    """``@evil@evil.example`` is them, not whoever is called ``evil`` here, and search finds both ways to write it."""
    world._local("evil")
    world.deliver(world.mallory, "Create", world.note(world.mallory, 1, "hello"))
    shadow = world.db.get_activitypub_actor_by_uri(actor_uri=world.mallory).user_id
    kept = world.db.get_user(user_id=str(shadow)).username
    notifications = api_initializer.notifications_manager
    monkeypatch.setattr(  # there is no such channel or message, only who is named matters
        world.db, "create_notifications_bulk", lambda rows: None
    )

    rows = notifications.record_mentions_for_message(
        content="hi @Evil@evil.example, and @nobody@evil.example",
        sender_user_id=str(world.alice.user_id),
        channel_id="c1",
        message_id="m1",
        may_read=lambda _: True,
    )

    assert [str(r.user_id) for r in rows] == [str(shadow)]
    names = {kept, "evil@evil.example"}
    assert notifications.mention_names(kept) == names
    assert notifications.mention_names("@evil@evil.example") == names
    assert kept not in notifications.mention_names("evil")
