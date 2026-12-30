"""What another server may and may not do through the inbox: it speaks for its own people, about their own things."""

from __future__ import annotations

import asyncio

import pytest

from pufferblow.api.database.tables.activitypub import (
    ActivityPubActor,
    ActivityPubFollow,
    ActivityPubInboxActivity,
    ActivityPubOutboxActivity,
)
from pufferblow.core.bootstrap import api_initializer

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
