"""Who may not write to whom: people with a block between them, and people in a timeout."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from pufferblow.core.bootstrap import api_initializer


def _send(client: TestClient, sender, to, text="hello"):
    return client.post(
        "/api/v1/dms/send",
        json={"auth_token": sender.auth_token, "peer": to.username, "message": text},
    )


def _attempts(client: TestClient, sender, to, message_id: str, conversation_id: str):
    """Every way to say something in a conversation that already exists."""
    token = sender.auth_token
    message = f"/api/v1/dms/messages/{message_id}"
    return {
        "send": _send(client, sender, to),
        "forward": client.post(
            f"/api/v1/messages/{message_id}/forward",
            json={"auth_token": token, "peer": to.username},
        ),
        "edit": client.patch(message, json={"auth_token": token, "message": "changed"}),
        "react": client.post(
            f"{message}/reactions", json={"auth_token": token, "emoji": "👍"}
        ),
    }


def _pin(client, who, message_id, conversation_id):
    return client.put(
        f"/api/v1/dms/conversations/{conversation_id}/messages/{message_id}/pin",
        params={"auth_token": who.auth_token},
    )


@pytest.fixture
def talk(client: TestClient, make_account):
    ada, bob = make_account("ada"), make_account("bob")
    sent = _send(client, bob, ada, "first")
    assert sent.status_code == 201, sent.text
    result = sent.json()["result"]
    return ada, bob, result["message_id"], result["conversation_id"]


def _block(client, who, whom):
    reply = client.post(
        "/api/v1/friends/blocks",
        params={"auth_token": who.auth_token},
        json={"target_user_id": whom.user_id},
    )
    assert reply.status_code in (200, 201), reply.text


def test_a_blocked_person_cannot_say_anything_and_is_not_told_why(client, talk):
    ada, bob, message_id, conversation_id = talk
    _block(client, ada, bob)

    replies = _attempts(client, bob, ada, message_id, conversation_id)
    replies["pin"] = _pin(client, bob, message_id, conversation_id)
    assert {k: r.status_code for k, r in replies.items()} == dict.fromkeys(replies, 403)
    assert "block" not in " ".join(r.text.lower() for r in replies.values())

    assert (
        api_initializer.activitypub_manager.local_dm_peer(conversation_id, bob.user_id)
        is None
    ), "typing is not shown either"
    # The one who blocked cannot write either, and the words are the same.
    own = _send(client, ada, bob)
    assert own.status_code == 403 and (
        own.json()["message"] == replies["send"].json()["message"]
    )
    # What was said before stays, and can still be taken back.
    gone = client.delete(
        f"/api/v1/dms/messages/{message_id}", params={"auth_token": bob.auth_token}
    )
    assert gone.status_code == 200, gone.text


def test_unblocking_opens_the_conversation_again(client, talk):
    ada, bob, *_ = talk
    _block(client, ada, bob)
    client.delete(
        f"/api/v1/friends/blocks/{bob.user_id}", params={"auth_token": ada.auth_token}
    )
    assert _send(client, bob, ada).status_code == 201


def test_someone_in_a_timeout_cannot_say_anything_until_it_ends(client, talk):
    ada, bob, message_id, conversation_id = talk
    database = api_initializer.database_handler
    database.set_timeout(
        bob.user_id,
        until=datetime.now(UTC) + timedelta(hours=1),
        by=ada.user_id,
        reason=None,
    )

    api_initializer.user_manager.invalidate_user_moderation_state(bob.user_id)

    replies = _attempts(client, bob, ada, message_id, conversation_id)
    assert {k: r.status_code for k, r in replies.items()} == dict.fromkeys(replies, 403)
    assert all("messages.timed_out" in r.text for r in replies.values())
    assert _send(client, ada, bob).status_code == 201, "others can still write to them"

    database.clear_timeout(bob.user_id)
    api_initializer.user_manager.invalidate_user_moderation_state(bob.user_id)
    assert _send(client, bob, ada).status_code == 201


def test_a_channel_message_cannot_be_edited_as_a_direct_message(
    client, talk, monkeypatch
):
    _, bob, message_id, _ = talk
    row = api_initializer.database_handler.get_message_by_id(message_id=message_id)
    row.conversation_id = None
    monkeypatch.setattr(
        api_initializer.database_handler, "get_message_by_id", lambda *a, **k: row
    )
    edited = client.patch(
        f"/api/v1/dms/messages/{message_id}",
        json={"auth_token": bob.auth_token, "message": "changed"},
    )
    assert edited.status_code == 404
