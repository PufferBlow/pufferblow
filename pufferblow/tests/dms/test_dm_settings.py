"""How long messages in a direct-message conversation stay, and who may change it."""

from __future__ import annotations

from fastapi.testclient import TestClient

from pufferblow.core.bootstrap import api_initializer
from pufferblow.realtime.protocol.events import DM_SETTINGS_UPDATED

DAY = 86_400


def _conversation(client: TestClient, sender, peer_username: str) -> str:
    reply = client.post(
        "/api/v1/dms/send",
        json={
            "auth_token": sender.auth_token,
            "peer": peer_username,
            "message": "hello",
            "attachments": [],
        },
    )
    assert reply.status_code == 201, reply.text
    return reply.json()["result"]["conversation_id"]


def _url(conversation: str) -> str:
    return f"/api/v1/dms/conversations/{conversation}/settings"


def _set(client: TestClient, person, conversation: str, seconds: int | None):
    return client.patch(
        _url(conversation),
        json={"auth_token": person.auth_token, "disappear_after_seconds": seconds},
    )


def test_either_person_can_read_and_change_it(client: TestClient, make_account):
    ada, grace = make_account("ada"), make_account("grace")
    conversation = _conversation(client, ada, grace.username)

    before = client.get(
        _url(conversation), params={"auth_token": ada.auth_token}
    ).json()["settings"]
    assert before["disappear_after_seconds"] == DAY and before["is_default"] is True

    # The one who has not written yet is as much a part of it.
    assert _set(client, grace, conversation, None).status_code == 200
    after = client.get(
        _url(conversation), params={"auth_token": ada.auth_token}
    ).json()["settings"]
    assert after["disappear_after_seconds"] is None and after["is_default"] is False


def test_anyone_else_is_told_it_is_not_there(client: TestClient, make_account):
    ada, grace, eve = make_account("ada"), make_account("grace"), make_account("eve")
    conversation = _conversation(client, ada, grace.username)

    read = client.get(_url(conversation), params={"auth_token": eve.auth_token})
    assert read.status_code == 404
    assert _set(client, eve, conversation, 60).status_code == 404

    settings = client.get(
        _url(conversation), params={"auth_token": ada.auth_token}
    ).json()["settings"]
    assert settings["is_default"] is True


def test_both_people_are_told_of_a_change(
    client: TestClient, make_account, monkeypatch
):
    ada, grace = make_account("ada"), make_account("grace")
    conversation = _conversation(client, ada, grace.username)
    events: list = []

    async def publish_all(batch):
        events.extend(batch)

    monkeypatch.setattr(api_initializer.event_publisher, "publish_all", publish_all)
    assert _set(client, ada, conversation, 7 * DAY).status_code == 200

    assert {e.name for e in events} == {DM_SETTINGS_UPDATED}
    assert {e.target_user_id for e in events} == {str(ada.user_id), str(grace.user_id)}
    assert all(e.data == {"conversation_id": conversation} for e in events)
