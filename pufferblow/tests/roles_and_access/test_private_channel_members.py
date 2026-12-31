"""Someone added to a private channel by name can use it, without a role that opens every private channel."""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient

from pufferblow.core.bootstrap import api_initializer


@pytest.fixture
def owner() -> str:
    user = api_initializer.user_manager.sign_up(
        username=f"owner_{uuid.uuid4().hex[:6]}", password="12345678", is_owner=True
    )
    return api_initializer.auth_token_manager.issue_session_tokens(
        user_id=str(user.user_id), origin_server=user.origin_server
    )["access_token"]


def _private_channel(client: TestClient, owner: str, kind: str = "text") -> str:
    made = client.post(
        "/api/v1/channels/create/",
        json={
            "auth_token": owner,
            "channel_name": f"crew-{uuid.uuid4().hex[:6]}",
            "is_private": True,
            "channel_type": kind,
        },
    )
    assert made.status_code == 200, made.text
    return made.json()["channel_data"]["channel_id"]


def _add(client: TestClient, owner: str, channel: str, user_id: str) -> None:
    added = client.put(
        f"/api/v1/channels/{channel}/add_user",
        params={"auth_token": owner, "to_add_user_id": user_id},
    )
    assert added.status_code == 200, added.text


def _load(client: TestClient, token: str, channel: str):
    return client.get(
        f"/api/v1/channels/{channel}/load_messages", params={"auth_token": token}
    )


def test_a_member_reads_the_channel_and_an_outsider_does_not(
    client: TestClient, owner, make_account
):
    inside, outside = make_account("inside"), make_account("outside")
    channel = _private_channel(client, owner)
    _add(client, owner, channel, inside.user_id)

    assert _load(client, inside.auth_token, channel).status_code == 200
    assert _load(client, outside.auth_token, channel).status_code == 404


def test_a_member_joins_a_private_voice_channel(
    client: TestClient, owner, make_account
):
    inside, outside = make_account("inside"), make_account("outside")
    channel = _private_channel(client, owner, "voice")
    _add(client, owner, channel, inside.user_id)

    def join(token: str) -> int:
        return client.post(
            f"/api/v1/voice/channels/{channel}/sessions", json={"auth_token": token}
        ).status_code

    assert join(inside.auth_token) == 200
    assert join(outside.auth_token) == 404


@pytest.mark.parametrize("by_name", [True, False])
def test_mentions_reach_members_and_nobody_else(
    client: TestClient, owner, make_account, by_name
):
    inside, outside = make_account("inside"), make_account("outside")
    channel = _private_channel(client, owner)
    _add(client, owner, channel, inside.user_id)

    text = f"@{inside.username} @{outside.username} hi" if by_name else "@everyone hi"
    sent = client.post(
        f"/api/v1/channels/{channel}/send_message",
        data={"auth_token": owner, "message": text},
    )
    assert sent.status_code in (200, 201), sent.text

    def notes(token: str) -> int:
        answer = client.get("/api/v1/notifications/", params={"auth_token": token})
        return len(answer.json()["notifications"])

    assert notes(inside.auth_token) == 1
    assert notes(outside.auth_token) == 0
