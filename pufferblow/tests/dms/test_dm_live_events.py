"""Who hears live about a direct message: the other person, even before they have replied, and your own other devices."""

from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient

from pufferblow.core.bootstrap import api_initializer


@pytest.fixture
def heard(client: TestClient, monkeypatch) -> list[tuple[str, dict]]:
    """Every per-user frame sent, as (user id, frame)."""
    frames: list[tuple[str, dict]] = []

    async def record(user_id: str, message: dict) -> None:
        frames.append((str(user_id), message))

    monkeypatch.setattr(api_initializer.websockets_manager, "broadcast_to_user", record)
    return frames


def _send(client: TestClient, token: str, peer: str, **extra) -> str:
    sent = client.post(
        "/api/v1/dms/send",
        json={"auth_token": token, "peer": peer, "message": "hello", **extra},
    )
    assert sent.status_code == 201, sent.text
    return sent.json()["result"]["message_id"]


def test_a_message_reaches_both_people_and_only_the_sender_gets_the_nonce(
    client: TestClient, make_account, heard
):
    ada, bob = make_account("ada"), make_account("bob")
    message = _send(client, ada.auth_token, bob.username, nonce="n-1")

    frames = dict(heard)
    assert set(frames) == {ada.user_id, bob.user_id}
    assert {f["message_id"] for f in frames.values()} == {message}
    assert frames[ada.user_id]["nonce"] == "n-1"
    assert "nonce" not in frames[bob.user_id]


def test_changes_reach_someone_who_has_not_replied_yet(
    client: TestClient, make_account, heard
):
    ada, bob = make_account("ada"), make_account("bob")
    message = _send(client, ada.auth_token, bob.username)
    both = {ada.user_id, bob.user_id}
    path = f"/api/v1/dms/messages/{message}"

    def told(kind: str) -> set[str]:
        return {user for user, frame in heard if frame["type"] == kind}

    assert (
        client.patch(
            path, json={"auth_token": ada.auth_token, "message": "hello!"}
        ).status_code
        == 200
    )
    assert told("message_edited") == both

    reacted = client.post(
        f"{path}/reactions", json={"auth_token": ada.auth_token, "emoji": "👍"}
    )
    assert reacted.status_code == 201, reacted.text
    assert told("reaction") == both

    assert client.delete(path, params={"auth_token": ada.auth_token}).status_code == 200
    assert told("message_deleted") == both


def test_a_peer_whose_server_is_down_can_be_tried_again(
    client: TestClient, make_account, monkeypatch
):
    ada = make_account("ada")

    async def down(**_kwargs):
        raise httpx.ConnectError("[Errno -2] Name or service not known")

    monkeypatch.setattr(api_initializer.activitypub_manager, "_resolve_peer", down)
    sent = client.post(
        "/api/v1/dms/send",
        json={
            "auth_token": ada.auth_token,
            "peer": "eve@away.example",
            "message": "hi",
        },
    )

    assert sent.status_code == 502
    assert "Errno" not in sent.text and "can't be reached" in sent.text
