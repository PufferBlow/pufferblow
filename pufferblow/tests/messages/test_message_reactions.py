"""Tests for message reaction lifecycle (add, remove, idempotency, summary).

Reactions are changed through the shared service, the one the ``reaction.add`` and
``reaction.remove`` commands call; the HTTP routes for them were retired."""

import uuid

import pytest
from fastapi.testclient import TestClient

from pufferblow.core.bootstrap import api_initializer
from pufferblow.core.errors import ApiError
from pufferblow.core.utils.extract_user_id import extract_user_id

SIGNUP_ROUTE = "/api/v1/users/signup"
LIST_CHANNELS_ROUTE = "/api/v1/channels/list/"


def _make_user(client: TestClient) -> str:
    username = f"reactor_{uuid.uuid4().hex[:8]}"
    response = client.post(
        SIGNUP_ROUTE, json={"username": username, "password": "12345678"}
    )
    assert response.status_code == 201, response.text
    return response.json()["auth_token"]


def _first_channel_id(client: TestClient, auth_token: str) -> str | None:
    response = client.post(LIST_CHANNELS_ROUTE, json={"auth_token": auth_token})
    assert response.status_code == 200, response.text
    channels = response.json().get("channels", [])
    if not channels:
        api_initializer.channels_manager.create_channel(
            user_id=extract_user_id(auth_token),
            channel_name=f"general_{uuid.uuid4().hex[:6]}",
            is_private=False,
            channel_type="text",
        )
        channels = (
            client.post(LIST_CHANNELS_ROUTE, json={"auth_token": auth_token})
            .json()
            .get("channels", [])
        )
    return channels[0]["channel_id"] if channels else None


def _send(client: TestClient, channel_id: str, auth_token: str, body: str) -> str:
    response = client.post(
        f"/api/v1/channels/{channel_id}/send_message",
        data={"auth_token": auth_token, "message": body, "sent_at": ""},
    )
    assert response.status_code in (200, 201), response.text
    return response.json()["message_id"]


def _add(
    client: TestClient, channel_id: str, message_id: str, auth_token: str, emoji: str
) -> dict:
    """Add a reaction through the shared service (what the ``reaction.add`` command calls)."""
    principal = api_initializer.user_principal_resolver.resolve(auth_token)
    return api_initializer.message_service.add_reaction(
        principal, channel_id, message_id, emoji
    ).value


def _remove(
    client: TestClient, channel_id: str, message_id: str, auth_token: str, emoji: str
) -> dict:
    principal = api_initializer.user_principal_resolver.resolve(auth_token)
    return api_initializer.message_service.remove_reaction(
        principal, channel_id, message_id, emoji
    ).value


def test_add_reaction_returns_the_summary(client: TestClient):
    auth_token = _make_user(client)
    channel_id = _first_channel_id(client, auth_token)
    if not channel_id:
        return
    message_id = _send(client, channel_id, auth_token, "react to me")

    body = _add(client, channel_id, message_id, auth_token, ":thumbsup:")
    assert body["changed"] is True
    assert body["emoji"] == ":thumbsup:"
    assert len(body["reactions"]) == 1
    summary = body["reactions"][0]
    assert summary["emoji"] == ":thumbsup:"
    assert summary["count"] == 1
    assert summary["viewer_reacted"] is True


def test_add_reaction_is_idempotent(client: TestClient):
    auth_token = _make_user(client)
    channel_id = _first_channel_id(client, auth_token)
    if not channel_id:
        return
    message_id = _send(client, channel_id, auth_token, "idempotent target")

    assert _add(client, channel_id, message_id, auth_token, ":tada:")["changed"] is True
    body = _add(client, channel_id, message_id, auth_token, ":tada:")
    assert body["changed"] is False
    assert body["reactions"][0]["count"] == 1


def test_remove_reaction_returns_summary_without_emoji(client: TestClient):
    auth_token = _make_user(client)
    channel_id = _first_channel_id(client, auth_token)
    if not channel_id:
        return
    message_id = _send(client, channel_id, auth_token, "remove target")
    assert _add(client, channel_id, message_id, auth_token, ":fire:")["changed"] is True

    body = _remove(client, channel_id, message_id, auth_token, ":fire:")
    assert body["changed"] is True
    assert body["reactions"] == []


def test_remove_reaction_is_idempotent(client: TestClient):
    auth_token = _make_user(client)
    channel_id = _first_channel_id(client, auth_token)
    if not channel_id:
        return
    message_id = _send(client, channel_id, auth_token, "never reacted")

    body = _remove(client, channel_id, message_id, auth_token, ":shrug:")
    assert body["changed"] is False
    assert body["reactions"] == []


def test_user_can_apply_multiple_distinct_emoji(client: TestClient):
    auth_token = _make_user(client)
    channel_id = _first_channel_id(client, auth_token)
    if not channel_id:
        return
    message_id = _send(client, channel_id, auth_token, "multi-emoji target")

    for emoji in (":thumbsup:", ":tada:", ":100:"):
        assert (
            _add(client, channel_id, message_id, auth_token, emoji)["changed"] is True
        ), emoji

    body = _add(client, channel_id, message_id, auth_token, ":sparkles:")
    emojis = {entry["emoji"] for entry in body["reactions"]}
    assert emojis == {":thumbsup:", ":tada:", ":100:", ":sparkles:"}
    assert all(entry["count"] == 1 for entry in body["reactions"])


def test_empty_emoji_rejected(client: TestClient):
    auth_token = _make_user(client)
    channel_id = _first_channel_id(client, auth_token)
    if not channel_id:
        return
    message_id = _send(client, channel_id, auth_token, "empty target")

    with pytest.raises(ApiError):
        _add(client, channel_id, message_id, auth_token, "")


def test_over_long_emoji_rejected(client: TestClient):
    auth_token = _make_user(client)
    channel_id = _first_channel_id(client, auth_token)
    if not channel_id:
        return
    message_id = _send(client, channel_id, auth_token, "long target")

    too_long = "a" * 65  # the limit is 64
    with pytest.raises(ApiError):
        _add(client, channel_id, message_id, auth_token, too_long)


def test_load_messages_includes_reactions(client: TestClient):
    auth_token = _make_user(client)
    channel_id = _first_channel_id(client, auth_token)
    if not channel_id:
        return
    message_id = _send(client, channel_id, auth_token, "hydration target")
    _add(client, channel_id, message_id, auth_token, ":rocket:")

    response = client.get(
        f"/api/v1/channels/{channel_id}/load_messages",
        params={"auth_token": auth_token, "page": 1, "messages_per_page": 20},
    )
    assert response.status_code == 200, response.text
    messages = response.json()["messages"]
    target = next((m for m in messages if m["message_id"] == message_id), None)
    assert target is not None
    assert target["reactions"][0]["emoji"] == ":rocket:"
    assert target["reactions"][0]["viewer_reacted"] is True
