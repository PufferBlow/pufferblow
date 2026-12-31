"""Sharing the block list: who is shown it, and what it says."""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient

from pufferblow.core.bootstrap import api_initializer
from pufferblow.federation.activitypub.actors import ActorMixin
from pufferblow.federation.activitypub.http_signatures import sign_get


def _owner() -> str:
    user = api_initializer.user_manager.sign_up(
        username=f"owner_{uuid.uuid4().hex[:6]}", password="12345678", is_owner=True
    )
    return api_initializer.auth_token_manager.issue_session_tokens(
        user_id=str(user.user_id), origin_server=user.origin_server
    )["access_token"]


def _share(client: TestClient, token: str, sharing: str):
    return client.put(
        "/api/v1/federation/blocklist-sharing",
        json={"auth_token": token, "sharing": sharing},
    )


@pytest.fixture
def owner(client: TestClient) -> str:
    """An owner who has blocked one server."""
    token = _owner()
    api_initializer.database_handler.upsert_peer(
        "bad.example", "blocked", reasons=["spam"], note="my own words"
    )
    api_initializer.database_handler.upsert_peer("fine.example", "federating")
    return token


@pytest.fixture
def asker(monkeypatch):
    """``asker(host)`` gives the headers of a request signed by that host's actor."""
    public_key, private_key = ActorMixin._generate_keypair()

    async def fetch_remote_actor(actor_uri):
        return type("Actor", (), {"public_key_pem": public_key})()

    monkeypatch.setattr(
        api_initializer.activitypub_manager, "fetch_remote_actor", fetch_remote_actor
    )
    return lambda host: sign_get(
        url="http://testserver/ap/blocklist",
        private_key_pem=private_key,
        key_id=f"https://{host}/ap/actor#main-key",
    ) | {"Host": "testserver"}


def test_it_is_private_until_shared(client: TestClient, owner, asker):
    api_initializer.database_handler.upsert_peer("friend.example", "federating")

    assert client.get("/ap/blocklist").status_code == 404
    assert (
        client.get("/ap/blocklist", headers=asker("friend.example")).status_code == 404
    )


def test_public_shows_hosts_reasons_and_dates_but_no_notes(client: TestClient, owner):
    assert _share(client, owner, "public").status_code == 200

    [block] = client.get("/ap/blocklist").json()["blocks"]

    assert set(block) == {"host", "reasons", "blocked_at"}
    assert (block["host"], block["reasons"]) == ("bad.example", ["spam"])


@pytest.mark.parametrize(
    "status, shown",
    [
        ("federating", True),
        ("limited", True),
        ("pending", False),
        ("blocked", False),
        (None, False),
    ],
)
def test_federating_shows_it_to_those_federated_with(
    client: TestClient, owner, asker, status, shown
):
    host = "asker.example"
    if status:
        api_initializer.database_handler.upsert_peer(host, status, reasons=["spam"])
    _share(client, owner, "federating")

    reply = client.get("/ap/blocklist", headers=asker(host))

    assert reply.status_code == (200 if shown else 404), reply.text
    assert client.get("/ap/blocklist").status_code == 404  # unsigned
    if status is None:  # asking does not make anyone a peer
        assert api_initializer.database_handler.get_peer(host) is None


def test_a_signature_that_does_not_verify_is_refused(client: TestClient, owner, asker):
    api_initializer.database_handler.upsert_peer("friend.example", "federating")
    _share(client, owner, "federating")
    headers = asker("friend.example")
    headers["date" if "date" in headers else "Date"] = "Mon, 01 Jan 2001 00:00:00 GMT"

    assert client.get("/ap/blocklist", headers=headers).status_code == 404


def test_only_the_owner_changes_who_sees_it(client: TestClient, owner):
    user = api_initializer.user_manager.sign_up(username="member", password="12345678")
    member = api_initializer.auth_token_manager.issue_session_tokens(
        user_id=str(user.user_id), origin_server=user.origin_server
    )["access_token"]

    assert _share(client, member, "public").status_code == 403
    assert _share(client, owner, "everyone").status_code == 400
    assert api_initializer.database_handler.get_blocklist_sharing() == "private"
