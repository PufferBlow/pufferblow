"""Reading another instance's block list and picking blocks from it."""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient

from pufferblow.api.routes import federation_peers
from pufferblow.core.bootstrap import api_initializer
from pufferblow.federation.blocklists import clean_blocklist


@pytest.fixture
def owner(client: TestClient) -> str:
    user = api_initializer.user_manager.sign_up(
        username=f"owner_{uuid.uuid4().hex[:6]}", password="12345678", is_owner=True
    )
    return api_initializer.auth_token_manager.issue_session_tokens(
        user_id=str(user.user_id), origin_server=user.origin_server
    )["access_token"]


def _adopt(client: TestClient, token: str, *blocks: dict):
    return client.post(
        "/api/v1/federation/peers/adopt",
        json={"auth_token": token, "source": "friend.example", "blocks": list(blocks)},
    )


def _peer(host: str) -> dict | None:
    return api_initializer.database_handler.get_peer(host)


def test_a_hostile_list_is_cut_down_to_what_makes_sense():
    entries = [
        {"host": "BAD.example", "reasons": ["spam", "rude", "other"], "note": "x"},
        {"host": "bad.example", "reasons": ["spam", "nonsense"], "blocked_at": "soon"},
        {"host": "not a host"},
        {"host": "me.example", "reasons": ["spam"]},
        {"host": 7},
        "nothing",
        {"host": "other.example", "reasons": "spam", "blocked_at": "2026-12-31"},
    ]

    cleaned = clean_blocklist(entries, is_local=lambda host: host == "me.example")

    assert cleaned == [
        {"host": "bad.example", "reasons": ["spam", "other"], "blocked_at": None},
        {
            "host": "other.example",
            "reasons": [],
            "blocked_at": "2026-12-31T00:00:00",
        },
    ]


def test_viewing_says_which_are_blocked_here_and_changes_nothing(
    client: TestClient, owner, monkeypatch
):
    async def theirs(host, **_):
        return [
            {"host": "bad.example", "reasons": ["spam"], "blocked_at": None},
            {"host": "new.example", "reasons": ["spam"], "blocked_at": None},
        ]

    monkeypatch.setattr(federation_peers, "fetch_blocklist", theirs)
    api_initializer.database_handler.upsert_peer("bad.example", "blocked")

    reply = client.get(
        "/api/v1/federation/peers/friend.example/blocklist",
        params={"auth_token": owner},
    )

    assert [(b["host"], b["blocked_here"]) for b in reply.json()["blocks"]] == [
        ("bad.example", True),
        ("new.example", False),
    ]
    assert _peer("new.example") is None


def test_a_list_that_is_not_shown_is_not_found(client: TestClient, owner, monkeypatch):
    async def nothing(host, **_):
        return None

    monkeypatch.setattr(federation_peers, "fetch_blocklist", nothing)

    reply = client.get(
        "/api/v1/federation/peers/friend.example/blocklist",
        params={"auth_token": owner},
    )

    assert reply.status_code == 404


def test_adopting_blocks_new_and_known_hosts(client: TestClient, owner):
    database = api_initializer.database_handler
    database.upsert_peer("known.example", "federating")
    database.upsert_peer("mine.example", "blocked", reasons=["harassment"])

    reply = _adopt(
        client,
        owner,
        {"host": "new.example", "reasons": ["spam"]},
        {"host": "known.example", "reasons": ["other"]},
        {"host": "mine.example", "reasons": ["spam"]},
    )

    assert reply.status_code == 200, reply.text
    assert reply.json()["added"] == ["new.example", "known.example"]
    assert reply.json()["skipped"] == ["mine.example"]
    for host in ("new.example", "known.example"):
        assert _peer(host)["status"] == "blocked"
        assert _peer(host)["adopted_from"] == "friend.example"
    assert _peer("known.example")["block_note"] == "Adopted from friend.example"
    assert _peer("mine.example")["block_reasons"] == ["harassment"]

    database.set_peer_status("new.example", "federating")
    assert _peer("new.example")["adopted_from"] is None


def test_adopting_cuts_off_their_members(client: TestClient, owner):
    member = api_initializer.user_manager.sign_up(
        username="visitor", password="12345678"
    )
    api_initializer.database_handler.update_user_origin_server(
        user_id=str(member.user_id), origin_server="new.example"
    )

    _adopt(client, owner, {"host": "new.example", "reasons": ["spam"]})

    refused = api_initializer.user_manager.membership_error(str(member.user_id))
    assert refused is not None


@pytest.mark.parametrize(
    "bad",
    [
        {"host": "also.example", "reasons": []},
        {"host": "also.example", "reasons": ["rudeness"]},
        {"host": "not a host", "reasons": ["spam"]},
    ],
)
def test_one_bad_entry_blocks_nothing(client: TestClient, owner, bad):
    reply = _adopt(client, owner, {"host": "new.example", "reasons": ["spam"]}, bad)

    assert reply.status_code == 400, reply.text
    assert _peer("new.example") is None


def test_adopting_is_for_the_owner(client: TestClient):
    user = api_initializer.user_manager.sign_up(username="member", password="12345678")
    member = api_initializer.auth_token_manager.issue_session_tokens(
        user_id=str(user.user_id), origin_server=user.origin_server
    )["access_token"]

    reply = _adopt(client, member, {"host": "new.example", "reasons": ["spam"]})

    assert reply.status_code == 403
