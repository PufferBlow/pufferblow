"""The federation queues: what is retried, what is given up on, and what counts as seen."""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from pufferblow.core.bootstrap import api_initializer
from pufferblow.database.tables.activitypub import (
    ActivityPubActor,
    ActivityPubInboxActivity,
)
from pufferblow.federation.activitypub import delivery

INBOX = "https://there.example/inbox"


class Wire:
    """Stands in for the network: records what was posted and fails when told to."""

    def __init__(self, monkeypatch):
        self.sent: list[tuple[str, str]] = []
        self.failures: dict[str, Exception] = {}

        async def post(url, payload, signing_actor=None, **_):
            if url in self.failures:
                raise self.failures[url]
            assert signing_actor is not None and signing_actor.private_key_pem
            self.sent.append((url, payload["id"]))

        monkeypatch.setattr(delivery, "post_activity", post)


def _http_error(status: int) -> httpx.HTTPStatusError:
    request = httpx.Request("POST", INBOX)
    return httpx.HTTPStatusError(
        str(status),
        request=request,
        response=httpx.Response(status, request=request),
    )


@pytest.fixture
def world(client, monkeypatch):
    database = api_initializer.database_handler
    for table in (ActivityPubActor, ActivityPubInboxActivity):
        table.__table__.create(database.database_engine, checkfirst=True)
    database.upsert_activitypub_actor(
        actor_uri="http://testserver/ap/users/1",
        preferred_username="alice",
        inbox_uri="http://testserver/ap/users/1/inbox",
        outbox_uri="http://testserver/ap/users/1/outbox",
        shared_inbox_uri=None,
        public_key_pem="public",
        private_key_pem="private",
        is_local=True,
    )
    return api_initializer.activitypub_manager, database, Wire(monkeypatch)


def _activity(kind: str = "Create") -> dict:
    return {
        "id": f"http://testserver/ap/activities/{uuid.uuid4()}",
        "type": kind,
        "actor": "http://testserver/ap/users/1",
    }


def _run(manager, later: timedelta = timedelta()) -> None:
    asyncio.run(manager.delivery.run_once(datetime.now(UTC) + later))


def test_a_queued_activity_is_signed_delivered_and_forgotten(world):
    manager, database, wire = world
    activity = _activity()

    manager.delivery.enqueue(INBOX, activity)
    assert wire.sent == []
    _run(manager)

    assert wire.sent == [(INBOX, activity["id"])]
    (row,) = database.list_deliveries()
    assert (row.status, row.attempts, row.payload_json) == ("delivered", 1, "")


def test_a_failed_delivery_waits_and_is_tried_again(world):
    manager, database, wire = world
    wire.failures[INBOX] = _http_error(503)
    manager.delivery.enqueue(INBOX, _activity())

    _run(manager)
    _run(manager)  # not due yet
    (row,) = database.list_deliveries()
    assert (row.status, row.attempts) == ("pending", 1)

    wire.failures.clear()
    _run(manager, timedelta(minutes=1))

    (row,) = database.list_deliveries()
    assert (row.status, row.attempts, len(wire.sent)) == ("delivered", 2, 1)


def test_a_delivery_is_given_up_after_the_last_retry(world):
    manager, database, wire = world
    wire.failures[INBOX] = httpx.ConnectError("down")
    manager.delivery.enqueue(INBOX, _activity())

    for attempt in range(len(delivery.RETRY_DELAYS) + 1):
        _run(manager, timedelta(days=2 * attempt))

    (row,) = database.list_deliveries()
    assert (row.status, row.attempts) == ("failed", len(delivery.RETRY_DELAYS) + 1)
    assert row.payload_json == ""


@pytest.mark.parametrize(
    "status, final", [(403, True), (410, True), (408, False), (429, False)]
)
def test_only_a_real_refusal_is_final(world, status, final):
    manager, database, wire = world
    wire.failures[INBOX] = _http_error(status)
    manager.delivery.enqueue(INBOX, _activity())

    _run(manager)

    (row,) = database.list_deliveries()
    assert row.status == ("failed" if final else "pending")


def test_one_inbox_is_served_in_order_without_holding_up_others(world):
    manager, _, wire = world
    wire.failures[INBOX] = _http_error(500)
    first, second, elsewhere = _activity(), _activity("Update"), _activity()
    manager.delivery.enqueue(INBOX, first)
    manager.delivery.enqueue(INBOX, second)
    manager.delivery.enqueue("https://other.example/inbox", elsewhere)

    _run(manager)
    assert wire.sent == [("https://other.example/inbox", elsewhere["id"])]

    wire.failures.clear()
    _run(manager, timedelta(minutes=1))

    assert [activity_id for _, activity_id in wire.sent[1:]] == [
        first["id"],
        second["id"],
    ]


def test_a_host_blocked_after_queueing_gets_nothing(world):
    manager, database, wire = world
    manager.delivery.enqueue(INBOX, _activity())
    database.set_peer_status("there.example", "blocked")

    _run(manager)

    assert wire.sent == []
    assert database.list_deliveries()[0].status == "failed"


def _incoming() -> dict:
    return {
        "id": f"https://there.example/activities/{uuid.uuid4()}",
        "type": "Announce",
        "actor": "https://there.example/users/bob",
    }


def _receive(manager, activity) -> str:
    result = asyncio.run(manager.process_inbox_activity(activity, "http://testserver"))
    return result["action"]


def test_an_activity_that_could_not_be_handled_is_not_lost(world, monkeypatch):
    manager, database, _ = world
    handled = []

    async def broken(*_):
        raise RuntimeError("database hiccup")

    async def working(activity, *_):
        handled.append(activity["id"])
        return {"processed": True, "action": "handled"}

    activity = _incoming()
    monkeypatch.setattr(manager, "_dispatch", broken)
    assert _receive(manager, activity) == "queued"

    monkeypatch.setattr(manager, "_dispatch", working)
    _run(manager, timedelta(minutes=5))

    assert handled == [activity["id"]]
    assert _receive(manager, activity) == "duplicate"


def test_a_refused_activity_can_be_sent_again(world, monkeypatch):
    manager, _, _ = world
    answers = [ValueError("not yet"), {"processed": True, "action": "handled"}]

    async def dispatch(*_):
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(manager, "_dispatch", dispatch)
    activity = _incoming()

    with pytest.raises(ValueError):
        _receive(manager, activity)
    assert _receive(manager, activity) == "handled"
    assert _receive(manager, activity) == "duplicate"


def test_only_the_owner_sees_deliveries_and_never_their_contents(world, client):
    manager, _, _ = world
    manager.delivery.enqueue(INBOX, {**_activity(), "content": "a private message"})
    owner = api_initializer.user_manager.sign_up(
        username="owner", password="pw-123456789", is_owner=True
    )
    member = api_initializer.user_manager.sign_up(
        username="member", password="pw-123456789"
    )

    def get(user):
        token = api_initializer.auth_token_manager.issue_session_tokens(
            user_id=str(user.user_id), origin_server=user.origin_server
        )["access_token"]
        return client.get("/api/v1/federation/deliveries", params={"auth_token": token})

    assert get(member).status_code in (401, 403)
    reply = get(owner)
    assert reply.status_code == 200
    assert reply.json()["counts"] == {"pending": 1}
    assert "a private message" not in reply.text
