"""Fetches are signed by the server's own actor, and stored activities cannot be read off the tables."""

from __future__ import annotations

import asyncio
import base64
import json

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from sqlalchemy import text

from pufferblow.core.bootstrap import api_initializer
from pufferblow.database.schema import payload_encryption
from pufferblow.database.tables.activitypub import (
    ActivityPubActor,
    ActivityPubInboxActivity,
    ActivityPubOutboxActivity,
)
from pufferblow.federation import nodeinfo


@pytest.fixture
def server(client):
    database = api_initializer.database_handler
    for table in (
        ActivityPubActor,
        ActivityPubInboxActivity,
        ActivityPubOutboxActivity,
    ):
        table.__table__.create(database.database_engine, checkfirst=True)
    return api_initializer.activitypub_manager, database


def _verify(request: httpx.Request, public_key_pem: str) -> None:
    """Check the signature as another server would, against what actually arrived."""
    params = dict(
        part.split("=", 1) for part in request.headers["signature"].split(",")
    )
    names = params["headers"].strip('"').split()
    target = f"get {request.url.raw_path.decode()}"
    signed = "\n".join(
        f"{name}: {target if name == '(request-target)' else request.headers[name]}"
        for name in names
    )
    serialization.load_pem_public_key(public_key_pem.encode()).verify(
        base64.b64decode(params["signature"].strip('"') + "=="),
        signed.encode(),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    assert names == ["(request-target)", "host", "date"]


def test_every_hop_of_a_fetch_is_signed(server, monkeypatch):
    manager, _ = server
    seen: list[httpx.Request] = []

    def answer(request):
        seen.append(request)
        if request.url.path == "/start":
            return httpx.Response(302, headers={"Location": "/end?page=1"})
        return httpx.Response(200, json={"arrived": True})

    real = httpx.AsyncClient
    monkeypatch.setattr(
        nodeinfo.httpx,
        "AsyncClient",
        lambda **kw: real(transport=httpx.MockTransport(answer), **kw),
    )
    monkeypatch.setattr(nodeinfo, "public_addresses", lambda *_: ["93.184.216.34"])

    asyncio.run(manager._http_get_json("https://a.example/start"))

    key = manager.instance_actor().public_key_pem
    assert len(seen) == 2
    for request in seen:
        assert request.headers["host"] == "a.example"
        _verify(request, key)


def test_the_server_actor_can_be_looked_up_without_signing(client, server):
    manager, _ = server
    host = manager.canonical_base_url().split("://", 1)[-1]

    found = client.get(
        "/.well-known/webfinger", params={"resource": f"acct:{host}@{host}"}
    ).json()
    document = client.get("/ap/actor").json()

    assert found["links"][0]["href"] == document["id"]
    assert document["type"] == "Application"
    assert document["publicKey"]["publicKeyPem"] == (
        manager.instance_actor().public_key_pem
    )
    assert "PRIVATE" not in json.dumps(document)
    assert client.get("/ap/actor/outbox").json()["totalItems"] == 0


def _stored(database, table: str) -> str:
    with database.database_engine.connect() as connection:
        return connection.execute(text(f"SELECT payload_json FROM {table}")).scalar()


def test_stored_activities_are_encrypted(server):
    _, database = server
    database.store_activitypub_outbox_activity(
        activity_uri="http://testserver/ap/activities/1",
        activity_type="Create",
        actor_uri="http://testserver/ap/users/1",
        payload_json='{"content": "a private message"}',
    )

    stored = _stored(database, "activitypub_outbox_activities")

    assert "private" not in stored
    assert database.open_payload(stored) == '{"content": "a private message"}'


def test_rows_from_before_are_encrypted_by_the_upgrade(server):
    _, database = server
    with database.database_engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO activitypub_outbox_activities (record_id, activity_uri, activity_type, actor_uri, "
                "payload_json, created_at) VALUES ('00000000000000000000000000000001', 'u', 'Create', 'a', "
                "'a private message', '2026-01-01')"
            )
        )

    for _ in range(2):  # running it again changes nothing
        with database.database_engine.begin() as connection:
            payload_encryption.apply(connection)

    stored = _stored(database, "activitypub_outbox_activities")
    assert "private" not in stored
    assert database.open_payload(stored) == "a private message"
