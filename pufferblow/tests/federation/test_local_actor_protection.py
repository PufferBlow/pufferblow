"""Nothing that arrives from outside may turn one of our own people into a remote actor."""

from __future__ import annotations

import asyncio

import pytest

from pufferblow.core.bootstrap import api_initializer
from pufferblow.database.tables.activitypub import (
    ActivityPubActor,
    ActivityPubInboxActivity,
)


@pytest.fixture
def alice(client, monkeypatch):
    database = api_initializer.database_handler
    for table in (ActivityPubActor, ActivityPubInboxActivity):
        table.__table__.create(database.database_engine, checkfirst=True)
    manager = api_initializer.activitypub_manager
    user = api_initializer.user_manager.sign_up(
        username="alice", password="pw-123456789"
    )
    actor = manager.ensure_local_actor(str(user.user_id), manager.canonical_base_url())
    fetched = []

    async def own_document(url, **_):
        fetched.append(url)
        return manager.build_actor_document(actor)

    monkeypatch.setattr(manager, "_http_get_json", own_document)
    return manager, database, actor, fetched


def _unchanged(manager, database, actor) -> None:
    row = database.get_activitypub_actor_by_uri(actor.actor_uri)
    assert row.is_local
    again = manager.ensure_local_actor(str(row.user_id), manager.canonical_base_url())
    assert again.public_key_pem == actor.public_key_pem
    assert again.private_key_pem == actor.private_key_pem


def test_an_unsigned_delivery_in_a_local_name_changes_nothing(client, alice):
    manager, database, actor, fetched = alice

    reply = client.post("/ap/inbox", json={"type": "Follow", "actor": actor.actor_uri})

    assert reply.status_code == 401
    assert fetched == []
    _unchanged(manager, database, actor)


def test_a_local_actor_is_never_fetched_as_a_remote_one(alice):
    manager, database, actor, fetched = alice

    assert asyncio.run(manager.fetch_remote_actor(actor.actor_uri)).is_local
    with pytest.raises(ValueError):
        asyncio.run(manager.fetch_remote_actor(actor.actor_uri + "?again"))

    assert fetched == []
    _unchanged(manager, database, actor)


def test_the_database_keeps_a_local_actor_local(alice):
    manager, database, actor, _ = alice

    database.upsert_activitypub_actor(
        actor_uri=actor.actor_uri,
        preferred_username="someone-else",
        inbox_uri="https://elsewhere.example/inbox",
        outbox_uri="https://elsewhere.example/outbox",
        public_key_pem="other",
        is_local=False,
    )

    row = database.get_activitypub_actor_by_uri(actor.actor_uri)
    assert (row.preferred_username, row.inbox_uri) == ("alice", actor.inbox_uri)
    _unchanged(manager, database, actor)
