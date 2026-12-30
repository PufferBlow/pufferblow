"""An account that only records a person on another server is not presented as one of ours."""

from __future__ import annotations

import pytest

from pufferblow.core.bootstrap import api_initializer
from pufferblow.database.tables.activitypub import ActivityPubActor

BOB = "https://there.example/users/bob"


@pytest.fixture
def bob(client):
    """Bob, on another server, as this one records him after a direct message."""
    database = api_initializer.database_handler
    ActivityPubActor.__table__.create(database.database_engine, checkfirst=True)
    database.upsert_activitypub_actor(
        actor_uri=BOB,
        preferred_username="bob",
        inbox_uri=f"{BOB}/inbox",
        outbox_uri=f"{BOB}/outbox",
        shared_inbox_uri=None,
        public_key_pem="key",
        is_local=False,
    )
    user_id = api_initializer.activitypub_manager._ensure_remote_shadow_user(
        database.get_activitypub_actor_by_uri(BOB)
    )
    return user_id, database.get_user(user_id=user_id).username


def _webfinger(client, username):
    return client.get(
        "/.well-known/webfinger", params={"resource": f"acct:{username}@testserver"}
    )


def test_a_placeholder_is_not_one_of_our_accounts(client, bob):
    user_id, username = bob
    for path in ("", "/outbox", "/followers", "/following"):
        assert client.get(f"/ap/users/{user_id}{path}").status_code == 404, path
    assert client.post(f"/ap/users/{user_id}/inbox", json={}).status_code == 404
    assert _webfinger(client, username).status_code == 404
    assert (
        api_initializer.database_handler.get_activitypub_actor_by_user_id(user_id)
        is None
    )


def test_once_they_join_they_are_a_member(client, bob):
    user_id, username = bob
    api_initializer.database_handler.set_membership_status(user_id, "active")
    assert client.get(f"/ap/users/{user_id}").status_code == 200
    assert _webfinger(client, username).status_code == 200
