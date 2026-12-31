"""Follower approval, other people's profiles and deletions, and telling others about ours."""

from __future__ import annotations

import json

import pytest

from pufferblow.core.bootstrap import api_initializer
from pufferblow.database.tables.activitypub import (
    ActivityPubActor,
    ActivityPubDelivery,
    ActivityPubFollow,
    ActivityPubInboxActivity,
    ActivityPubOutboxActivity,
)

BOB = "https://there.example/users/bob"


def _db():
    return api_initializer.database_handler


def _manager():
    return api_initializer.activitypub_manager


@pytest.fixture
def server(client):
    """A person here, and a stranger elsewhere whose key is known."""
    for table in (
        ActivityPubActor,
        ActivityPubFollow,
        ActivityPubInboxActivity,
        ActivityPubOutboxActivity,
        ActivityPubDelivery,
    ):
        table.__table__.create(_db().database_engine, checkfirst=True)
    public, _ = _manager()._generate_keypair()
    _db().upsert_activitypub_actor(
        actor_uri=BOB,
        preferred_username="bob",
        inbox_uri=f"{BOB}/inbox",
        outbox_uri=f"{BOB}/outbox",
        shared_inbox_uri=None,
        public_key_pem=public,
        is_local=False,
    )
    user = api_initializer.user_manager.sign_up(
        username="alice", password="Pw-123456789"
    )
    token = api_initializer.auth_token_manager.issue_session_tokens(
        user_id=str(user.user_id), origin_server=user.origin_server
    )["access_token"]
    user_id = str(user.user_id)
    actor = _manager().ensure_local_actor(user_id, _manager().canonical_base_url())
    return {
        "client": client,
        "user_id": user_id,
        "token": token,
        "me": actor.actor_uri,
    }


_count = iter(range(1000))


async def _receive(kind: str, obj) -> str:
    activity = {
        "id": f"https://there.example/a/{next(_count)}",
        "type": kind,
        "actor": BOB,
        "object": obj,
    }
    result = await _manager().process_inbox_activity(
        activity, _manager().canonical_base_url(), None
    )
    return result["action"]


def _sent() -> list[str]:
    with _db().database_session() as session:
        rows = session.query(ActivityPubDelivery).order_by(
            ActivityPubDelivery.delivery_id
        )
        return [row.activity_type for row in rows]


def _follow(me: str, direction: str = "incoming"):
    return _db().get_activitypub_follow(me, BOB, direction=direction)


async def test_followers_wait_when_the_person_decides(server):
    client, token, me = server["client"], server["token"], server["me"]
    reply = client.put(
        "/api/v1/federation/followers/approval",
        json={"auth_token": token, "required": True},
    )
    assert reply.status_code == 200, reply.text
    actor = client.get(f"/ap/users/{server['user_id']}").json()
    assert actor["manuallyApprovesFollowers"] is True

    assert await _receive("Follow", me) == "waiting"
    assert _sent() == []
    assert (
        client.get(f"/ap/users/{server['user_id']}/followers").json()["totalItems"] == 0
    )
    waiting = client.get(
        f"/api/v1/federation/followers/requests?auth_token={token}"
    ).json()
    assert [item["actor"] for item in waiting["requests"]] == [BOB]
    [asked] = waiting["requests"]
    assert asked["handle"].startswith("bob@")

    answer = {"auth_token": token, "actor": BOB, "approve": True}
    assert (
        client.post("/api/v1/federation/followers/requests", json=answer).status_code
        == 200
    )
    assert _sent() == ["Accept"]
    assert _follow(me).accepted
    # Nobody is waiting any more.
    assert (
        client.post("/api/v1/federation/followers/requests", json=answer).status_code
        == 404
    )


async def test_a_refused_follower_is_told(server):
    me = server["me"]
    _db().set_approves_followers(server["user_id"], True)
    await _receive("Follow", me)
    assert _manager().decide_follow(server["user_id"], BOB, approve=False)
    assert _sent() == ["Reject"]
    assert _follow(me) is None


async def test_following_back_does_not_overwrite_their_follow(server):
    me = server["me"]
    await _receive("Follow", me)
    _db().create_or_update_activitypub_follow(
        me, BOB, follow_activity_uri=f"{me}/f/1", direction="outgoing"
    )
    assert _follow(me).accepted
    assert not _follow(me, "outgoing").accepted


def _person(**extra) -> dict:
    return {"id": BOB, "type": "Person", "preferredUsername": "bob", **extra}


def _shadow() -> str:
    actor = _db().get_activitypub_actor_by_uri(BOB)
    return _manager()._ensure_remote_shadow_user(actor)


async def test_their_profile_is_copied_and_kept_current(server):
    user_id = _shadow()
    document = _person(
        summary="<p>Hello <b>there</b></p>",
        icon={"type": "Image", "url": "https://there.example/bob.png"},
    )
    assert await _receive("Update", document) == "profile_updated"
    user = _db().get_user(user_id=user_id)
    assert user.about == "Hello there"
    assert user.avatar_url.startswith(
        "/api/v1/remote-file?url=https%3A%2F%2Fthere.example%2Fbob.png&sig="
    )

    await _receive("Update", _person(icon={"url": "javascript:alert(1)"}))
    user = _db().get_user(user_id=user_id)
    assert user.about is None and "bob.png" not in user.avatar_url


async def test_a_member_who_signs_in_here_keeps_their_own_profile(server):
    user_id = _shadow()
    _db().set_membership_status(user_id, "active")
    assert await _receive("Update", _person(summary="other")) == "stored_only"
    assert await _receive("Delete", BOB) == "stored_only"
    assert _db().get_user(user_id=user_id).membership_status == "active"


async def test_a_deleted_account_is_erased_here_too(server):
    me = server["me"]
    user_id = _shadow()
    await _receive("Follow", me)
    assert await _receive("Delete", BOB) == "account_erased"
    assert _db().get_user(user_id=user_id).membership_status == "deleted"
    assert _follow(me) is None


async def test_followers_hear_of_a_changed_profile(server):
    client, token, me = server["client"], server["token"], server["me"]
    await _receive("Follow", me)
    client.put("/api/v1/users/profile", json={"auth_token": token, "about": "new"})
    assert _sent() == ["Accept", "Update"]
    with _db().database_session() as session:
        row = session.query(ActivityPubDelivery).order_by(
            ActivityPubDelivery.delivery_id.desc()
        )
        document = json.loads(_db().open_payload(row.first().payload_json))["object"]
    assert document["id"] == me and "new" in document["summary"]
    assert "PRIVATE" not in json.dumps(document)


async def test_followers_hear_that_an_account_is_gone(server, monkeypatch):
    posted = []

    async def post(url, payload, actor, timeout=10.0):
        posted.append((url, payload["type"], bool(actor.private_key_pem)))

    monkeypatch.setattr(
        "pufferblow.federation.activitypub.profiles.post_activity", post
    )
    await _receive("Follow", server["me"])
    reply = server["client"].post(
        "/api/v1/users/delete",
        json={"auth_token": server["token"], "password": "Pw-123456789"},
    )
    assert reply.status_code == 200, reply.text
    assert posted == [(f"{BOB}/inbox", "Delete", True)]


def test_webfinger_answers_only_for_this_server(server):
    client = server["client"]
    host = _manager().canonical_base_url().split("://")[1]
    ours = f"/.well-known/webfinger?resource=acct:alice@{host}"
    theirs = "/.well-known/webfinger?resource=acct:alice@elsewhere.example"
    assert client.get(ours).status_code == 200
    assert client.get(theirs).status_code == 404
