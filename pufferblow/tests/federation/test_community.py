"""The server as a community: who can find it, follow it, see its members, leave it and be removed from it."""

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
from pufferblow.federation.activitypub.http_signatures import (
    key_id_for_actor,
    sign_get,
    sign_request,
)

BOB = "https://there.example/users/bob"
EVE = "https://elsewhere.example/users/eve"


def _db():
    return api_initializer.database_handler


def _manager():
    return api_initializer.activitypub_manager


def _account(username: str, **extra):
    user = api_initializer.user_manager.sign_up(
        username=username, password="Pw-123456789", **extra
    )
    token = api_initializer.auth_token_manager.issue_session_tokens(
        user_id=str(user.user_id), origin_server=user.origin_server
    )["access_token"]
    return str(user.user_id), token


@pytest.fixture
def server(client):
    """A server with its community on, an owner, and two strangers elsewhere whose keys are known."""
    for table in (
        ActivityPubActor,
        ActivityPubFollow,
        ActivityPubInboxActivity,
        ActivityPubOutboxActivity,
        ActivityPubDelivery,
    ):
        table.__table__.create(_db().database_engine, checkfirst=True)
    keys = {}
    for actor in (BOB, EVE):
        public, private = _manager()._generate_keypair()
        keys[actor] = private
        _db().upsert_activitypub_actor(
            actor_uri=actor,
            preferred_username=actor.rsplit("/", 1)[-1],
            inbox_uri=f"{actor}/inbox",
            outbox_uri=f"{actor}/outbox",
            shared_inbox_uri=None,
            public_key_pem=public,
            is_local=False,
        )
    owner_id, owner = _account("owner", is_owner=True)
    reply = client.put(
        "/api/v1/federation/community", json={"auth_token": owner, "enabled": True}
    )
    assert reply.status_code == 200, reply.text
    return {"client": client, "owner": owner, "owner_id": owner_id, "keys": keys}


_count = iter(range(1000))


async def _receive(kind: str, obj, actor: str = BOB) -> str:
    activity = {
        "id": f"{actor.rsplit('/users', 1)[0]}/a/{next(_count)}",
        "type": kind,
        "actor": actor,
        "object": obj,
    }
    result = await _manager().process_inbox_activity(
        activity, _manager().canonical_base_url(), _manager().community_uri()
    )
    return result["action"]


async def _follow(actor: str = BOB) -> str:
    return await _receive("Follow", _manager().community_uri(), actor)


def _sent() -> list[str]:
    """The types of what the community has sent."""
    with _db().database_session() as session:
        rows = session.query(ActivityPubDelivery).order_by(
            ActivityPubDelivery.delivery_id
        )
        return [
            row.activity_type
            for row in rows
            if row.actor_uri == _manager().community_uri()
        ]


def _status(actor: str = BOB) -> str:
    user_id = _db().get_community_follower(actor)["user_id"]
    return _db().get_user(user_id=user_id).membership_status


def test_it_is_off_until_the_owner_turns_it_on(client):
    assert _db().get_community() == (False, "community")
    assert client.get("/ap/community").status_code == 404
    host = _manager().canonical_base_url().split("://")[1]
    resource = f"acct:community@{host}"
    assert client.get(f"/.well-known/webfinger?resource={resource}").status_code == 404


def test_it_is_found_as_a_group(server):
    client = server["client"]
    host = _manager().canonical_base_url().split("://")[1]
    found = client.get(f"/.well-known/webfinger?resource=acct:Community@{host}")
    assert found.json()["links"][0]["href"] == _manager().community_uri()
    group = client.get("/ap/community").json()
    assert group["type"] == "Group"
    assert group["preferredUsername"] == "community"
    assert group["attributedTo"] == f"{_manager().community_uri()}/moderators"
    assert group["manuallyApprovesFollowers"] is False
    assert group["publicKey"]["publicKeyPem"]


def test_the_name_is_nobody_elses(server):
    client, owner = server["client"], server["owner"]
    taken = client.put(
        "/api/v1/federation/community", json={"auth_token": owner, "name": "Owner"}
    )
    assert taken.status_code == 400
    reply = client.post(
        "/api/v1/users/signup",
        json={"username": "community", "password": "Pw-123456789!"},
    )
    assert reply.status_code != 201 and "community" in reply.text


def test_only_the_owner_can_change_it(server):
    _, member = _account("member")
    reply = server["client"].put(
        "/api/v1/federation/community", json={"auth_token": member, "enabled": False}
    )
    assert reply.status_code == 403


async def test_following_an_open_server_makes_a_member_who_is_not_one_of_ours(server):
    assert await _follow() == "accepted"
    assert _sent() == ["Accept"]
    assert _status() == "federated"
    user_id = _db().get_community_follower(BOB)["user_id"]
    username = _db().get_user(user_id=user_id).username
    # Never presented to the world as one of our people.
    assert server["client"].get(f"/ap/users/{user_id}").status_code == 404
    assert (
        _manager().ensure_local_actor_by_username(
            username, _manager().canonical_base_url()
        )
        is None
    )
    assert api_initializer.user_manager.membership_error(user_id)
    listed = api_initializer.user_manager.list_members(state="active")
    assert user_id in [member["user_id"] for member in listed["members"]]


async def test_following_twice_is_one_member(server):
    await _follow()
    assert await _follow() == "accepted"
    assert len(_db().community_members()) == 1


async def test_leaving(server):
    await _follow()
    user_id = _db().get_community_follower(BOB)["user_id"]
    follow = {"type": "Follow", "object": _manager().community_uri()}
    assert await _receive("Undo", follow) == "follow_removed"
    assert _db().community_members() == []
    assert _db().get_user(user_id=user_id).membership_status == "remote"


async def test_a_moderator_decides_on_a_request_server(server):
    client, owner = server["client"], server["owner"]
    _db().set_join_mode("request")
    assert await _follow() == "waiting"
    assert await _follow() == "waiting"
    assert _sent() == []
    requests = client.get(f"/api/v1/server/join-requests?auth_token={owner}").json()
    (asked,) = requests["requests"]
    assert asked["handle"] == "bob@there.example"
    approved = client.post(
        f"/api/v1/server/join-requests/{asked['request_id']}/approve",
        json={"auth_token": owner},
    )
    assert approved.status_code == 200, approved.text
    assert _sent() == ["Accept"]
    assert _status() == "federated"


async def test_a_declined_request_is_answered_with_a_rejection(server):
    client, owner = server["client"], server["owner"]
    _db().set_join_mode("request")
    await _follow()
    (asked,) = _db().list_join_requests("pending")
    client.post(
        f"/api/v1/server/join-requests/{asked['request_id']}/deny",
        json={"auth_token": owner},
    )
    assert _sent() == ["Reject"]
    assert _db().get_community_follower(BOB) is None


async def test_an_invite_only_server_refuses(server):
    _db().set_join_mode("invite")
    assert await _follow() == "invite_required"
    assert _sent() == ["Reject"]
    assert _db().community_members() == []


async def test_a_removed_member_is_told_and_stays_out(server):
    client, owner = server["client"], server["owner"]
    await _follow()
    user_id = _db().get_community_follower(BOB)["user_id"]
    kicked = client.post(
        f"/api/v1/server/members/{user_id}/kick", json={"auth_token": owner}
    )
    assert kicked.status_code == 200, kicked.text
    assert _sent() == ["Accept", "Reject"]
    assert await _follow() == "refused"

    client.post(
        f"/api/v1/server/members/{user_id}/reinstate", json={"auth_token": owner}
    )
    # Let back in means allowed to follow again, not made a member.
    assert _db().get_user(user_id=user_id).membership_status == "remote"
    assert await _follow() == "accepted"


async def test_a_banned_member_is_told_and_cannot_return(server):
    await _follow()
    user_id = _db().get_community_follower(BOB)["user_id"]
    banned = server["client"].post(
        f"/api/v1/moderation/users/{user_id}/ban",
        json={"auth_token": server["owner"], "reason": "spam"},
    )
    assert banned.status_code == 201, banned.text
    assert _sent() == ["Accept", "Reject"]
    assert _db().community_members() == []
    assert await _follow() == "refused"


def _signed(client, path: str, actor: str, private: str):
    url = f"{_manager().canonical_base_url()}{path}"
    headers = sign_get(url=url, private_key_pem=private, key_id=key_id_for_actor(actor))
    return client.get(path, headers=headers).json()


async def test_only_a_members_server_sees_who_is_in(server):
    client, keys = server["client"], server["keys"]
    await _follow()
    owner = _manager()._actor_uri_of(server["owner_id"])
    for path, expected in (
        # Everyone who is a member, our own people included.
        ("/ap/community/followers", [owner, BOB]),
        ("/ap/community/moderators", [owner]),
    ):
        anonymous = client.get(path).json()
        assert anonymous["totalItems"] == len(expected)
        assert "orderedItems" not in anonymous
        assert "orderedItems" not in _signed(client, path, EVE, keys[EVE])
        assert _signed(client, path, BOB, keys[BOB])["orderedItems"] == expected


async def test_switched_off_nobody_new_joins_and_members_keep_it(server):
    client, owner = server["client"], server["owner"]
    await _follow()
    client.put(
        "/api/v1/federation/community", json={"auth_token": owner, "enabled": False}
    )
    assert client.get("/ap/community").status_code == 200
    assert await _follow(EVE) == "community_closed"
    assert [row["actor_uri"] for row in _db().community_members()] == [BOB]


async def test_one_who_joined_both_ways_is_reinstated_as_before(server):
    client, owner = server["client"], server["owner"]
    await _follow()
    user_id = _db().get_community_follower(BOB)["user_id"]
    _db().set_membership_status(user_id, "active")  # joined with their identity too
    for action in ("kick", "reinstate"):
        reply = client.post(
            f"/api/v1/server/members/{user_id}/{action}", json={"auth_token": owner}
        )
        assert reply.status_code == 200, reply.text
    assert _db().get_user(user_id=user_id).membership_status == "active"


async def test_a_ban_withdraws_a_waiting_request(server):
    _db().set_join_mode("request")
    await _follow()
    user_id = _db().get_community_follower(BOB)["user_id"]
    server["client"].post(
        f"/api/v1/moderation/users/{user_id}/ban",
        json={"auth_token": server["owner"], "reason": "spam"},
    )
    assert _db().list_join_requests("pending") == []
    assert _sent() == ["Reject"]


def test_a_follow_as_the_matrix_bridge_sends_it(server):
    """A signed POST to the group's own inbox, with no ``to`` and no shared inbox (matrix-appservice-activitypub)."""
    client, private = server["client"], server["keys"][BOB]
    activity = {
        "@context": [
            "https://www.w3.org/ns/activitystreams",
            "https://w3id.org/security/v1",
        ],
        "id": f"{BOB}/follows/0f3c",
        "type": "Follow",
        "actor": BOB,
        "object": _manager().community_uri(),
    }
    body = json.dumps(activity).encode()
    url = client.get("/ap/community").json()["inbox"]
    headers = sign_request(
        method="POST",
        url=url,
        body=body,
        private_key_pem=private,
        key_id=key_id_for_actor(BOB),
    )
    reply = client.post(
        "/ap/community/inbox",
        content=body,
        headers={**headers, "Content-Type": "application/activity+json"},
    )
    assert reply.status_code == 202, reply.text
    assert reply.json()["result"]["action"] == "accepted"
    assert _sent() == ["Accept"]


def test_the_document_has_nothing_private(server):
    text = json.dumps(server["client"].get("/ap/community").json())
    assert "PRIVATE" not in text
