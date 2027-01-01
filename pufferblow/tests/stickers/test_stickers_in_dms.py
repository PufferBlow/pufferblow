"""Stickers in direct messages: to someone here, to someone on another server, and from one."""

from __future__ import annotations

import pytest

from pufferblow.core.bootstrap import api_initializer
from pufferblow.federation.activitypub import events
from pufferblow.federation.activitypub.dialects.standard import files_in
from pufferblow.services.stickers import across_servers
from pufferblow.tests.stickers.conftest import THERE
from pufferblow.tests.stickers.conftest import picture as _picture
from pufferblow.tests.stickers.test_stickers_across_servers import (
    _everyone_may_not,
    _refused,
)

#: The server the other person is on. ``THERE`` is where the sticker is from.
THEIRS = "reef.example"
BOB = f"https://{THEIRS}/users/bob"


def _send(here, peer="maya", **more):
    body = {"outside_sticker_server": THERE, "outside_sticker_pass": "a.b", **more}
    return here.client.post(
        "/api/v1/dms/send", json={"auth_token": here.member, "peer": peer, **body}
    )


def _reasons(here, *servers, peer="maya"):
    reply = here.client.get(
        "/api/v1/stickers/outside",
        params={"auth_token": here.member, "peer": peer, "servers": ",".join(servers)},
    )
    assert reply.status_code == 200, reply.text
    return {host: said["reason"] for host, said in reply.json()["servers"].items()}


def _read(here, token, peer):
    reply = here.client.get(
        "/api/v1/dms/messages", params={"auth_token": token, "peer": peer}
    )
    return reply.json()["messages"]


@pytest.fixture
def bob(here, monkeypatch):
    """Someone on another server, which says whose stickers it takes; what it was asked and sent."""
    manager = api_initializer.activitypub_manager
    public, _ = manager._generate_keypair()
    api_initializer.database_handler.upsert_activitypub_actor(
        actor_uri=BOB,
        preferred_username="bob",
        inbox_uri=f"{BOB}/inbox",
        outbox_uri=f"{BOB}/outbox",
        shared_inbox_uri=None,
        public_key_pem=public,
        is_local=False,
    )

    class Bob:
        taken: dict | None = {}
        asked: list[str] = []
        sent: list[dict] = []

    Bob.asked, Bob.sent = [], []

    async def fetch_public_json(url, **options):
        Bob.asked.append(url)
        assert options["signer"] is not None
        if Bob.taken is None:
            raise ValueError("404")
        return {"servers": Bob.taken}

    monkeypatch.setattr(across_servers, "fetch_public_json", fetch_public_json)
    monkeypatch.setattr(
        manager, "send", lambda activities, *_: Bob.sent.extend(activities)
    )
    return Bob


def test_both_people_here_see_it(here, there):
    assert _reasons(here, THERE) == {THERE: None}
    reply = _send(here)
    assert reply.status_code == 201, reply.text
    for token, peer in ((here.member, "maya"), (here.owner, "sam")):
        [message] = _read(here, token, peer)
        [sticker] = message["attachments"]
        assert (sticker["type"], sticker["server"]) == ("sticker", THERE)
        assert sticker["display_name"] == "Big wave"
        assert sticker["url"].startswith("/storage/")
    listed = here.client.get(
        "/api/v1/dms/conversations", params={"auth_token": here.owner}
    ).json()["conversations"]
    assert listed[0]["last_message_preview"] == "Sticker: Big wave"


def test_the_rules_here_hold(here, there):
    api_initializer.database_handler.upsert_peer(THERE, "blocked")
    assert _reasons(here, THERE) == {THERE: "server"}
    _refused(_send(here), "server")
    assert there.asked == []


def test_a_role_can_be_kept_from_them(here, there):
    _everyone_may_not()
    assert _reasons(here, THERE) == {THERE: "role"}
    _refused(_send(here), "role")
    assert there.asked == []


def test_forwarding_one_follows_them_too(here, there):
    message = _send(here).json()["result"]["message_id"]
    api_initializer.database_handler.set_peer_status(THERE, "blocked")
    reply = here.client.post(
        f"/api/v1/messages/{message}/forward",
        json={"auth_token": here.member, "peer": "maya"},
    )
    _refused(reply, "server")


def test_the_other_persons_server_has_a_say(here, there, bob):
    ours = api_initializer.outside_stickers._our_host()
    bob.taken = {THERE: False, ours: False, "kind.example": True}
    assert _reasons(here, THERE, ours, "kind.example", peer=BOB) == {
        THERE: "recipient",
        ours: "recipient",
        "kind.example": None,
    }
    _refused(_send(here, BOB), "recipient")
    assert bob.sent == [] and there.asked == []


@pytest.mark.parametrize("answer", [None, {}, {THERE: True}])
def test_it_goes_out_as_a_sticker(here, there, bob, answer):
    bob.taken = answer
    reply = _send(here, BOB)
    assert reply.status_code == 201, reply.text
    [document] = bob.sent[0]["object"]["attachment"]
    assert document["pufferblow:sticker"] == THERE
    assert (document["name"], document["mediaType"]) == ("Big wave", "image/png")
    assert document["url"].startswith("http")


def test_our_own_says_it_is_ours(here, bob):
    made = here.client.post(
        "/api/v1/stickers",
        params={"auth_token": here.owner},
        data={"display_name": "High tide"},
        files={"file": ("tide.png", _picture(), "image/png")},
    ).json()["sticker"]
    ours = api_initializer.outside_stickers._our_host()
    _everyone_may_not()  # which is about other servers' stickers only
    sent = {
        "sticker_ids": [made["sticker_id"]],
        "outside_sticker_server": "",
        "outside_sticker_pass": "",
    }
    assert _send(here, BOB, **sent).status_code == 201
    assert bob.sent[0]["object"]["attachment"][0]["pufferblow:sticker"] == ours
    bob.taken = {ours: False}
    _refused(_send(here, BOB, **sent), "recipient")


# ── one arriving from another server ──────────────────────────────


async def _arrives(here, text="", sticker_of=THERE):
    manager = api_initializer.activitypub_manager
    me = api_initializer.database_handler.get_user(username="sam")
    base_url = manager.canonical_base_url()
    actor = manager.ensure_local_actor(str(me.user_id), base_url)
    [file] = files_in(
        {
            "type": "Document",
            "mediaType": "image/png",
            "url": f"https://{THEIRS}/storage/abc",
            "name": "Big wave",
            "pufferblow:sticker": sticker_of,
        }
    )
    return await manager._handle_create(
        events.PostMessage(
            author=BOB,
            object_id=f"{BOB}/1",
            attributed_to=BOB,
            recipients=[actor.actor_uri],
            text=text,
            attachments=[file],
            published="",
            reply_to="",
            forwarded_from="",
        ),
        base_url,
    )


async def test_it_arrives_as_a_sticker(here, bob):
    assert (await _arrives(here))["action"] == "dm_delivered"
    [message] = _read(here, here.member, BOB)
    [sticker] = message["attachments"]
    assert (sticker["type"], sticker["server"]) == ("sticker", THERE)
    assert sticker["url"].startswith("/api/v1/remote-file?")


@pytest.mark.parametrize("sticker_of", [THERE, "not a host"])
async def test_one_not_taken_here_is_left_out(here, bob, sticker_of):
    api_initializer.database_handler.upsert_peer(THERE, "blocked")
    assert (await _arrives(here, sticker_of=sticker_of))[
        "action"
    ] == "sticker_not_taken"
    assert _read(here, here.member, BOB) == []
    assert (await _arrives(here, "look", sticker_of))["action"] == "dm_delivered"
    [message] = _read(here, here.member, BOB)
    assert (message["message"], message["attachments"]) == ("look", [])


def test_only_a_server_we_federate_with_is_told(here, monkeypatch):
    ask = {"servers": f"{THERE},{THEIRS}"}
    assert here.client.get("/ap/stickers", params=ask).status_code == 404

    async def signed(**_):
        return None

    monkeypatch.setattr(
        api_initializer.activitypub_manager, "verify_peer_signature", signed
    )
    api_initializer.database_handler.upsert_peer(THERE, "blocked")
    answer = here.client.get("/ap/stickers", params=ask).json()
    assert answer == {"servers": {THERE: False, THEIRS: True}}
