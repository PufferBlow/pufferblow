"""Direct messages as other ActivityPub software sends and reads them."""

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
from pufferblow.federation.activitypub.content import (
    html_to_text,
    note_text,
    text_to_html,
)
from pufferblow.federation.activitypub.http_signatures import key_id_for_actor, sign_get
from pufferblow.tests.media import tiny_png

BOB = "https://there.example/users/bob"
ACTIVITY_JSON = "application/activity+json"


def test_text_goes_out_as_html():
    assert text_to_html("a < b\nsee https://x.example/p?a=1&b=2.\n\nbye") == (
        "<p>a &lt; b<br>see <a href="
        '"https://x.example/p?a=1&amp;b=2">https://x.example/p?a=1&amp;b=2</a>.</p><p>bye</p>'
    )


def test_html_comes_in_as_text():
    mastodon = (
        '<p><span class="h-card"><a href="https://pb.example/u" class="u-url mention">@<span>alice</span></a></span>'
        " a &amp; b<br />next</p><p>second</p><script>steal()</script>"
    )
    assert html_to_text(mastodon) == "@alice a & b\nnext\n\nsecond"
    assert (
        html_to_text('<a href="https://evil.example">your bank</a>')
        == "your bank (https://evil.example)"
    )


def test_the_senders_own_source_wins():
    note = {
        "content": "<p>x</p>",
        "source": {"content": "**x**", "mediaType": "text/markdown"},
    }
    assert note_text(note) == "**x**"
    # an older Pufferblow server sent the text itself
    assert note_text({"content": "a <b> c", "pufferblow:kind": "dm"}) == "a <b> c"


@pytest.fixture
def sent(client):
    """Alice has sent Bob, on another server, one message with a file."""
    database = api_initializer.database_handler
    for table in (
        ActivityPubActor,
        ActivityPubFollow,
        ActivityPubInboxActivity,
        ActivityPubOutboxActivity,
        ActivityPubDelivery,
    ):
        table.__table__.create(database.database_engine, checkfirst=True)
    manager = api_initializer.activitypub_manager
    keys = {name: manager._generate_keypair() for name in ("bob", "eve")}
    for name, (public, _) in keys.items():
        uri = f"https://there.example/users/{name}"
        database.upsert_activitypub_actor(
            actor_uri=uri,
            preferred_username=name,
            inbox_uri=f"{uri}/inbox",
            outbox_uri=f"{uri}/outbox",
            shared_inbox_uri=None,
            public_key_pem=public,
            is_local=False,
        )
    user = api_initializer.user_manager.sign_up(
        username="alice", password="pw-123456789"
    )
    token = api_initializer.auth_token_manager.issue_session_tokens(
        user_id=str(user.user_id), origin_server=user.origin_server
    )["access_token"]
    upload = client.post(
        "/api/v1/storage/upload",
        params={"auth_token": token},
        data={"directory": "attachments"},
        files={"file": ("cat.png", tiny_png(), "image/png")},
    )
    assert upload.status_code == 201, upload.text
    file_url = upload.json()["url"]
    reply = client.post(
        "/api/v1/dms/send",
        json={
            "auth_token": token,
            "peer": BOB,
            "message": "hello <bob>",
            "attachments": [file_url],
        },
    )
    assert reply.status_code == 201, reply.text
    [row] = database.get_activitypub_outbox_activities(
        manager.ensure_local_actor(
            str(user.user_id), manager.canonical_base_url()
        ).actor_uri
    )
    return {
        "activity": json.loads(database.open_payload(row.payload_json)),
        "keys": keys,
        "user_id": str(user.user_id),
        "token": token,
        "message_id": reply.json()["result"]["message_id"],
        "file_url": file_url,
    }


def _fetch(client, url, sent, name):
    actor = f"https://there.example/users/{name}"
    headers = sign_get(
        url=url, private_key_pem=sent["keys"][name][1], key_id=key_id_for_actor(actor)
    )
    return client.get(url, headers=headers)


def test_a_direct_message_is_shaped_for_other_software(sent):
    note = sent["activity"]["object"]
    base = api_initializer.activitypub_manager.canonical_base_url()
    assert note["content"] == "<p>hello &lt;bob&gt;</p>"
    assert note["source"] == {"content": "hello <bob>", "mediaType": "text/markdown"}
    assert note["tag"] == [
        {"type": "Mention", "href": BOB, "name": "@bob@there.example"}
    ]
    assert note["attachment"] == [
        {
            "type": "Document",
            "mediaType": "image/png",
            "url": f"{base}{sent['file_url']}",
            "name": "cat.png",
        }
    ]


def test_only_those_it_was_sent_to_can_fetch_a_message(client, sent):
    for url in (sent["activity"]["object"]["id"], sent["activity"]["id"]):
        reply = _fetch(client, url, sent, "bob")
        assert reply.status_code == 200, reply.text
        assert reply.headers["content-type"].startswith(ACTIVITY_JSON)
        assert "hello" in reply.text
        assert client.get(url).status_code == 404
        assert _fetch(client, url, sent, "eve").status_code == 404


def test_a_deleted_message_can_no_longer_be_fetched(client, sent):
    api_initializer.messages_manager.delete_message(
        message_id=sent["message_id"], channel_id=None
    )
    for url in (sent["activity"]["object"]["id"], sent["activity"]["id"]):
        assert _fetch(client, url, sent, "bob").status_code == 404


def test_a_profile_is_readable_by_other_software(client, sent):
    reply = client.get(f"/ap/users/{sent['user_id']}")
    assert reply.headers["content-type"].startswith(ACTIVITY_JSON)
    document = reply.json()
    assert document["name"] == "alice"
    assert document["manuallyApprovesFollowers"] is False
    assert document["icon"]["url"].startswith("http")
    assert client.get("/ap/actor").headers["content-type"].startswith(ACTIVITY_JSON)
