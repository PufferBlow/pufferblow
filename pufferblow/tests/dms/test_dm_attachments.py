"""A direct message carries only files its sender uploaded, within the instance's limits."""

from __future__ import annotations

import pytest

from pufferblow.core.bootstrap import api_initializer
from pufferblow.tests.media import tiny_png


def _sign_up(name: str) -> str:
    user = api_initializer.user_manager.sign_up(
        username=name, password="pw-123456789", is_owner=True
    )
    return api_initializer.auth_token_manager.issue_session_tokens(
        user_id=str(user.user_id), origin_server=user.origin_server
    )["access_token"]


@pytest.fixture
def people(client):
    """Tokens for two people on this instance."""
    return _sign_up("sender"), _sign_up("receiver")


def _upload(client, token: str, colour: str = "red") -> str:
    reply = client.post(
        "/api/v1/storage/upload",
        params={"auth_token": token},
        data={"directory": "attachments"},
        files={"file": ("cat.png", tiny_png(colour), "image/png")},
    )
    assert reply.status_code == 201, reply.text
    return reply.json()["url"]


def _send(client, token: str, attachments: list):
    return client.post(
        "/api/v1/dms/send",
        json={
            "auth_token": token,
            "peer": "receiver",
            "message": "look",
            "attachments": attachments,
        },
    )


def _received(client, token: str) -> list:
    reply = client.get(
        "/api/v1/dms/messages", params={"auth_token": token, "peer": "sender"}
    )
    return reply.json()["messages"]


def test_the_instance_describes_the_file_and_keeps_only_the_name(client, people):
    sender, receiver = people
    url = _upload(client, sender)

    reply = _send(
        client,
        sender,
        [
            {
                "url": url,
                "filename": "SPOILER_cat.png",
                "type": "call",
                "size": 1,
                "lqip_url": "https://elsewhere.example/track.png",
            }
        ],
    )

    assert reply.status_code == 201, reply.text
    [attachment] = _received(client, receiver)[0]["attachments"]
    assert attachment["url"] == url
    assert attachment["filename"] == "SPOILER_cat.png"
    assert attachment["type"] == "image/png"
    assert attachment["size"] > 1
    assert attachment["lqip_url"] == f"{url}?variant=lqip"


@pytest.mark.parametrize(
    "item",
    [
        "https://elsewhere.example/cat.png",
        "https://elsewhere.example/storage/" + "a" * 64,
        "/storage/" + "a" * 64,
        {"filename": "no address"},
        42,
    ],
)
def test_anything_but_a_stored_file_is_refused(client, people, item):
    sender, receiver = people

    assert _send(client, sender, [item]).status_code == 400
    assert _received(client, receiver) == []


def test_someone_elses_file_is_refused_until_you_upload_it_yourself(client, people):
    sender, receiver = people
    url = _upload(client, receiver)

    assert _send(client, sender, [url]).status_code == 400
    assert _upload(client, sender) == url  # the same picture, now theirs as well
    assert _send(client, sender, [url]).status_code == 201


def test_the_count_and_the_combined_size_are_limited(client, people):
    sender, _ = people
    picture = _upload(client, sender)

    assert _send(client, sender, [picture] * 10).status_code == 201
    assert "at most 10" in _send(client, sender, [picture] * 11).text

    reply = client.post(
        "/api/v1/storage/upload",
        params={"auth_token": sender},
        data={"directory": "attachments"},
        files={"file": ("notes.txt", b"words " * 100_000, "text/plain")},  # 600 KB
    )
    notes = reply.json()["url"]
    api_initializer.database_handler.update_server_settings(
        {"max_total_attachment_size": 1}
    )
    assert _send(client, sender, [notes]).status_code == 201
    assert "Combined attachment size" in _send(client, sender, [notes, notes]).text
