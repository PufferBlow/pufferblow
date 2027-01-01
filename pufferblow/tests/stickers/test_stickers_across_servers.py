"""Sending a sticker from one server on another: the pass, who may use it where, and the copy that is kept.

The other server is played by a stub, except where this server is the one the sticker comes from.
"""

from __future__ import annotations

import io
import json

import httpx
import pytest
import sqlalchemy as sa
from PIL import Image

from pufferblow.core.bootstrap import api_initializer
from pufferblow.services.stickers import across_servers

THERE = "kelp.example"


def _picture(kind: str = "PNG", size: int = 32) -> bytes:
    out = io.BytesIO()
    Image.new("RGB", (size, size), "teal").save(out, format=kind)
    return out.getvalue()


def _token(name: str, *, owner: bool = False) -> str:
    user = api_initializer.user_manager.sign_up(
        username=name, password="12345678", is_owner=owner
    )
    return api_initializer.auth_token_manager.issue_session_tokens(
        user_id=str(user.user_id), origin_server=user.origin_server
    )["access_token"]


@pytest.fixture
def here(client, tmp_path):
    """This server with an owner, a member and a channel."""
    api_initializer.storage_manager.backend.storage_path = tmp_path
    owner, member = _token("maya", owner=True), _token("sam")
    made = client.post(
        "/api/v1/channels/create/",
        json={
            "auth_token": owner,
            "channel_name": "general",
            "channel_type": "text",
        },
    )
    channel = made.json()["channel_data"]["channel_id"]

    class Here:
        pass

    Here.client, Here.owner, Here.member, Here.channel = client, owner, member, channel
    return Here


@pytest.fixture
def there(monkeypatch):
    """The other server: what it says about the pass, the file it gives, and what it was asked."""

    class There:
        asked: list[str] = []
        sticker = {
            "display_name": "Big wave",
            "alias": "big_wave",
            "url": f"https://{THERE}/storage/abc",
        }
        file = _picture()

    There.asked = []

    async def public_request(_method, url, **options):
        There.asked.append(url)
        if There.sticker is None:
            raise httpx.ConnectError("down")
        body = (
            json.dumps({"sticker": There.sticker}).encode()
            if across_servers.PASS_ROUTE in url
            else There.file
        )
        if len(body) > options.get("max_bytes", 10**6):
            raise ValueError("The answer is too large.")
        return httpx.Response(200), body

    monkeypatch.setattr(across_servers, "public_request", public_request)
    return There


def _send(here, token=None, **form):
    return here.client.post(
        f"/api/v1/channels/{here.channel}/send_message",
        data={
            "auth_token": token or here.member,
            "outside_sticker_server": THERE,
            "outside_sticker_pass": "a.b",
            **form,
        },
    )


def _reason(here, token=None, server=THERE):
    answer = here.client.get(
        "/api/v1/stickers/outside",
        params={
            "auth_token": token or here.member,
            "channel_id": here.channel,
            "servers": server,
        },
    )
    assert answer.status_code == 200, answer.text
    return answer.json()["servers"][server]["reason"]


def _refused(reply, reason):
    assert reply.status_code == 403, reply.text
    assert reply.json()["error_code"] == "stickers.outside_refused"
    assert reply.json()["details"]["reason"] == reason


def _everyone_may_not():
    with api_initializer.database_handler.database_engine.begin() as connection:
        connection.execute(
            sa.text(
                "UPDATE roles SET privileges_ids = array_remove(privileges_ids, 'use_outside_stickers') WHERE role_id = 'user'"
            )
        )


# ── sending one here ──────────────────────────────────────────────


def test_the_sticker_is_copied_and_sent(here, there):
    assert _reason(here) is None
    reply = _send(here)
    assert reply.status_code in (200, 201), reply.text
    [sticker] = reply.json()["message_data"]["attachments"]
    assert sticker["type"] == "sticker"
    assert (sticker["display_name"], sticker["server"]) == ("Big wave", THERE)
    # The copy is ours: a reader never asks the other server.
    assert sticker["url"].startswith("/storage/")
    assert here.client.get(sticker["url"]).status_code == 200
    assert there.asked[0].startswith(f"https://{THERE}/api/v1/stickers/passes/a.b?")

    loaded = here.client.get(
        f"/api/v1/channels/{here.channel}/load_messages",
        params={"auth_token": here.member},
    ).json()["messages"]
    assert loaded[0]["attachments"][0]["server"] == THERE


def test_sending_it_again_with_the_same_nonce_sends_it_once(here, there):
    first, again = _send(here, nonce="n1"), _send(here, nonce="n1")
    assert again.json()["duplicate"] is True
    assert again.json()["message_id"] == first.json()["message_id"]
    assert len(there.asked) == 2


def test_a_channel_can_keep_them_out(here, there):
    changed = here.client.put(
        f"/api/v1/channels/{here.channel}/update",
        json={"auth_token": here.owner, "outside_stickers": False},
    )
    assert changed.json()["channel_data"]["outside_stickers"] is False
    assert _reason(here) == "channel"
    _refused(_send(here), "channel")
    assert there.asked == []


def test_a_role_can_be_kept_from_them(here, there):
    _everyone_may_not()
    assert _reason(here) == "role"
    _refused(_send(here), "role")
    assert _reason(here, here.owner) is None


@pytest.mark.parametrize("status", ["blocked", "limited"])
def test_federation_rules_hold(here, there, status):
    api_initializer.database_handler.upsert_peer(THERE, status)
    assert _reason(here) == "server"
    _refused(_send(here), "server")


@pytest.mark.parametrize("mode", ["closed", "allowlist"])
def test_a_server_that_does_not_federate_takes_none(here, there, mode):
    api_initializer.database_handler.set_federation_mode(mode)
    assert _reason(here) == "server"
    # Asking leaves no trace: only a sticker that arrived makes its server a peer.
    assert api_initializer.database_handler.get_peer(THERE) is None


def test_forwarding_does_not_get_around_the_channel(here, there):
    message = _send(here).json()["message_id"]
    here.client.put(
        f"/api/v1/channels/{here.channel}/update",
        json={"auth_token": here.owner, "outside_stickers": False},
    )
    reply = here.client.post(
        f"/api/v1/messages/{message}/forward",
        json={"auth_token": here.member, "channel_id": here.channel},
    )
    _refused(reply, "channel")


def test_what_the_other_server_sends_is_checked(here, there):
    there.file = b"<html>not a picture</html>"
    assert _send(here).json()["error_code"] == "stickers.unsupported_type"
    there.file = _picture("WEBP")  # a type this server has not turned on
    assert "WEBP" in _send(here).text
    there.file = b"\x89PNG\r\n\x1a\n" + b"0" * across_servers.MAX_STICKER_BYTES
    assert _send(here).json()["error_code"] == "stickers.outside_unreachable"
    there.sticker = None
    assert _send(here).status_code == 502


# ── a sticker of ours going elsewhere ─────────────────────────────


@pytest.fixture
def ours(here):
    made = here.client.post(
        "/api/v1/stickers",
        params={"auth_token": here.owner},
        data={"display_name": "Hello", "alias": "hello"},
        files={"file": ("hello.png", _picture(), "image/png")},
    )
    return made.json()["sticker"]["sticker_id"]


def _ask_pass(here, sticker_id, token=None, server=THERE):
    return here.client.post(
        f"/api/v1/stickers/{sticker_id}/pass",
        params={"auth_token": token or here.member},
        json={"server": server},
    )


def _redeem(here, token, server=THERE):
    return here.client.get(
        f"/api/v1/stickers/passes/{token}", params={"server": server}
    )


def test_a_member_gets_a_pass_that_works_on_one_server(here, ours):
    token = _ask_pass(here, ours).json()["pass"]
    sticker = _redeem(here, token).json()["sticker"]
    assert sticker["display_name"] == "Hello"
    assert "/storage/" in sticker["url"] and "://" in sticker["url"]
    assert _redeem(here, token, "elsewhere.example").status_code == 404
    assert _redeem(here, token[:-2] + "xx").status_code == 404


def test_a_pass_runs_out(here):
    token = across_servers.make_pass("s1", THERE, "secret", now=1000)
    assert across_servers.read_pass(token, THERE, "secret", now=1100) == "s1"
    assert across_servers.read_pass(token, THERE, "secret", now=1121) is None
    for junk in ("", "x", "é.é", ".", token.split(".")[0]):
        assert across_servers.read_pass(junk, THERE, "secret") is None


def test_no_pass_for_strangers_hidden_stickers_or_blocked_servers(here, ours):
    assert _ask_pass(here, ours, token="nope").status_code in (400, 401, 403, 404)
    api_initializer.database_handler.upsert_peer(THERE, "blocked")
    _refused(_ask_pass(here, ours), "server")
    here.client.patch(
        f"/api/v1/stickers/{ours}",
        params={"auth_token": here.owner},
        json={"is_active": False},
    )
    assert _ask_pass(here, ours, server="other.example").status_code == 404


# ── an older database ─────────────────────────────────────────────


def test_an_upgrade_gives_it_to_everyone_once(here):
    from importlib import import_module

    from alembic.migration import MigrationContext
    from alembic.operations import Operations

    revision = import_module(
        "pufferblow.database.migrations.versions.0029_outside_stickers"
    )
    with api_initializer.database_handler.database_engine.begin() as connection:
        held = sa.text(
            "SELECT count(*) FROM roles WHERE 'use_outside_stickers' = ANY(privileges_ids)"
        )
        with Operations.context(MigrationContext.configure(connection)):
            revision.downgrade()
            assert connection.execute(held).scalar() == 0
            revision.upgrade()
            assert connection.execute(held).scalar() == 3
            # A choice the owner made afterwards stays.
            connection.execute(
                sa.text("UPDATE roles SET privileges_ids = '{}' WHERE role_id = 'user'")
            )
            revision.upgrade()
            assert connection.execute(held).scalar() == 2
