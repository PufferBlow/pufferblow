"""This server, and another one played by a stub, for the tests of stickers across servers."""

from __future__ import annotations

import io
import json

import httpx
import pytest
from PIL import Image

from pufferblow.core.bootstrap import api_initializer
from pufferblow.services.stickers import across_servers

THERE = "kelp.example"


def picture(kind: str = "PNG", size: int = 32) -> bytes:
    out = io.BytesIO()
    Image.new("RGB", (size, size), "teal").save(out, format=kind)
    return out.getvalue()


def token(name: str, *, owner: bool = False) -> str:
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
    owner, member = token("maya", owner=True), token("sam")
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
        file = picture()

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
