"""The sticker catalog's management routes: who may use them, renaming, deactivating and deleting."""

from __future__ import annotations

import io
import uuid
from pathlib import Path

from fastapi.testclient import TestClient
from PIL import Image

from pufferblow.core.bootstrap import api_initializer

STICKERS = "/api/v1/stickers"


def _owner() -> str:
    user = api_initializer.user_manager.sign_up(
        username=f"owner_{uuid.uuid4().hex[:6]}", password="12345678", is_owner=True
    )
    return api_initializer.auth_token_manager.issue_session_tokens(
        user_id=str(user.user_id), origin_server=user.origin_server
    )["access_token"]


def _png(colour: str = "purple") -> bytes:
    out = io.BytesIO()
    Image.new("RGB", (32, 32), colour).save(out, format="PNG")
    return out.getvalue()


def _setup(tmp_path: Path) -> None:
    from pufferblow.api.database.tables.sticker_catalog import ServerStickers

    api_initializer.config.STORAGE_PATH = str(tmp_path)
    api_initializer.storage_manager.STORAGE_PATH = str(tmp_path)
    api_initializer.storage_manager.config["storage_path"] = str(tmp_path)
    if hasattr(api_initializer.storage_manager.backend, "storage_path"):
        api_initializer.storage_manager.backend.storage_path = tmp_path
    ServerStickers.__table__.create(
        api_initializer.database_handler.database_engine, checkfirst=True
    )


def _upload(
    client: TestClient,
    token: str,
    name: str,
    alias: str | None = None,
    colour: str = "purple",
):
    data = {"display_name": name}
    if alias:
        data["alias"] = alias
    return client.post(
        STICKERS,
        params={"auth_token": token},
        data=data,
        files={"file": (f"{name}.png", _png(colour), "image/png")},
    )


def test_listing_needs_a_valid_token(client: TestClient, tmp_path: Path):
    _setup(tmp_path)
    assert client.get(STICKERS, params={"auth_token": "nope"}).status_code in (
        400,
        401,
        403,
        404,
    )


def test_members_can_list_but_not_manage(client: TestClient, account, tmp_path: Path):
    _setup(tmp_path)
    owner = _owner()
    sticker_id = _upload(client, owner, "Hello", "hello").json()["sticker"][
        "sticker_id"
    ]

    assert (
        client.get(STICKERS, params={"auth_token": account.auth_token}).status_code
        == 200
    )
    assert (
        client.get(
            f"{STICKERS}/all", params={"auth_token": account.auth_token}
        ).status_code
        == 403
    )
    assert _upload(client, account.auth_token, "Mine").status_code == 403
    assert (
        client.patch(
            f"{STICKERS}/{sticker_id}",
            params={"auth_token": account.auth_token},
            json={"display_name": "x"},
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"{STICKERS}/{sticker_id}", params={"auth_token": account.auth_token}
        ).status_code
        == 403
    )


def test_renaming_and_realiasing(client: TestClient, tmp_path: Path):
    _setup(tmp_path)
    token = _owner()
    sticker_id = _upload(client, token, "Hello", "hello").json()["sticker"][
        "sticker_id"
    ]

    renamed = client.patch(
        f"{STICKERS}/{sticker_id}",
        params={"auth_token": token},
        json={"display_name": "Greeting", "alias": "greet"},
    )

    assert renamed.status_code == 200, renamed.text
    assert (
        renamed.json()["sticker"]["display_name"] == "Greeting"
        and renamed.json()["sticker"]["alias"] == "greet"
    )


def test_an_alias_is_unique(client: TestClient, tmp_path: Path):
    _setup(tmp_path)
    token = _owner()
    _upload(client, token, "One", "same", "red")
    second = _upload(client, token, "Two", "other", "blue").json()["sticker"][
        "sticker_id"
    ]

    clash = client.patch(
        f"{STICKERS}/{second}", params={"auth_token": token}, json={"alias": "same"}
    )

    assert clash.status_code in (400, 409), clash.text


def test_a_deactivated_sticker_leaves_the_picker_but_stays_in_the_admin_list(
    client: TestClient, tmp_path: Path
):
    _setup(tmp_path)
    token = _owner()
    sticker_id = _upload(client, token, "Hello", "hello").json()["sticker"][
        "sticker_id"
    ]

    off = client.patch(
        f"{STICKERS}/{sticker_id}",
        params={"auth_token": token},
        json={"is_active": False},
    )

    assert off.status_code == 200 and off.json()["sticker"]["is_active"] is False
    assert client.get(STICKERS, params={"auth_token": token}).json()["stickers"] == []
    assert [
        s["sticker_id"]
        for s in client.get(f"{STICKERS}/all", params={"auth_token": token}).json()[
            "stickers"
        ]
    ] == [sticker_id]


def test_deleting_removes_it_and_a_second_delete_is_a_404(
    client: TestClient, tmp_path: Path
):
    _setup(tmp_path)
    token = _owner()
    sticker_id = _upload(client, token, "Hello", "hello").json()["sticker"][
        "sticker_id"
    ]

    assert client.delete(
        f"{STICKERS}/{sticker_id}", params={"auth_token": token}
    ).json() == {"status_code": 200, "deleted": True}
    assert (
        client.get(f"{STICKERS}/all", params={"auth_token": token}).json()["stickers"]
        == []
    )
    assert (
        client.delete(
            f"{STICKERS}/{sticker_id}", params={"auth_token": token}
        ).status_code
        == 404
    )


def test_updating_an_unknown_sticker_is_a_404(client: TestClient, tmp_path: Path):
    _setup(tmp_path)
    reply = client.patch(
        f"{STICKERS}/{uuid.uuid4()}",
        params={"auth_token": _owner()},
        json={"display_name": "x"},
    )

    assert reply.status_code == 404, reply.text


def test_something_that_is_not_a_picture_is_refused(client: TestClient, tmp_path: Path):
    _setup(tmp_path)
    reply = client.post(
        STICKERS,
        params={"auth_token": _owner()},
        data={"display_name": "Bad"},
        files={"file": ("bad.png", b"not an image", "image/png")},
    )

    assert reply.status_code in (400, 415, 422), reply.text
