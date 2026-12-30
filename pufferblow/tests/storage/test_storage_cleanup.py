"""The owner-run orphan sweep: what it deletes, and what it must leave alone."""

from __future__ import annotations

import os
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from pufferblow.api.database.tables.file_objects import FileObjects
from pufferblow.api.database.tables.users import Users
from pufferblow.api.routes import storage as storage_routes
from pufferblow.api.storage.storage_manager import StorageManager
from pufferblow.core.bootstrap import api_initializer

URL = "/api/v1/storage/cleanup-orphaned"


@pytest.fixture
def root(client, tmp_path: Path, monkeypatch) -> Path:
    """Point storage at a temporary local folder."""
    handler = api_initializer.database_handler
    manager = StorageManager(
        {"provider": "local", "storage_path": str(tmp_path), "base_url": "/storage"},
        handler,
    )
    monkeypatch.setattr(api_initializer, "storage_manager", manager)
    monkeypatch.setattr(api_initializer.config, "STORAGE_PATH", str(tmp_path))
    monkeypatch.setattr(api_initializer.config, "STORAGE_BASE_URL", "/storage")
    monkeypatch.setattr(storage_routes, "require_privilege", lambda *_: None)
    return tmp_path


def put(root: Path, relative: str, *, age_hours: float = 48) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(relative.encode())
    when = time.time() - age_hours * 3600
    os.utime(path, (when, when))
    return path


def register(relative: str, *, referenced: bool, lqip: str | None = None) -> str:
    handler = api_initializer.database_handler
    file_hash = uuid.uuid4().hex * 2
    handler.create_file_object(
        file_hash=file_hash,
        ref_count=1 if referenced else 0,
        file_path=relative,
        filename=Path(relative).name,
        file_size=1,
        mime_type="text/plain",
        verification_status="verified",
    )
    if lqip:
        handler.set_file_object_lqip_path(file_hash=file_hash, lqip_path=lqip)
    if referenced:
        handler.create_file_reference(
            reference_id=uuid.uuid4().hex,
            file_hash=file_hash,
            reference_type="attachment",
            reference_entity_id="someone",
        )
    return file_hash


def sweep(client: TestClient, subdirectory: str = ""):
    return client.post(URL, json={"auth_token": "t", "subdirectory": subdirectory})


def is_registered(file_hash: str) -> bool:
    with api_initializer.database_handler.database_session() as session:
        return session.get(FileObjects, file_hash) is not None


def test_only_old_unreferenced_files_are_deleted(client, root):
    kept = put(root, "files/used.txt")
    register("files/used.txt", referenced=True)
    stray = put(root, "files/stray.txt")
    fresh = put(root, "files/just-uploaded.txt", age_hours=1)

    response = sweep(client)

    assert response.status_code == 200 and response.json()["deleted_count"] == 1
    assert kept.exists() and fresh.exists() and not stray.exists()


@pytest.mark.parametrize("subdirectory", ["", "lqip"])
def test_previews_are_never_swept_on_their_own(client, root, subdirectory):
    put(root, "files/used.txt")
    register("files/used.txt", referenced=True, lqip="lqip/used.webp")
    preview = put(root, "lqip/used.webp")

    assert sweep(client, subdirectory).json()["deleted_count"] == 0
    assert preview.exists()


def test_an_unreferenced_file_goes_with_its_preview_and_record(client, root):
    original = put(root, "files/dropped.txt")
    preview = put(root, "lqip/dropped.webp")
    file_hash = register(
        "files/dropped.txt", referenced=False, lqip="lqip/dropped.webp"
    )

    assert sweep(client).json()["deleted_count"] == 1
    assert not original.exists() and not preview.exists()
    assert not is_registered(file_hash)


def test_a_file_in_use_as_an_avatar_is_kept(client, root, monkeypatch):
    avatar = put(root, "avatars/me.png")
    file_hash = register("avatars/me.png", referenced=False)
    server = api_initializer.database_handler.get_server()
    server.avatar_url = f"/storage/{file_hash}"
    monkeypatch.setattr(api_initializer.database_handler, "get_server", lambda: server)

    assert sweep(client).json()["deleted_count"] == 0
    assert avatar.exists() and is_registered(file_hash)


@pytest.mark.parametrize("column", ["avatar_url", "banner_url"])
def test_a_users_avatar_or_banner_cannot_be_swept_or_deleted(client, root, column):
    path = put(root, "avatars/mine.png")
    file_hash = register("avatars/mine.png", referenced=False)
    now = datetime.now(UTC)
    with api_initializer.database_handler.database_session() as session:
        session.add(
            Users(
                user_id=uuid.uuid4(),
                username="owner-of-picture",
                password="x",
                auth_token="tok",
                status="offline",
                created_at=now,
                updated_at=now,
                last_seen=now,
                **{column: f"/storage/{file_hash}"},
            )
        )
        session.commit()

    refused = client.post(
        "/api/v1/storage/delete-file",
        json={"auth_token": "t", "file_url": f"/storage/{file_hash}"},
    )

    assert sweep(client).json()["deleted_count"] == 0
    assert refused.status_code == 403
    assert path.exists() and is_registered(file_hash)


def test_nothing_is_deleted_when_the_file_index_cannot_be_read(
    client, root, monkeypatch
):
    stray = put(root, "files/stray.txt")

    def broken(*_):
        raise RuntimeError("db down")

    monkeypatch.setattr(storage_routes, "select", broken)

    assert sweep(client).status_code == 503
    assert stray.exists()


def test_a_failed_in_use_check_deletes_nothing(client, root, monkeypatch):
    path = put(root, "files/maybe-avatar.txt")
    register("files/maybe-avatar.txt", referenced=False)

    def broken():
        raise RuntimeError("db down")

    monkeypatch.setattr(api_initializer.database_handler, "get_server", broken)

    with pytest.raises(RuntimeError):
        sweep(client)
    assert path.exists()
