"""The storage screen's side of the server: what is used where, what may be cleared out, and who is told what."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import update

from pufferblow.api.routes import storage_library as routes
from pufferblow.core.bootstrap import api_initializer
from pufferblow.database.tables.channels import Channels
from pufferblow.database.tables.file_objects import FileObjects, FileReferences
from pufferblow.database.tables.messages import Messages
from pufferblow.database.tables.server import Server
from pufferblow.database.tables.users import Users
from pufferblow.storage.storage_manager import StorageManager

API = "/api/v1/storage"


@pytest.fixture
def root(client, tmp_path: Path, monkeypatch) -> Path:
    """Point storage at a temporary local folder."""
    manager = StorageManager(
        {
            "provider": "local",
            "storage_path": str(tmp_path),
            "base_url": "/storage",
            "allocated_space_gb": 10,
        },
        api_initializer.database_handler,
    )
    monkeypatch.setattr(api_initializer, "storage_manager", manager)
    monkeypatch.setattr(api_initializer.config, "STORAGE_PATH", str(tmp_path))
    monkeypatch.setattr(api_initializer.config, "STORAGE_BASE_URL", "/storage")
    monkeypatch.setattr(api_initializer.config, "STORAGE_ALLOCATED_GB", 10)
    monkeypatch.setattr(routes, "_library", None)
    return tmp_path


@pytest.fixture
def owner(client, root):
    api_initializer.user_manager.sign_up(
        username="harbourmaster", password="12345678", is_owner=True
    )
    reply = client.get(
        "/api/v1/users/signin",
        params={"username": "harbourmaster", "password": "12345678"},
    )
    assert reply.status_code == 200, reply.text
    token = reply.json()["auth_token"]
    profile = client.post("/api/v1/users/profile", json={"auth_token": token}).json()
    return SimpleNamespace(token=token, user_id=profile["user_data"]["user_id"])


@pytest.fixture
def store(root, owner):
    """Put a file on the disk and in the index, days old unless told otherwise."""

    def _store(
        name: str,
        *,
        folder: str = "images",
        mime: str = "image/png",
        size: int = 100,
        reference: str | None = "message_attachment",
        by: str | None = None,
        days: float = 5,
        preview: bool = False,
    ) -> str:
        path = f"{folder}/{uuid.uuid4()}"
        (root / folder).mkdir(exist_ok=True)
        (root / path).write_bytes(b"x" * size)
        file_hash = uuid.uuid4().hex * 2
        handler = api_initializer.database_handler
        handler.create_file_object(file_hash, 1, path, name, size, mime)
        when = datetime.now(UTC) - timedelta(days=days)
        with handler.database_session() as session:
            session.execute(
                update(FileObjects)
                .where(FileObjects.file_hash == file_hash)
                .values(created_at=when, last_referenced=when)
            )
            session.commit()
        if preview:
            (root / "lqip").mkdir(exist_ok=True)
            (root / f"lqip/{file_hash}.webp").write_bytes(b"p")
            handler.set_file_object_lqip_path(file_hash, f"lqip/{file_hash}.webp")
        if reference:
            handler.create_file_reference(
                uuid.uuid4().hex, file_hash, reference, by or str(owner.user_id)
            )
        return file_hash

    return _store


def channel(name: str, private: bool = False) -> str:
    channel_id = uuid.uuid4().hex
    with api_initializer.database_handler.database_session() as session:
        session.add(
            Channels(
                channel_id=channel_id,
                channel_name=name,
                channel_type="text",
                is_private=private,
            )
        )
        session.commit()
    return channel_id


def post(owner, file_hash: str, channel_id: str | None) -> str:
    message_id = uuid.uuid4().hex
    with api_initializer.database_handler.database_session() as session:
        session.add(
            Messages(
                message_id=message_id,
                hashed_message="x",
                sender_id=owner.user_id,
                channel_id=channel_id,
                conversation_id=None if channel_id else "dm",
                attachments=[{"url": f"/storage/{file_hash}", "filename": "f"}],
            )
        )
        session.commit()
    return message_id


def browse(client: TestClient, token: str, **query) -> dict:
    routes.get_library().forget()
    response = client.get(f"{API}/library", params={"auth_token": token, **query})
    assert response.status_code == 200, response.text
    return response.json()


def named(page: dict) -> dict[str, dict]:
    return {file["name"]: file for file in page["files"]}


def registered(file_hash: str) -> bool:
    with api_initializer.database_handler.database_session() as session:
        return session.get(FileObjects, file_hash) is not None


def helper_with(client, make_account, owner, *privileges: str):
    member = make_account("helper")
    role = client.post(
        "/api/v1/system/roles",
        json={
            "auth_token": owner.token,
            "role_name": "Storage",
            "privileges_ids": list(privileges),
        },
    )
    assert role.status_code in (200, 201), role.text
    given = client.put(
        f"/api/v1/system/users/{member.user_id}/roles",
        json={
            "auth_token": owner.token,
            "roles_ids": ["user", role.json()["role"]["role_id"]],
        },
    )
    assert given.status_code == 200, given.text
    return member


# ── where files are used ──────────────────────────────────────────


def test_a_file_says_where_it_is_used_and_who_sent_it(client, owner, store):
    general = channel("general")
    plan = store("plan.png")
    first = post(owner, plan, general)
    post(owner, plan, general)
    face = store("face.png", folder="avatars", reference="user_avatar")
    with api_initializer.database_handler.database_session() as session:
        session.execute(update(Users).values(avatar_url=f"/storage/{face}"))
        session.commit()
    store("left-behind.png")

    files = named(browse(client, owner.token))

    assert files["plan.png"]["state"] == "used" and not files["plan.png"]["locked"]
    assert files["plan.png"]["places"] == [
        {
            "place": "channel",
            "count": 2,
            "channel_id": general,
            "channel_name": "general",
            "message_id": first,
        }
    ]
    assert files["plan.png"]["uploader"]["username"] == "harbourmaster"
    assert files["face.png"]["kind"] == "profile" and files["face.png"]["locked"]
    # Still "referenced" in file_references, but nothing shows it.
    assert files["left-behind.png"]["state"] == "unused"


def test_new_and_loose_files_are_not_called_unused(client, owner, store):
    store("just-sent.png", days=0.1)
    store("bot.png", reference="storage_upload")

    files = {f["state"] for f in browse(client, owner.token)["files"]}
    assert files == {"new", "loose"}


def test_the_list_is_paged_searched_filtered_and_sorted(client, owner, store):
    for number in range(7):
        store(f"photo-{number}.png", size=100 + number, days=2 + number)
    store("song.mp3", folder="audio", mime="audio/mpeg", size=5000)
    token = owner.token

    second = browse(client, token, per_page=3, page=2)
    assert (second["total"], second["pages"], len(second["files"])) == (8, 3, 3)
    assert browse(client, token, per_page=3, page=99)["page"] == 3
    assert browse(client, token, sort="largest")["files"][0]["name"] == "song.mp3"
    assert browse(client, token, sort="oldest")["files"][0]["name"] == "photo-6.png"
    assert browse(client, token, q="PHOTO-3")["total"] == 1
    assert browse(client, token, kind="audio")["total_bytes"] == 5000
    assert browse(client, token, uploader="nobody")["total"] == 0


# ── what is kept back ─────────────────────────────────────────────


def test_a_file_only_in_a_direct_message_has_no_name_and_no_address(
    client, owner, store
):
    secret = store("birthday-surprise.png", reference="storage_upload")
    post(owner, secret, None)

    [file] = browse(client, owner.token)["files"]

    assert file["name"] is None and file["url"] is None and file["preview_url"] is None
    assert file["places"] == [{"place": "direct_message", "count": 1}]
    assert secret not in str(file)  # not in the id either
    assert browse(client, owner.token, q="birthday")["total"] == 0


def test_private_channels_stay_private_to_a_helper(client, owner, store, make_account):
    hidden = store("salaries.png")
    post(owner, hidden, channel("board", private=True))
    helper = helper_with(client, make_account, owner, "view_files")

    [seen] = browse(client, helper.auth_token)["files"]
    assert seen["name"] is None and "board" not in str(seen)
    assert seen["places"] == [{"place": "private_channel", "count": 1}]
    listed = client.post(
        f"{API}/files", json={"auth_token": helper.auth_token, "directory": "all"}
    )
    assert listed.json()["files"] == []

    [owners] = browse(client, owner.token)["files"]
    assert owners["name"] == "salaries.png"


# ── deleting ──────────────────────────────────────────────────────


def test_clearing_out_takes_only_what_nothing_uses(client, root, owner, store):
    used = store("used.png")
    post(owner, used, channel("general"))
    stale = store("stale.png", size=300, preview=True)
    fresh = store("fresh.png", days=0.1)
    loose = store("loose.png", size=50, reference="storage_upload")
    body = {"auth_token": owner.token}

    first = client.post(f"{API}/library/clear-unused", json=body).json()

    assert (first["deleted_count"], first["freed_bytes"]) == (1, 300)
    assert not registered(stale) and not (root / f"lqip/{stale}.webp").exists()
    assert registered(used) and registered(fresh) and registered(loose)

    second = client.post(
        f"{API}/library/clear-unused", json={**body, "include_loose": True}
    ).json()
    assert second["deleted_count"] == 1 and not registered(loose)


def test_a_file_sent_again_meanwhile_is_kept(client, owner, store, monkeypatch):
    stale = store("stale.png")
    library = routes.get_library()
    held = library.snapshot(fresh=True)
    # Someone uploads the same picture between the look and the delete.
    with api_initializer.database_handler.database_session() as session:
        session.execute(update(FileObjects).values(last_referenced=datetime.now(UTC)))
        session.commit()
    monkeypatch.setattr(library, "snapshot", lambda fresh=False: held)

    reply = client.post(f"{API}/library/clear-unused", json={"auth_token": owner.token})

    assert reply.json()["deleted_count"] == 0 and registered(stale)


def test_deleting_picked_files_keeps_the_ones_that_are_a_picture_of_something(
    client, root, owner, store
):
    sent = store("sent.png")
    post(owner, sent, channel("general"))
    icon = store("icon.png", folder="avatars", reference="server_avatar")
    with api_initializer.database_handler.database_session() as session:
        session.execute(update(Server).values(avatar_url=f"/storage/{icon}"))
        session.commit()
    ids = {f["name"]: f["id"] for f in browse(client, owner.token)["files"]}

    reply = client.post(
        f"{API}/library/delete",
        json={
            "auth_token": owner.token,
            "ids": [ids["sent.png"], ids["icon.png"], "made-up"],
        },
    ).json()

    assert reply["deleted"] == [ids["sent.png"]] and reply["kept"] == [ids["icon.png"]]
    assert not registered(sent) and registered(icon)
    with api_initializer.database_handler.database_session() as session:
        assert session.query(FileReferences).filter_by(file_hash=sent).count() == 0


# ── the whole and the limit ───────────────────────────────────────


def test_the_overview_adds_up(client, root, owner, store):
    store("a.png", size=1000)
    store("b.pdf", folder="documents", mime="application/pdf", size=500)
    (root / "images" / "stray").write_bytes(b"x" * 40)

    reply = client.get(f"{API}/overview", params={"auth_token": owner.token})

    space = reply.json()["storage"]
    assert space["provider"] == "local" and space["limit_bytes"] == 10 * 1024**3
    assert (space["used_bytes"], space["other_bytes"], space["files"]) == (1540, 40, 2)
    kinds = {k["kind"]: k["bytes"] for k in space["kinds"]}
    assert kinds["image"] == 1000 and kinds["file"] == 500
    assert space["unused"] == {"files": 2, "bytes": 1500}
    assert space["people"][0]["bytes"] == 1500


def test_the_limit_changes_at_once_and_cannot_go_below_what_is_stored(
    client, owner, store, monkeypatch
):
    body = {"auth_token": owner.token}
    backend = api_initializer.storage_manager.backend

    assert client.put(f"{API}/limit", json={**body, "limit_gb": 25}).status_code == 200
    assert backend.allocated_bytes == 25 * 1024**3

    space = {**backend.space(), "used_bytes": 3 * 1024**3}
    monkeypatch.setattr(backend, "space", lambda: space)
    assert client.put(f"{API}/limit", json={**body, "limit_gb": 2}).status_code == 400
    assert client.put(f"{API}/limit", json={**body, "limit_gb": 0}).status_code in (
        400,
        422,
    )
    assert backend.allocated_bytes == 25 * 1024**3


def test_each_part_needs_its_own_privilege(client, owner, make_account):
    helper = helper_with(client, make_account, owner, "view_files")
    token = {"auth_token": helper.auth_token}
    member = make_account("member").auth_token

    assert client.get(f"{API}/overview", params=token).status_code == 200
    assert (
        client.get(f"{API}/overview", params={"auth_token": member}).status_code == 403
    )
    assert (
        client.get(f"{API}/library", params={"auth_token": member}).status_code == 403
    )
    for method, path, extra in (
        ("POST", "library/delete", {"ids": ["x"]}),
        ("POST", "library/clear-unused", {}),
        ("PUT", "limit", {"limit_gb": 5}),
    ):
        reply = client.request(method, f"{API}/{path}", json={**token, **extra})
        assert reply.status_code == 403, path


def test_a_worker_notices_what_another_one_deleted(client, owner, store):
    from sqlalchemy import delete

    from pufferblow.database.tables.file_objects import FileObjects

    gone, kept = store("gone.png"), store("kept.png")
    assert {"gone.png", "kept.png"} <= set(named(browse(client, owner.token)))
    # Straight in the database, as another worker's delete looks from here.
    with api_initializer.database_handler.database_session() as session:
        session.execute(delete(FileObjects).where(FileObjects.file_hash == gone))
        session.commit()
    names = set(named(browse(client, owner.token)))
    assert "kept.png" in names and "gone.png" not in names
    assert registered(kept)


def test_the_audit_log_says_what_was_deleted_and_changed(client, owner, store):
    store("old.png")
    body = {"auth_token": owner.token}
    assert client.post(f"{API}/library/clear-unused", json=body).status_code == 200
    store("sent.png")
    ids = [named(browse(client, owner.token))["sent.png"]["id"]]
    client.post(f"{API}/library/delete", json={**body, "ids": ids})
    client.put(f"{API}/limit", json={**body, "limit_gb": 40})

    from pufferblow.database.tables.activity_audit import ActivityAudit

    with api_initializer.database_handler.database_session() as session:
        rows = {
            row.activity_type: json.loads(row.metadata_json)
            for row in session.query(ActivityAudit).all()
        }
    assert rows["storage_cleaned"]["count"] == 1
    assert rows["file_deleted"]["count"] == 1
    assert rows["storage_limit_changed"]["changes"][0]["after"] == 40


# ── the plain file list, for the SDK ──────────────────────────────


def test_files_are_listed_with_their_provenance(client, owner, store, root):
    general = channel("general")
    plan = store("plan.png")
    message_id = post(owner, plan, general)
    # A reference names the message an attachment is in.
    attached = store("attached.png", reference=None)
    api_initializer.database_handler.create_file_reference(
        "ref-attached", attached, "message_attachment", message_id
    )
    store("face.png", folder="avatars", reference="user_avatar")
    store("unused.png", reference=None)
    (root / "images" / "loose.bin").write_bytes(b"123")

    reply = client.post(
        f"{API}/files", json={"auth_token": owner.token, "directory": "all"}
    )

    assert reply.status_code == 200, reply.text
    body = reply.json()
    assert {"images", "avatars"} <= set(body["scanned_dirs"])
    files = {item["filename"]: item for item in body["files"]}

    sent = files["attached.png"]
    assert sent["reference_type"] == "message_attachment"
    assert sent["message_id"] == message_id
    assert (sent["channel_id"], sent["channel_name"]) == (general, "general")
    assert sent["uploader"] == "harbourmaster"
    assert sent["uploader_user_id"] == str(owner.user_id)
    assert sent["subdirectory"] == "images" and sent["type"] == "image/png"

    face = files["face.png"]
    assert face["reference_type"] == "user_avatar"
    assert face["uploader_username"] == "harbourmaster"
    assert face["message_id"] is None

    assert files["unused.png"]["uploader"] == "Unknown"
    assert files["unused.png"]["is_orphaned"] is False

    loose = files["loose.bin"]
    assert loose["is_orphaned"] is True and loose["size"] == 3
    assert loose["id"] == "images/loose.bin"
    assert loose["url"] == "/api/v1/storage/file/images/loose.bin"
