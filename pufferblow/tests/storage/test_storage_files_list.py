"""``POST /api/v1/storage/files``: each file with who uploaded it and where."""

from pufferblow.tests.storage.test_storage_library import (  # noqa: F401  (fixtures)
    API,
    channel,
    owner,
    post,
    root,
    store,
)


def test_files_are_listed_with_their_provenance(client, owner, store, root):
    general = channel("general")
    plan = store("plan.png")
    message_id = post(owner, plan, general)
    # A reference names the message an attachment is in.
    attached = store("attached.png", reference=None)
    from pufferblow.core.bootstrap import api_initializer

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
