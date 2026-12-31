"""Which size limit an upload gets, and what happens to limits saved by an earlier release."""

import importlib
import io

import pytest
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from fastapi import HTTPException, UploadFile

from pufferblow.core.bootstrap import api_initializer
from pufferblow.tests.storage.test_media_metadata import video

MB = 1024 * 1024


async def upload(user_id: str, name: str, content: bytes):
    return await api_initializer.storage_manager.upload_file(
        UploadFile(io.BytesIO(content), filename=name),
        user_id=user_id,
        reference_type="message_attachment",
    )


class UnknowingMagic:
    """The Windows libmagic, faced with an MP4 of a brand it does not know."""

    def from_buffer(self, content: bytes) -> str:
        return "application/octet-stream"


async def test_a_video_libmagic_does_not_know_is_still_a_video(
    account, monkeypatch, tmp_path
):
    monkeypatch.setattr(
        api_initializer.storage_manager, "mime_detector", UnknowingMagic()
    )
    content = video(tmp_path, "mp4").replace(b"ftypisom", b"ftypiso5")
    # Padded past the limits for documents and other files, with a box players skip.
    padding = 51 * MB
    content += padding.to_bytes(4, "big") + b"free" + bytes(padding - 8)

    _, _, _, mime_type, _ = await upload(account.user_id, "clip.mp4", content)

    assert mime_type == "video/mp4"


async def test_other_files_use_the_document_limit(account):
    junk = b"\x80\x81\x82\xff\xfe"

    await upload(account.user_id, "data.bin", junk + bytes(11 * MB))
    with pytest.raises(HTTPException) as refused:
        await upload(account.user_id, "more.bin", junk + bytes(50 * MB))

    assert "50MB" in refused.value.detail


def test_old_default_limits_are_raised_and_chosen_ones_kept(blank_engine):
    revision = importlib.import_module(
        "pufferblow.database.migrations.versions.0028_raise_old_upload_limits"
    )
    columns = "max_image_size, max_video_size, max_gif_size, max_sticker_size"

    with blank_engine.begin() as connection:
        connection.execute(
            sa.text(
                "CREATE TABLE server_settings (max_image_size INT, max_video_size INT, "
                "max_gif_size INT, max_sticker_size INT)"
            )
        )
        connection.execute(
            sa.text("INSERT INTO server_settings VALUES (15, 50, 10, 7)")
        )
        with Operations.context(MigrationContext.configure(connection)):
            revision.upgrade()
        limits = connection.execute(
            sa.text(f"SELECT {columns} FROM server_settings")
        ).one()

    assert tuple(limits) == (15, 150, 30, 7)
