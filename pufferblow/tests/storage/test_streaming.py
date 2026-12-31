"""Stored files are read and written a piece at a time, encrypted or not."""

from __future__ import annotations

import io
import os

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pufferblow.core.bootstrap import api_initializer
from pufferblow.storage import encryption
from pufferblow.storage.s3_storage import S3StorageBackend

KEY = bytes(range(32))
PIECE = encryption.PIECE_SIZE


def _sealed(tmp_path, content: bytes) -> bytes:
    (tmp_path / "plain").write_bytes(content)
    encryption.encrypt_file(KEY, tmp_path / "plain", tmp_path / "sealed")
    return (tmp_path / "sealed").read_bytes()


def _opened(sealed: bytes, start: int, end: int) -> bytes:
    def read(first: int, last: int):
        for offset in range(first, last, 1000):  # pieces of any size, as storage gives
            yield sealed[offset : min(offset + 1000, last)]

    header = sealed[: encryption.HEADER_SIZE]
    return b"".join(
        encryption.decrypt_range(KEY, header, len(sealed), read, start, end)
    )


@pytest.mark.parametrize("size", [0, 1, PIECE, PIECE + 1, 3 * PIECE + 5])
def test_any_part_of_an_encrypted_file_reads_back(tmp_path, size):
    content = os.urandom(size)
    sealed = _sealed(tmp_path, content)

    assert encryption.plain_size(len(sealed)) == size
    assert _opened(sealed, 0, size) == content
    for start, end in [(0, 10), (PIECE - 3, PIECE + 3), (size - 4, size)]:
        start, end = max(start, 0), min(end, size)
        assert _opened(sealed, start, end) == content[start:end]


def test_a_shortened_or_altered_file_does_not_read(tmp_path):
    sealed = _sealed(tmp_path, os.urandom(2 * PIECE))
    cut = sealed[: encryption.HEADER_SIZE + encryption.SEALED_SIZE]  # at a boundary
    with pytest.raises(InvalidTag):
        _opened(cut, 0, PIECE)

    altered = bytearray(sealed)
    altered[encryption.HEADER_SIZE + 5] ^= 1
    with pytest.raises(InvalidTag):
        _opened(bytes(altered), 0, 10)


@pytest.fixture
def owner(client, monkeypatch):
    """An owner's token, on an instance that encrypts what it stores."""
    storage = api_initializer.storage_manager
    monkeypatch.setattr(storage, "sse_enabled", True)
    monkeypatch.setattr(storage, "sse_key", KEY)
    user = api_initializer.user_manager.sign_up(
        username="owner", password="pw-123456789", is_owner=True
    )
    return api_initializer.auth_token_manager.issue_session_tokens(
        user_id=str(user.user_id), origin_server=user.origin_server
    )["access_token"]


def _upload(client, token: str, content: bytes) -> str:
    reply = client.post(
        "/api/v1/storage/upload",
        params={"auth_token": token},
        data={"directory": "documents"},
        files={"file": ("notes.txt", io.BytesIO(content), "text/plain")},
    )
    assert reply.status_code == 201, reply.text
    return reply.json()["url"]


def _stored_file(url: str):
    record = api_initializer.database_handler.get_file_object_by_hash(
        url.rsplit("/", 1)[-1]
    )
    return api_initializer.storage_manager.backend.storage_path / record.file_path


def test_a_large_file_is_stored_sealed_and_served_whole_or_in_part(client, owner):
    content = b"0123456789" * 30_000
    url = _upload(client, owner, content)

    assert _stored_file(url).read_bytes().startswith(encryption.MAGIC)
    whole = client.get(url)
    assert whole.content == content
    assert whole.headers["content-length"] == str(len(content))
    part = client.get(url, headers={"Range": f"bytes={PIECE - 2}-{PIECE + 1}"})
    assert part.status_code == 206
    assert part.content == content[PIECE - 2 : PIECE + 2]


def test_a_file_from_an_earlier_release_still_reads(client, owner):
    content = b"sealed in one go " * 100
    url = _upload(client, owner, content)
    nonce = os.urandom(12)
    _stored_file(url).write_bytes(
        b"PBSE1" + nonce + AESGCM(KEY).encrypt(nonce, content, None)
    )

    assert client.get(url).content == content
    assert client.get(url, headers={"Range": "bytes=2-5"}).content == content[2:6]


def test_s3_is_asked_only_for_the_part_that_is_wanted():
    asked = {}

    class Body:
        def iter_chunks(self, size):
            yield b"cde"

    class Client:
        def get_object(self, **request):
            asked.update(request)
            return {"Body": Body()}

    backend = S3StorageBackend.__new__(S3StorageBackend)
    backend.bucket_name, backend.s3_client = "b", Client()

    assert b"".join(backend.iter_range("documents/a.txt", 2, 5)) == b"cde"
    assert asked["Range"] == "bytes=2-4"
    assert list(backend.iter_range("documents/a.txt", 3, 3)) == []


@pytest.mark.parametrize("on_at_upload", [True, False])
def test_a_file_reads_back_after_the_setting_is_changed(
    client, owner, monkeypatch, on_at_upload
):
    storage = api_initializer.storage_manager
    monkeypatch.setattr(storage, "sse_enabled", on_at_upload)
    content = b"0123456789" * 30_000
    url = _upload(client, owner, content)
    assert _stored_file(url).read_bytes().startswith(encryption.MAGIC) is on_at_upload

    monkeypatch.setattr(storage, "sse_enabled", not on_at_upload)

    assert client.get(url).content == content
    assert client.get(url, headers={"Range": "bytes=5-9"}).content == content[5:10]


def test_a_file_swapped_for_a_plain_one_is_refused(client, owner):
    url = _upload(client, owner, b"the real notes " * 100)
    _stored_file(url).write_bytes(b"something else entirely " * 100)

    assert client.get(url).status_code == 500


def _forget_how_it_was_stored(url: str) -> None:
    api_initializer.database_handler.set_file_object_encrypted(
        url.rsplit("/", 1)[-1], None
    )


@pytest.mark.parametrize("on_at_upload", [True, False])
def test_a_file_stored_before_this_was_recorded(
    client, owner, monkeypatch, on_at_upload
):
    storage = api_initializer.storage_manager
    monkeypatch.setattr(storage, "sse_enabled", on_at_upload)
    content = b"an old file " * 100
    url = _upload(client, owner, content)
    _forget_how_it_was_stored(url)
    monkeypatch.setattr(storage, "sse_enabled", not on_at_upload)

    assert client.get(url).content == content


def test_a_plain_file_that_only_looks_encrypted_is_served(client, owner):
    url = _upload(client, owner, b"placeholder")
    content = b"PBSE2 is the name of the format, this text explains it. " * 10
    _stored_file(url).write_bytes(content)
    _forget_how_it_was_stored(url)

    assert client.get(url).content == content


def test_without_the_key_an_encrypted_file_is_not_handed_out(
    client, owner, monkeypatch
):
    url = _upload(client, owner, b"secret notes " * 100)
    monkeypatch.setattr(api_initializer.storage_manager, "sse_key", None)

    assert client.get(url).status_code == 500
