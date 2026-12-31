"""Encryption of stored files in pieces, so that a file never has to be held in memory whole.

Layout: ``PBSE2``, a random salt, then the file in pieces of 64 KiB, each sealed with AES-256-GCM. Every file has
its own key (derived from the instance's key and the salt), a piece's nonce is its position, and the last piece is
marked as such, so pieces cannot be moved, swapped between files or cut off without the reading failing. Because
every piece has the same size, any part of a file can be read without what comes before it.

Files written by earlier releases (``PBSE1``, sealed in one go) are still read by the storage manager.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"PBSE2"
SALT_SIZE = 16
HEADER_SIZE = len(MAGIC) + SALT_SIZE
PIECE_SIZE = 64 * 1024
TAG_SIZE = 16
SEALED_SIZE = PIECE_SIZE + TAG_SIZE


def _cipher(key: bytes, salt: bytes) -> AESGCM:
    derive = HKDF(hashes.SHA256(), length=32, salt=salt, info=b"pufferblow-storage")
    return AESGCM(derive.derive(key))


def _nonce(position: int) -> bytes:
    return position.to_bytes(12, "big")


def _mark(is_last: bool) -> bytes:
    return b"last" if is_last else b"more"


def encrypt_file(key: bytes, source: Path, target: Path) -> None:
    salt = os.urandom(SALT_SIZE)
    cipher = _cipher(key, salt)
    with source.open("rb") as plain, target.open("wb") as sealed:
        sealed.write(MAGIC + salt)
        piece = plain.read(PIECE_SIZE)
        position = 0
        while True:
            following = plain.read(PIECE_SIZE)
            mark = _mark(not following)
            sealed.write(cipher.encrypt(_nonce(position), piece, mark))
            if not following:
                return
            piece, position = following, position + 1


def _piece_count(stored_size: int) -> int:
    return -(-(stored_size - HEADER_SIZE) // SEALED_SIZE)


def plain_size(stored_size: int) -> int:
    """The size of the file inside a stored object of ``stored_size`` bytes."""
    if stored_size < HEADER_SIZE + TAG_SIZE:
        raise ValueError("Corrupted encrypted file")
    return stored_size - HEADER_SIZE - _piece_count(stored_size) * TAG_SIZE


def decrypt_range(
    key: bytes, header: bytes, stored_size: int, read, start: int, end: int
) -> Iterator[bytes]:
    """The bytes ``start`` to ``end`` (not included) of the file.

    ``header`` is the first ``HEADER_SIZE`` bytes of the stored object, and ``read(start, end)`` yields any part
    of it.
    """
    if end <= start:
        return
    cipher = _cipher(key, header[len(MAGIC) :])
    last = _piece_count(stored_size) - 1
    first, final = start // PIECE_SIZE, (end - 1) // PIECE_SIZE

    def opened(position: int, sealed: bytes) -> bytes:
        plain = cipher.decrypt(_nonce(position), sealed, _mark(position == last))
        offset = position * PIECE_SIZE
        return plain[max(start - offset, 0) : end - offset]

    position, buffered = first, bytearray()
    for chunk in read(
        HEADER_SIZE + first * SEALED_SIZE,
        min(HEADER_SIZE + (final + 1) * SEALED_SIZE, stored_size),
    ):
        buffered += chunk
        while len(buffered) >= SEALED_SIZE:
            yield opened(position, bytes(buffered[:SEALED_SIZE]))
            del buffered[:SEALED_SIZE]
            position += 1
    if buffered:
        yield opened(position, bytes(buffered))
