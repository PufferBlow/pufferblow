"""What the database keeps encrypted: new values, altered ones, and those written before GCM."""

from __future__ import annotations

import base64

import pytest

from pufferblow.core.security.encrypt import Encrypt

# Written by the AES-CBC code this replaced.
OLD_CIPHERTEXT = "m1z45BQvv57oOSjG6287IEFSHtHiX059QbUF8H/aySIWbazlB6S/Gkyj9QKHZBTB"
OLD_KEY = "aClAzzt/ydSAR6PqZsHgezGfHURY9A6v9Fl+S+wQkNI="
OLD_IV = "82AZFpN4jUqxcTGYMpXguA=="
OLD_TEXT = "written before the change: héllo"


@pytest.mark.parametrize("text", ["", "hello", "héllo 🐡", "x" * 100_000])
def test_round_trip(text):
    ciphertext, key = Encrypt().encrypt(text)
    assert Encrypt().decrypt(ciphertext, key.key_value, key.iv) == text


def test_each_value_has_its_own_key_and_nonce():
    first, one = Encrypt().encrypt("same")
    second, two = Encrypt().encrypt("same")
    assert first != second and one.key_value != two.key_value and one.iv != two.iv


@pytest.mark.parametrize("position", [0, -1])
def test_an_altered_value_is_refused(position):
    ciphertext, key = Encrypt().encrypt("do not change me")
    altered = bytearray(ciphertext)
    altered[position] ^= 1
    with pytest.raises(ValueError):
        Encrypt().decrypt(bytes(altered), key.key_value, key.iv)


def test_another_key_is_refused():
    ciphertext, key = Encrypt().encrypt("secret")
    _, other = Encrypt().encrypt("secret")
    with pytest.raises(ValueError):
        Encrypt().decrypt(ciphertext, other.key_value, key.iv)


def test_values_written_before_are_still_read():
    ciphertext = base64.b64decode(OLD_CIPHERTEXT)
    assert Encrypt().decrypt(ciphertext, OLD_KEY, OLD_IV) == OLD_TEXT
