"""AES-256-GCM for text kept in the database, marked so that rows written before it can still be told apart."""

from __future__ import annotations

import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PREFIX = "enc1:"
#: ``keys.associated_to`` of the key(s) used for stored ActivityPub activities.
KEY_PURPOSE = "activitypub_payload"


def new_key() -> str:
    return base64.b64encode(AESGCM.generate_key(bit_length=256)).decode("ascii")


def seal(key: str, text: str) -> str:
    nonce = os.urandom(12)
    sealed = AESGCM(base64.b64decode(key)).encrypt(nonce, text.encode("utf-8"), None)
    return PREFIX + base64.b64encode(nonce + sealed).decode("ascii")


def unseal(keys: list[str], text: str) -> str | None:
    """The text, with whichever key fits; unmarked text as it is; None if no key fits."""
    if not text.startswith(PREFIX):
        return text
    raw = base64.b64decode(text[len(PREFIX) :])
    for key in keys:
        try:
            plain = AESGCM(base64.b64decode(key)).decrypt(raw[:12], raw[12:], None)
        except InvalidTag:
            continue
        return plain.decode("utf-8")
    return None
