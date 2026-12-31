"""What the message search index holds: a keyed hash of each word, never the word itself.

The key is not in the database, so the ``search_tokens`` column alone says nothing about what was written. It does
still show which messages share a word. The key comes from ``PUFFERBLOW_SEARCH_KEY``, or else from
``~/.pufferblow/search.key``, which is made on first use. Email addresses are encrypted with a key derived from it too
(``services/auth/account_email.py``), so losing it loses those. The index alone can be built again with
``pufferblow migrate --backfill-search``.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
from pathlib import Path

from pufferblow.core import constants

ENV_KEY = "PUFFERBLOW_SEARCH_KEY"
_WORD = re.compile(r"[^\W_]+")


def key_file() -> Path:
    """Where the key is kept when the environment does not give one.

    Returns:
        Path: ``search.key`` beside ``config.toml``.
    """
    return Path(constants.HOME) / ".pufferblow" / "search.key"


def secret_key() -> bytes:
    """The server's secret that is kept outside the database."""
    given = os.environ.get(ENV_KEY, "").strip()
    if given:
        return given.encode("utf-8")
    path = key_file()
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        # Written in full, then linked into place, so another worker never reads half a key.
        draft = path.with_name(f"search.key.{secrets.token_hex(4)}")
        with os.fdopen(os.open(draft, os.O_WRONLY | os.O_CREAT, 0o600), "w") as out:
            out.write(secrets.token_hex(32))
        try:
            os.link(draft, path)
        except FileExistsError:
            pass  # another worker was first
        finally:
            draft.unlink()
    return path.read_text(encoding="ascii").strip().encode("ascii")


def _hash(key: bytes, value: str) -> str:
    return hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def tokens(text: str) -> list[str]:
    """The words of ``text`` as they are indexed and searched for.

    Words are runs of letters and digits, compared without regard to case.

    Args:
        text (str): A message, or a search query.

    Returns:
        list[str]: One hash for each different word, sorted so that the order of the words is not kept.
    """
    words = set(_WORD.findall((text or "").casefold()))
    if not words:
        return []
    key = secret_key()
    return sorted(_hash(key, word) for word in words)


def fingerprint() -> str:
    """Tells one key from another without giving it away.

    Returns:
        str: A short hash made with the key.
    """
    return _hash(secret_key(), "\0fingerprint")
