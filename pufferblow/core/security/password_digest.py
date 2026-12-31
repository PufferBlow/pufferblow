"""Salted, slow password digests (scrypt). Passwords are never stored in a form that can be read back.

A digest is ``scrypt$N$r$p$salt$hash``: it carries the cost it was made with, so the cost can be raised without
breaking the ones already stored. ``scrypt$salt$hash`` is the earlier form, with the cost fixed at N=2^13, p=1.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

#: One of the settings OWASP recommends for scrypt: 16 MiB, five passes, about 0.2 s.
_N, _R, _P = 2**14, 8, 5
_PREFIX = "scrypt$"
_LEGACY_COST = (2**13, 8, 1)


def _derive(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        dklen=32,
        maxmem=64 * 1024 * 1024,
    )


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def is_digest(stored: str | None) -> bool:
    """Whether ``stored`` was made by :func:`hash_password` (encrypted passwords are plain base64, with no ``$``).

    Args:
        stored (str | None): What the database holds for a password.

    Returns:
        bool: True for a digest.
    """
    return bool(stored) and stored.startswith(_PREFIX)


def hash_password(password: str) -> str:
    """The digest to store for ``password``.

    Args:
        password (str): The password.

    Returns:
        str: The digest, with its salt and cost.
    """
    salt = secrets.token_bytes(16)
    digest = _derive(password, salt, _N, _R, _P)
    return f"{_PREFIX}{_N}${_R}${_P}${_b64(salt)}${_b64(digest)}"


def verify_password(stored: str | None, given: str) -> bool:
    """Check a password in constant time.

    Args:
        stored (str | None): The digest in the database.
        given (str): The password being tried.

    Returns:
        bool: True if it is the password. Anything that is not a digest never matches.
    """
    if not is_digest(stored):
        return False
    try:
        *cost, salt_b64, digest_b64 = stored[len(_PREFIX) :].split("$")
        n, r, p = (int(part) for part in cost) if cost else _LEGACY_COST
        salt, expected = base64.b64decode(salt_b64), base64.b64decode(digest_b64)
        return hmac.compare_digest(_derive(given, salt, n, r, p), expected)
    except (ValueError, TypeError):
        return False
