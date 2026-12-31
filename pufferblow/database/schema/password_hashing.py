"""Replace stored passwords that can be decrypted with digests that cannot, and drop their keys."""

from __future__ import annotations

import base64

import sqlalchemy as sa
from loguru import logger

from pufferblow.core.security.encrypt import Encrypt
from pufferblow.core.security.password_digest import hash_password, is_digest


def apply(bind) -> None:
    """Hash every password still stored encrypted. Running it again changes nothing.

    Args:
        bind: An open SQLAlchemy connection.
    """
    tables = set(sa.inspect(bind).get_table_names())
    if not {"users", "keys"} <= tables:
        return
    if "membership_status" in {
        c["name"] for c in sa.inspect(bind).get_columns("users")
    }:
        # Accounts from other servers were given random passwords that nobody was told: blank, not hashed.
        bind.execute(
            sa.text("UPDATE users SET password = '' WHERE membership_status = 'remote'")
        )
    rows = bind.execute(
        sa.text(
            "SELECT u.user_id, u.password, k.key_value, k.iv FROM users u "
            "JOIN keys k ON k.user_id = u.user_id WHERE k.associated_to = 'password'"
        )
    ).fetchall()
    done: set = set()
    for user_id, stored, key, iv in rows:
        if user_id in done or not stored or is_digest(stored):
            continue
        try:
            password = Encrypt().decrypt(base64.b64decode(stored), key, iv)
        except ValueError:
            continue  # not this key; a person may have an old one beside the right one
        bind.execute(
            sa.text("UPDATE users SET password = :digest WHERE user_id = :user_id"),
            {"digest": hash_password(password), "user_id": user_id},
        )
        done.add(user_id)

    unread = {row[0] for row in rows if row[1] and not is_digest(row[1])} - done
    for user_id in unread:
        logger.warning(
            "Password of user {user_id} could not be read; their key is kept",
            user_id=user_id,
        )
    # A key is only dropped once nothing needs it.
    bind.execute(
        sa.text(
            "DELETE FROM keys WHERE associated_to = 'password' AND user_id IN "
            "(SELECT user_id FROM users WHERE password LIKE 'scrypt$%' OR password = '')"
        )
    )
