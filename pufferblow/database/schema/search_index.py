"""Build the message search index from the encrypted messages."""

from __future__ import annotations

import base64
import json

import sqlalchemy as sa
from loguru import logger

from pufferblow.core.security import search_index
from pufferblow.core.security.encrypt import Encrypt

#: The ``instance_runtime_config`` row that says which key the index was built with.
FINGERPRINT = "SEARCH_KEY_FINGERPRINT"
SET_TOKENS = sa.text(
    "UPDATE messages SET search_tokens = array_to_tsvector(CAST(:tokens AS text[])) WHERE message_id = :id"
)


def built_with_current_key(bind) -> bool:
    """Whether the index was built with the key in use now.

    Args:
        bind: An open SQLAlchemy connection.

    Returns:
        bool: False if it was built with another key, or before there were keys.
    """
    stored = bind.execute(
        sa.text(
            "SELECT config_value FROM instance_runtime_config WHERE config_key = :key"
        ),
        {"key": FINGERPRINT},
    ).scalar()
    return stored == json.dumps(search_index.fingerprint())


def _remember_key(bind) -> None:
    bind.execute(
        sa.text("DELETE FROM instance_runtime_config WHERE config_key = :key"),
        {"key": FINGERPRINT},
    )
    bind.execute(
        sa.text(
            "INSERT INTO instance_runtime_config (config_key, config_value, is_secret, created_at, updated_at)"
            " VALUES (:key, :value, false, now(), now())"
        ),
        {"key": FINGERPRINT, "value": json.dumps(search_index.fingerprint())},
    )


def build(bind, *, everything: bool, batch: int = 500) -> tuple[int, int]:
    """Index messages. With ``everything``, what is there is thrown away first.

    A message that cannot be decrypted is left without tokens, so search does not find it.

    Args:
        bind: An open SQLAlchemy connection.
        everything (bool): Index every message again, not only those that have no tokens.
        batch (int, optional): How many messages are read at a time.

    Returns:
        tuple[int, int]: How many messages were indexed, and how many could not be read.
    """
    # Imported here: the services sit above the database layer.
    from pufferblow.services.messages.messages_manager import build_search_index_text

    if everything:
        bind.execute(sa.text("UPDATE messages SET search_tokens = NULL"))
    done = failed = 0
    after = ""
    while True:
        rows = bind.execute(
            sa.text(
                "SELECT m.message_id, m.hashed_message, m.attachments, k.key_value, k.iv FROM messages m "
                "LEFT JOIN keys k ON k.message_id = m.message_id AND k.associated_to = 'message' "
                "WHERE m.search_tokens IS NULL AND m.message_id > :after ORDER BY m.message_id LIMIT :batch"
            ),
            {"after": after, "batch": batch},
        ).fetchall()
        if not rows:
            break
        for message_id, stored, attachments, key, iv in rows:
            after = message_id
            try:
                text = Encrypt().decrypt(base64.b64decode(stored), key, iv)
            except (ValueError, TypeError):
                failed += 1
                continue
            bind.execute(
                SET_TOKENS,
                {
                    "id": message_id,
                    "tokens": search_index.tokens(
                        build_search_index_text(text, attachments)
                    ),
                },
            )
            done += 1
    _remember_key(bind)
    if failed:
        logger.warning(
            "{count} message(s) could not be read and are not searchable", count=failed
        )
    return done, failed
