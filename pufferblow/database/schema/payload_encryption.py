"""Encrypt the ActivityPub payloads that were stored as plain text."""

from __future__ import annotations

import os
from datetime import UTC, datetime

import sqlalchemy as sa

from pufferblow.core.security import payload_cipher

TABLES = {
    "activitypub_inbox_activities": "record_id",
    "activitypub_outbox_activities": "record_id",
    "activitypub_deliveries": "delivery_id",
}


def apply(connection) -> None:
    inspector = sa.inspect(connection)
    if not inspector.has_table("keys"):
        return
    key = None
    for table, primary in TABLES.items():
        if not inspector.has_table(table):
            continue
        rows = connection.execute(
            sa.text(
                f"SELECT {primary}, payload_json FROM {table} "
                "WHERE payload_json <> '' AND payload_json NOT LIKE :sealed"
            ),
            {"sealed": payload_cipher.PREFIX + "%"},
        ).fetchall()
        if rows and key is None:
            key = _key(connection)
        for row_id, payload in rows:
            connection.execute(
                sa.text(f"UPDATE {table} SET payload_json = :p WHERE {primary} = :i"),
                {"p": payload_cipher.seal(key, payload), "i": row_id},
            )


def _key(connection) -> str:
    purpose = payload_cipher.KEY_PURPOSE
    found = connection.execute(
        sa.text("SELECT key_value FROM keys WHERE associated_to = :a"), {"a": purpose}
    ).first()
    if found:
        return found[0]
    key = payload_cipher.new_key()
    connection.execute(
        sa.text(
            "INSERT INTO keys (key_value, iv, associated_to, created_at) "
            "VALUES (:k, :v, :a, :c)"
        ),
        {"k": key, "v": os.urandom(16).hex(), "a": purpose, "c": datetime.now(UTC)},
    )
    return key
