"""Encrypt stored ActivityPub payloads.

Revision ID: 0016
Revises: 0015
Create Date: 2026-12-30

Rows written before this are encrypted in place (see ``database/schema/payload_encryption.py``).
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

from pufferblow.database.schema import payload_encryption

revision: str = "0016"
down_revision: str | None = "0015"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    payload_encryption.apply(op.get_bind())


def downgrade() -> None:
    # Reading accepts both forms, so nothing has to be undone.
    pass
