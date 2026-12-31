"""Blocked instances: why, a private note, and since when.

Revision ID: 0026
Revises: 0025
Create Date: 2026-12-31
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0026"
down_revision: str | None = "0025"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("ALTER TABLE peer_instances ADD COLUMN IF NOT EXISTS block_reasons JSON")
    op.execute(
        "ALTER TABLE peer_instances ADD COLUMN IF NOT EXISTS block_note VARCHAR(500)"
    )
    op.execute(
        "ALTER TABLE peer_instances ADD COLUMN IF NOT EXISTS blocked_at TIMESTAMPTZ"
    )


def downgrade() -> None:
    op.execute("ALTER TABLE peer_instances DROP COLUMN IF EXISTS block_reasons")
    op.execute("ALTER TABLE peer_instances DROP COLUMN IF EXISTS block_note")
    op.execute("ALTER TABLE peer_instances DROP COLUMN IF EXISTS blocked_at")
