"""Blocked instances: whose block list a block was taken from.

Revision ID: 0027
Revises: 0026
Create Date: 2026-12-31
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0027"
down_revision: str | None = "0026"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        "ALTER TABLE peer_instances ADD COLUMN IF NOT EXISTS adopted_from VARCHAR(255)"
    )


def downgrade() -> None:
    op.execute("ALTER TABLE peer_instances DROP COLUMN IF EXISTS adopted_from")
