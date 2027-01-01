"""Bots: the slash commands the owner has switched off.

Revision ID: 0029
Revises: 0028
Create Date: 2026-12-31
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0029"
down_revision: str | None = "0028"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        "ALTER TABLE bots ADD COLUMN IF NOT EXISTS disabled_commands JSON NOT NULL DEFAULT '[]'"
    )


def downgrade() -> None:
    op.execute("ALTER TABLE bots DROP COLUMN IF EXISTS disabled_commands")
