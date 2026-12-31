"""Slash commands: where a bot takes them and when it was last connected.

Revision ID: 0025
Revises: 0024
Create Date: 2026-12-31
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0025"
down_revision: str | None = "0024"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # The bot_commands table is new, so create_all has already made it.
    op.execute("ALTER TABLE bots ADD COLUMN IF NOT EXISTS seen_at TIMESTAMPTZ")
    op.execute("ALTER TABLE bots ADD COLUMN IF NOT EXISTS command_channels JSON")


def downgrade() -> None:
    op.execute("ALTER TABLE bots DROP COLUMN IF EXISTS seen_at")
    op.execute("ALTER TABLE bots DROP COLUMN IF EXISTS command_channels")
