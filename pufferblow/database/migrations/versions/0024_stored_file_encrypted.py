"""Record whether each stored file was encrypted.

Revision ID: 0024
Revises: 0023
Create Date: 2026-12-31
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0024"
down_revision: str | None = "0023"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Left empty for files stored before this: they are told apart by their first bytes.
    op.execute("ALTER TABLE file_objects ADD COLUMN IF NOT EXISTS encrypted BOOLEAN")


def downgrade() -> None:
    op.execute("ALTER TABLE file_objects DROP COLUMN IF EXISTS encrypted")
