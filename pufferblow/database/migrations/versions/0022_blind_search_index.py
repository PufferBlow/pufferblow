"""The search index holds keyed hashes, not words.

Revision ID: 0022
Revises: 0021
Create Date: 2026-12-31
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

from pufferblow.database.schema import search_index

revision: str = "0022"
down_revision: str | None = "0021"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    search_index.build(op.get_bind(), everything=True)


def downgrade() -> None:
    """The words are still in the encrypted messages; nothing to put back."""
