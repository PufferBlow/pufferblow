"""Passwords are hashed, not encrypted.

Revision ID: 0021
Revises: 0020
Create Date: 2026-12-31
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

from pufferblow.database.schema import password_hashing

revision: str = "0021"
down_revision: str | None = "0020"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    password_hashing.apply(op.get_bind())


def downgrade() -> None:
    """A digest cannot be turned back into a password."""
