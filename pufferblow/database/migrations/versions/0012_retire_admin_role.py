"""Remove the Admin role: owner and moderators only.

Revision ID: 0012
Revises: 0011
Create Date: 2026-10-29

People who held ``admin`` become moderators; the role itself is deleted.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

from pufferblow.database.schema import retire_admin

revision: str = "0012"
down_revision: str | None = "0011"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    retire_admin.apply(op.get_bind())


def downgrade() -> None:
    # The role is not brought back; moderators stay moderators.
    pass
