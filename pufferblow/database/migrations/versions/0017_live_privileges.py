"""Take the privileges nothing checks out of the catalog.

Revision ID: 0017
Revises: 0016
Create Date: 2026-12-30

See ``database/schema/live_privileges.py``.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

from pufferblow.database.schema import live_privileges

revision: str = "0017"
down_revision: str | None = "0016"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    live_privileges.apply(op.get_bind())


def downgrade() -> None:
    # The privileges taken away had no effect, so there is nothing to give back.
    pass
