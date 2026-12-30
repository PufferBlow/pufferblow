"""The database side of the cross-worker realtime bus.

Revision ID: 0013
Revises: 0012
Create Date: 2026-11-01

Adds the two small tables the workers share (``realtime_meta``, ``realtime_spool``; they also come from ``create_all``)
and the triggers that notify every worker when roles, membership, settings or blocked addresses change. PostgreSQL only.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

from pufferblow.database.schema import bus_setup

revision: str = "0013"
down_revision: str | None = "0012"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bus_setup.apply(op.get_bind())


def downgrade() -> None:
    # The triggers only send notifications; leaving them is harmless.
    pass
