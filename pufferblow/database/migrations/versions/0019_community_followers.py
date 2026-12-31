"""The community other software can follow: a new membership value, ``federated``.

Revision ID: 0019
Revises: 0018
Create Date: 2026-12-31

``community_settings`` and ``community_followers`` are new tables, which ``create_all`` makes. The database only
accepts the membership values it was told about, so on PostgreSQL that rule is replaced.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

from pufferblow.database.schema import db_rules

revision: str = "0019"
down_revision: str | None = "0018"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    op.execute(
        "ALTER TABLE users DROP CONSTRAINT IF EXISTS pufferblow_users_membership_status_check"
    )
    db_rules.apply(bind)


def downgrade() -> None:
    """Nothing to undo: the wider rule does no harm to older code."""
