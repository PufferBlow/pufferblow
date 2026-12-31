"""A follow each way is its own row.

Revision ID: 0020
Revises: 0019
Create Date: 2026-12-31

``follow_approval`` is a new table, which ``create_all`` makes.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0020"
down_revision: str | None = "0019"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "activitypub_follows"


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if _TABLE not in inspector.get_table_names():
        return
    names = {item["name"] for item in inspector.get_unique_constraints(_TABLE)}
    if "uq_ap_follow_pair" not in names:
        return
    with op.batch_alter_table(_TABLE) as batch:
        batch.drop_constraint("uq_ap_follow_pair", type_="unique")
        batch.create_unique_constraint(
            "uq_ap_follow_direction",
            ["local_actor_uri", "remote_actor_uri", "direction"],
        )


def downgrade() -> None:
    """Rows for both directions may exist by now, which the old rule would refuse."""
