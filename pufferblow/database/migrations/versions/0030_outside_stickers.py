"""Stickers from other servers: a privilege, which everyone starts with, and a switch on each channel.

Revision ID: 0030
Revises: 0029
Create Date: 2026-12-31
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0030"
down_revision: str | None = "0029"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

PRIVILEGE = "use_outside_stickers"


def upgrade() -> None:
    op.execute(
        "ALTER TABLE channels ADD COLUMN IF NOT EXISTS outside_stickers BOOLEAN NOT NULL DEFAULT true"
    )
    # This was numbered 0029 too for a few minutes on main. A database upgraded then may have taken it as its 0029, and
    # never got the real one's column.
    op.execute(
        "ALTER TABLE bots ADD COLUMN IF NOT EXISTS disabled_commands JSON NOT NULL DEFAULT '[]'"
    )
    bind = op.get_bind()
    known = {
        row[0] for row in bind.execute(sa.text("SELECT privilege_id FROM privileges"))
    }
    # A database with no privileges yet is a new one: its first start seeds the whole catalog, this one included.
    if not known or PRIVILEGE in known:
        return
    bind.execute(
        sa.text(
            "INSERT INTO privileges (privilege_id, privilege_name, category, created_at)"
            " VALUES (:id, 'Use Stickers From Other Servers', 'message_management', now())"
        ),
        {"id": PRIVILEGE},
    )
    bind.execute(
        sa.text(
            "UPDATE roles SET privileges_ids = array_append(privileges_ids, CAST(:id AS VARCHAR))"
            " WHERE role_id IN ('owner', 'moderator', 'user')"
        ),
        {"id": PRIVILEGE},
    )


def downgrade() -> None:
    op.execute("ALTER TABLE channels DROP COLUMN IF EXISTS outside_stickers")
    bind = op.get_bind()
    for statement in (
        "UPDATE roles SET privileges_ids = array_remove(privileges_ids, CAST(:id AS VARCHAR))",
        "DELETE FROM privileges WHERE privilege_id = :id",
    ):
        bind.execute(sa.text(statement), {"id": PRIVILEGE})
