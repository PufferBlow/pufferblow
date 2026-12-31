"""Upload limits: servers still on the old defaults get the current ones.

The defaults were raised for new servers only, so a server set up earlier went on refusing videos over 50 MB and
GIFs over 10 MB. A limit the owner has changed to anything else is left alone.

Revision ID: 0028
Revises: 0027
Create Date: 2026-12-31
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0028"
down_revision: str | None = "0027"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

#: (column, old default, current default), in MB
RAISED = (
    ("max_image_size", 5, 15),
    ("max_video_size", 50, 150),
    ("max_gif_size", 10, 30),
    ("max_sticker_size", 5, 15),
)


def upgrade() -> None:
    for column, old, current in RAISED:
        op.execute(
            f"UPDATE server_settings SET {column} = {current} WHERE {column} = {old}"
        )


def downgrade() -> None:
    """Nothing to undo: a raised limit cannot be told apart from one the owner chose."""
