"""Channel rules: slow mode for text, a people limit and sound quality for voice.

Revision ID: 0018
Revises: 0017
Create Date: 2026-12-30

``channel_slow_mode`` is a new table, which ``create_all`` makes; only the three columns on ``channels`` need
adding. The defaults (no wait, no limit, the instance's quality) keep existing channels as they were.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0018"
down_revision: str | None = "0017"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_COLUMNS = (
    (
        "slow_mode_seconds",
        lambda: sa.Column(
            "slow_mode_seconds", sa.Integer(), nullable=False, server_default="0"
        ),
    ),
    (
        "user_limit",
        lambda: sa.Column(
            "user_limit", sa.Integer(), nullable=False, server_default="0"
        ),
    ),
    ("audio_quality", lambda: sa.Column("audio_quality", sa.String(16), nullable=True)),
)


def _existing() -> set[str]:
    return {col["name"] for col in sa.inspect(op.get_bind()).get_columns("channels")}


def upgrade() -> None:
    existing = _existing()
    for name, build in _COLUMNS:
        if name not in existing:
            op.add_column("channels", build())


def downgrade() -> None:
    existing = _existing()
    for name, _ in reversed(_COLUMNS):
        if name in existing:
            op.drop_column("channels", name)
