"""Direct messages the server cannot read: the sealed message, and the device keys it is sealed for.

Revision ID: 0031
Revises: 0030
Create Date: 2027-01-02
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0031"
down_revision: str | None = "0030"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("ALTER TABLE messages ADD COLUMN IF NOT EXISTS encrypted JSON")
    op.execute(
        "ALTER TABLE identity_keys ADD COLUMN IF NOT EXISTS encryption_key VARCHAR(512)"
    )
    op.execute(
        "ALTER TABLE identity_keys ADD COLUMN IF NOT EXISTS encryption_signature VARCHAR(128)"
    )


def downgrade() -> None:
    op.execute("ALTER TABLE identity_keys DROP COLUMN IF EXISTS encryption_signature")
    op.execute("ALTER TABLE identity_keys DROP COLUMN IF EXISTS encryption_key")
    op.execute("ALTER TABLE messages DROP COLUMN IF EXISTS encrypted")
