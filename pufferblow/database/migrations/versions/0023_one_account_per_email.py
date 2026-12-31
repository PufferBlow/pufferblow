"""An email address belongs to one account, verified or not.

Revision ID: 0023
Revises: 0022
Create Date: 2026-12-31
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0023"
down_revision: str | None = "0022"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("DROP INDEX IF EXISTS uq_account_emails_verified_address")
    # Unverified copies of an address give way: to a verified one, else all but the newest.
    op.execute(
        "DELETE FROM account_emails a USING account_emails b "
        "WHERE a.lookup = b.lookup AND a.ctid <> b.ctid AND NOT a.verified "
        "AND (b.verified OR (b.created_at, b.ctid) > (a.created_at, a.ctid))"
    )
    op.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_account_emails_address ON account_emails (lookup)"
    )


def downgrade() -> None:
    """Nothing to undo: the stricter rule does no harm to older code."""
