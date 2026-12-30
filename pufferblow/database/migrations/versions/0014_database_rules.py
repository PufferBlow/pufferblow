"""Rules the database enforces itself, and an append-only ledger of who-may-do-what changes.

Revision ID: 0014
Revises: 0013
Create Date: 2026-11-01

Triggers and constraints (see ``database/schema/db_rules.py``): an erased account stays erased, the last owner cannot be
removed, the built-in roles cannot be deleted, a decision on a request to join is final, an invitation cannot be used
past its limit; and ``security_ledger`` (it comes from ``create_all``), which triggers append to and nothing can edit.
PostgreSQL only.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

from pufferblow.database.schema import db_rules

revision: str = "0014"
down_revision: str | None = "0013"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    db_rules.apply(op.get_bind())


def downgrade() -> None:
    # The rules only refuse changes the application never makes; leaving them is harmless.
    pass
