"""A bare row in ``users``, for tests that work on the database without the rest of the app."""

from __future__ import annotations

import uuid

from pufferblow.database.tables.users import Users


def add_user(database_handler) -> uuid.UUID:
    """Add a user and return their id. Rows that refer to a person need one that exists."""
    user_id = uuid.uuid4()
    with database_handler.database_session() as session:
        session.add(
            Users(
                user_id=user_id,
                username=f"row_{user_id.hex[:12]}",
                password="",
                auth_token=user_id.hex,
                status="offline",
                origin_server="localhost",
            )
        )
        session.commit()
    return user_id
