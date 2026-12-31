"""Databases for the tests: one new PostgreSQL database for each, dropped afterwards.

The server is named by ``PUFFERBLOW_TEST_DATABASE_URI``. Its user has to be allowed to create databases.
"""

from __future__ import annotations

import os
import uuid

import sqlalchemy as sa

SERVER_URI = os.environ.get(
    "PUFFERBLOW_TEST_DATABASE_URI",
    "postgresql://postgres:postgres@127.0.0.1:5432/postgres",
)

_created: list[str] = []


def _admin(statement: str) -> None:
    """Run ``statement`` outside a transaction, as creating and dropping a database require."""
    engine = sa.create_engine(
        SERVER_URI, isolation_level="AUTOCOMMIT", poolclass=sa.pool.NullPool
    )
    try:
        with engine.connect() as connection:
            connection.execute(sa.text(statement))
    finally:
        engine.dispose()


def create_database(template: str | None = None, *, keep: bool = False) -> str:
    """Make a database and return its URI.

    Args:
        template (str, optional): URI of a database to copy, which is much quicker than building the tables again.
        keep (bool, optional): Leave it alone in :func:`drop_databases`; :func:`drop_database` removes it.

    Returns:
        str: The URI of the new database.
    """
    name = f"pbtest_{uuid.uuid4().hex}"
    source = f' TEMPLATE "{sa.make_url(template).database}"' if template else ""
    _admin(f'CREATE DATABASE "{name}"{source}')
    if not keep:
        _created.append(name)
    return (
        sa.make_url(SERVER_URI)
        .set(database=name)
        .render_as_string(hide_password=False)
    )


def drop_database(name_or_uri: str) -> None:
    """Drop one database, closing any connection still open to it."""
    name = sa.make_url(name_or_uri).database if "://" in name_or_uri else name_or_uri
    _admin(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


def drop_databases() -> None:
    """Drop every database :func:`create_database` made and did not keep."""
    while _created:
        drop_database(_created.pop())
