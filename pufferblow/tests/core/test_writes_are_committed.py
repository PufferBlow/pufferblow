"""Writes that used to be lost: `database_session()` is a plain sessionmaker, so a block that
changes rows without `session.commit()` is rolled back when it closes.

Each test reads the row back in a fresh session, which is what a later request sees. Builds a
DatabaseHandler against a database of its own (see test_31 for why the TestClient fixture is
avoided).
"""

from __future__ import annotations

import datetime
import uuid

import pytest
import sqlalchemy

from pufferblow.core.config.config_model import Config
from pufferblow.core.security.encrypt import Encrypt
from pufferblow.database.database_handler import DatabaseHandler
from pufferblow.database.tables.channels import Channels
from pufferblow.database.tables.notification_preferences import (
    NotificationPreferences,
)
from pufferblow.database.tables.notifications import Notifications
from pufferblow.database.tables.users import Users
from pufferblow.tests.users_rows import add_user


@pytest.fixture
def db(database_uri):
    handler = DatabaseHandler(
        database_engine=sqlalchemy.create_engine(database_uri),
        encrypt_manager=Encrypt(),
        config=Config(),
    )
    yield handler
    handler.database_engine.dispose()


def _fresh(db, model, **where):
    with db.database_session() as session:
        return session.query(model).filter_by(**where).one_or_none()


def test_marking_a_notification_read_is_saved(db):
    user_id = str(add_user(db))
    notification_id = str(uuid.uuid4())
    db.create_notification(
        Notifications(
            notification_id=notification_id,
            user_id=user_id,
            type="mention",
            created_at=datetime.datetime.now(datetime.UTC),
        )
    )

    assert db.mark_notification_read(notification_id, user_id) is True

    assert (
        _fresh(db, Notifications, notification_id=notification_id).read_at is not None
    )
    assert db.mark_notification_read(notification_id, user_id) is False  # already read


def test_a_notification_preference_is_saved_and_updated(db):
    user_id = str(add_user(db))
    with db.database_session() as session:
        session.add(Channels(channel_id="c1", channel_name="one"))
        session.commit()

    db.upsert_notification_preference(
        user_id=user_id, channel_id="c1", muted=True, mention_only=False
    )
    stored = _fresh(db, NotificationPreferences, user_id=user_id, channel_id="c1")
    assert stored is not None and stored.muted is True

    db.upsert_notification_preference(
        user_id=user_id, channel_id="c1", muted=False, mention_only=True
    )
    stored = _fresh(db, NotificationPreferences, user_id=user_id, channel_id="c1")
    assert (stored.muted, stored.mention_only) == (False, True)


def test_the_appearance_backfill_is_saved(db):
    user_id = uuid.uuid4()
    with db.database_session() as session:
        session.add(
            Users(
                user_id=user_id,
                username="ada",
                password="x",
                about="",
                status="online",
                auth_token="t",
                auth_token_expire_time=datetime.datetime.now(datetime.UTC),
                created_at=datetime.datetime.now(datetime.UTC),
                accent_color=None,
                avatar_seed=None,
            )
        )
        session.commit()

    db._backfill_appearance_defaults()

    stored = _fresh(db, Users, user_id=user_id)
    assert stored.accent_color and stored.avatar_seed == str(user_id)


# ── channel members on PostgreSQL ────────────────────────────────


@pytest.mark.parametrize(
    "build", ["_add_channel_member_statement", "_remove_channel_member_statement"]
)
def test_channel_member_ids_are_bound_parameters_not_sql(build):
    from sqlalchemy.dialects import postgresql

    hostile = "x'); DROP TABLE users; --"
    compiled = getattr(DatabaseHandler, build)("c1", hostile).compile(
        dialect=postgresql.dialect()
    )

    assert hostile not in str(compiled)
    assert hostile in compiled.params.values()
    assert ("array_append" if "add" in build else "array_remove") in str(compiled)
