"""The control panel's overview: what is counted, by whose days, and what a reader may not see in it."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import update

from pufferblow.core.bootstrap import api_initializer
from pufferblow.database.tables.bots import Bots
from pufferblow.database.tables.channels import Channels
from pufferblow.database.tables.messages import Messages
from pufferblow.database.tables.server_access import ServerJoinRequests
from pufferblow.database.tables.users import Users
from pufferblow.database.tables.voice_sessions import (
    VoiceSession,
    VoiceSessionParticipant,
)
from pufferblow.services.audit.recorder import record

NOW = datetime.now(UTC)


def _add(*rows) -> None:
    with api_initializer.database_handler.database_session() as session:
        session.add_all(rows)
        session.commit()


def _person(name: str, *, owner: bool = False, days_ago: float = 200):
    user = api_initializer.user_manager.sign_up(
        username=name, password="a-long-password", is_owner=owner
    )
    with api_initializer.database_handler.database_session() as session:
        session.execute(
            update(Users)
            .where(Users.user_id == user.user_id)
            .values(created_at=NOW - timedelta(days=days_ago))
        )
        session.commit()
    tokens = api_initializer.auth_token_manager.issue_session_tokens(
        user_id=str(user.user_id), origin_server=user.origin_server
    )
    return str(user.user_id), tokens["access_token"]


def _channel(
    name: str, *, kind: str = "text", private: bool = False, days_ago: float = 200
):
    channel_id = str(uuid.uuid4())
    _add(
        Channels(
            channel_id=channel_id,
            channel_name=name,
            channel_type=kind,
            is_private=private,
            created_at=NOW - timedelta(days=days_ago),
        )
    )
    return channel_id


def _say(person: str, channel: str | None, at: datetime = NOW, **more) -> None:
    _add(
        Messages(
            message_id=str(uuid.uuid4()),
            hashed_message="x",
            sender_id=UUID(person),
            channel_id=channel,
            sent_at=at,
            **more,
        )
    )


def _call(person: str, channel: str, at: datetime = NOW) -> None:
    session_id = str(uuid.uuid4())
    _add(
        VoiceSession(
            session_id=session_id,
            channel_id=channel,
            signaling_url="ws://x",
            created_by=person,
        ),
        VoiceSessionParticipant(session_id=session_id, user_id=person, joined_at=at),
    )


def _role(client: TestClient, owner_token: str, person: str, *privileges: str) -> None:
    role = client.post(
        "/api/v1/system/roles",
        json={
            "auth_token": owner_token,
            "role_name": "Helpers",
            "privileges_ids": list(privileges),
        },
    ).json()["role"]["role_id"]
    client.put(
        f"/api/v1/system/users/{person}/roles",
        json={"auth_token": owner_token, "roles_ids": ["user", role]},
    )


def _overview(client: TestClient, token: str, **params) -> dict:
    reply = client.get(
        "/api/v1/system/overview", params={"auth_token": token, **params}
    )
    assert reply.status_code == 200, reply.text
    return reply.json()["overview"]


@pytest.fixture
def owner(client):
    with api_initializer.database_handler.database_session() as session:
        session.query(Channels).delete()
        session.commit()
    return _person("owner", owner=True)


def test_it_counts_people_once_and_compares_with_the_period_before(client, owner):
    owner_id, token = owner
    ada, _ = _person("ada", days_ago=3)
    general, lounge = _channel("general"), _channel("lounge", kind="voice")
    _say(owner_id, general)
    _say(owner_id, general, NOW - timedelta(days=2))
    _say(ada, general)
    _call(ada, lounge)
    _say(owner_id, general, NOW - timedelta(days=9))

    found = _overview(client, token, days="7")

    assert found["totals"] == {"people": 2, "messages": 3, "joined": 1}
    assert found["before"] == {"people": 1, "messages": 1, "joined": 0}
    assert found["members"] == 2
    assert len(found["series"]) == 7
    assert sum(day["messages"] for day in found["series"]) == 3
    assert sum(day["joined"] for day in found["series"]) == 1
    assert [
        (c["channel_name"], c["people"], c["messages"]) for c in found["busiest"]
    ] == [
        ("general", 2, 3),
        ("lounge", 1, 0),
    ]


def test_direct_messages_and_bots_are_not_counted(client, owner):
    owner_id, token = owner
    general = _channel("general")
    _add(
        Bots(
            bot_id="bot-1",
            owner_user_id=owner_id,
            name="helper",
            token_prefix="x",
            token_hash="x",
        )
    )
    _say(owner_id, general, sender_bot_id="bot-1")
    _say(owner_id, None, conversation_id="dm")

    found = _overview(client, token)

    assert found["totals"] == {"people": 0, "messages": 0, "joined": 0}
    assert found["busiest"] == []
    assert found["quiet"]["count"] == 1


def test_days_begin_at_midnight_where_the_reader_is(client, owner):
    owner_id, token = owner
    general = _channel("general")
    yesterday = (NOW - timedelta(days=2)).date()
    _say(
        owner_id,
        general,
        datetime(yesterday.year, yesterday.month, yesterday.day, 23, 30, tzinfo=UTC),
    )

    def busy_days(tz: str) -> list[str]:
        series = _overview(client, token, days="7", tz=tz)["series"]
        return [day["day"] for day in series if day["messages"]]

    assert busy_days("UTC") == [yesterday.isoformat()]
    assert busy_days("Asia/Tokyo") == [(yesterday + timedelta(days=1)).isoformat()]
    assert busy_days("Not/AZone") == [yesterday.isoformat()]


def test_a_young_server_is_not_compared_with_before_it_began(client):
    _, token = _person("owner", owner=True, days_ago=10)
    assert _overview(client, token, days="30")["before"] is None


def test_a_channel_is_quiet_only_once_it_had_the_time(client, owner):
    _, token = owner
    _channel("old"), _channel("new", days_ago=1)
    found = _overview(client, token, days="7")
    assert found["quiet"]["count"] == 1
    assert found["quiet"]["channels"][0]["channel_name"] == "old"


def test_the_newest_members_and_whether_they_took_part(client, owner):
    owner_id, token = owner
    ada, _ = _person("ada", days_ago=2)
    _person("bob", days_ago=1)
    gone, _ = _person("gone", days_ago=0)
    api_initializer.database_handler.set_ban(gone, by=owner_id, reason=None)
    _say(ada, _channel("general"))

    found = _overview(client, token)

    assert [(p["username"], p["took_part"]) for p in found["newest"]] == [
        ("bob", False),
        ("ada", True),
        ("owner", False),
    ]
    assert found["totals"]["joined"] == 2


def test_what_waits_is_counted_until_it_is_dealt_with(client, owner):
    owner_id, token = owner
    asked = NOW - timedelta(days=2)
    _add(
        ServerJoinRequests(
            request_id="r1", kind="local", handle="eve", created_at=asked
        ),
        ServerJoinRequests(
            request_id="r2", kind="local", handle="sam", status="approved"
        ),
    )
    database = api_initializer.database_handler
    for _ in range(2):
        record(database, "user_report_submitted", owner_id, "Reported someone")
    first = database.list_activity_audit_entries(
        activity_types=["user_report_submitted"]
    )[0]
    record(
        database,
        "report_resolved",
        owner_id,
        "Resolved",
        original_report_id=first.activity_id,
    )

    waiting = _overview(client, token)["waiting"]

    assert waiting["join_requests"]["count"] == 1
    assert datetime.fromisoformat(waiting["join_requests"]["oldest_at"]) == asked
    assert waiting["reports"]["count"] == 1


def test_a_reader_sees_only_what_their_role_opens(client, owner):
    owner_id, token = owner
    reader, reader_token = _person("reader")
    _say(owner_id, _channel("general"))
    _say(owner_id, _channel("staff", private=True))
    url = "/api/v1/system/overview"
    assert client.get(url, params={"auth_token": reader_token}).status_code == 403

    _role(client, token, reader, "view_server_stats")
    found = _overview(client, reader_token)

    assert [c["channel_name"] for c in found["busiest"]] == ["general"]
    assert found["totals"]["messages"] == 1
    assert found["waiting"] == {"join_requests": None, "reports": None}
    assert _overview(client, token)["totals"]["messages"] == 2


def test_other_lengths_are_refused(client, owner):
    _, token = owner
    reply = client.get(
        "/api/v1/system/overview", params={"auth_token": token, "days": "9999"}
    )
    assert reply.status_code in (400, 422)
