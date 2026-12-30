"""Settings that depend on a channel's type: slow mode for text, a people limit and sound quality for voice."""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient

from pufferblow.core.bootstrap import api_initializer


def _user(name: str, *, owner: bool = False) -> tuple[str, str]:
    user = api_initializer.user_manager.sign_up(
        username=f"{name}_{uuid.uuid4().hex[:6]}", password="12345678", is_owner=owner
    )
    token = api_initializer.auth_token_manager.issue_session_tokens(
        user_id=str(user.user_id), origin_server=user.origin_server
    )["access_token"]
    return str(user.user_id), token


def _channel(client: TestClient, token: str, kind: str, **rules) -> str:
    made = client.post(
        "/api/v1/channels/create/",
        json={
            "auth_token": token,
            "channel_name": f"c_{uuid.uuid4().hex[:8]}",
            "channel_type": kind,
        },
    )
    assert made.status_code == 200, made.text
    channel_id = made.json()["channel_data"]["channel_id"]
    if rules:
        reply = _update(client, token, channel_id, **rules)
        assert reply.status_code == 200, reply.text
    return channel_id


def _update(client: TestClient, token: str, channel_id: str, **changes):
    return client.put(
        f"/api/v1/channels/{channel_id}/update", json={"auth_token": token, **changes}
    )


def _say(client: TestClient, token: str, channel_id: str, **form):
    return client.post(
        f"/api/v1/channels/{channel_id}/send_message",
        data={"auth_token": token, "message": "hi", **form},
    )


def _join(client: TestClient, token: str, channel_id: str, **body):
    return client.post(
        f"/api/v1/voice/channels/{channel_id}/sessions",
        json={"auth_token": token, **body},
    )


@pytest.fixture
def clock(monkeypatch):
    """The slow-mode clock, moved by hand."""

    class Clock:
        now = 1_000_000.0

    monkeypatch.setattr(
        "pufferblow.services.messages.service.time.time", lambda: Clock.now
    )
    return Clock


# ── which type has what ───────────────────────────────────────────


def test_a_new_channel_has_no_rules(client: TestClient):
    _, owner = _user("owner", owner=True)
    channel_id = _channel(client, owner, "mixed")
    [channel] = [
        c
        for c in client.post(
            "/api/v1/channels/list/", json={"auth_token": owner}
        ).json()["channels"]
        if c["channel_id"] == channel_id
    ]
    assert channel["slow_mode_seconds"] == 0
    assert channel["user_limit"] == 0
    assert channel["audio_quality"] is None


@pytest.mark.parametrize(
    "kind, rule, accepted",
    [
        ("text", {"slow_mode_seconds": 30}, True),
        ("text", {"user_limit": 5}, False),
        ("text", {"audio_quality": "high"}, False),
        ("voice", {"slow_mode_seconds": 30}, False),
        ("voice", {"user_limit": 5}, True),
        ("voice", {"audio_quality": "high"}, True),
        ("mixed", {"slow_mode_seconds": 30}, True),
        ("mixed", {"user_limit": 5, "audio_quality": "low"}, True),
    ],
)
def test_a_channel_only_takes_the_rules_of_its_type(
    client: TestClient, kind, rule, accepted
):
    _, owner = _user("owner", owner=True)
    channel_id = _channel(client, owner, kind)

    reply = _update(client, owner, channel_id, **rule)

    assert reply.status_code == (200 if accepted else 400), reply.text
    if accepted:
        data = reply.json()["channel_data"]
        assert {name: data[name] for name in rule} == rule


def test_a_refused_rule_changes_nothing_else(client: TestClient):
    _, owner = _user("owner", owner=True)
    channel_id = _channel(client, owner, "voice")
    before = api_initializer.channels_manager.get_channel(channel_id).channel_name

    _update(client, owner, channel_id, channel_name="renamed", slow_mode_seconds=5)

    after = api_initializer.channels_manager.get_channel(channel_id).channel_name
    assert after == before


@pytest.mark.parametrize(
    "rule",
    [{"slow_mode_seconds": 21601}, {"slow_mode_seconds": -1}, {"user_limit": 100}],
)
def test_rules_out_of_range_are_refused(client: TestClient, rule):
    _, owner = _user("owner", owner=True)
    channel_id = _channel(client, owner, "mixed")
    assert _update(client, owner, channel_id, **rule).status_code in (400, 422)


# ── slow mode ─────────────────────────────────────────────────────


def test_slow_mode_holds_a_member_back_until_the_wait_is_over(
    client: TestClient, clock
):
    _, owner = _user("owner", owner=True)
    _, member = _user("member")
    channel_id = _channel(client, owner, "text", slow_mode_seconds=30)

    assert _say(client, member, channel_id).status_code == 200
    clock.now += 10
    early = _say(client, member, channel_id)
    assert early.status_code == 429, early.text
    assert early.json()["error_code"] == "channels.slow_mode"
    assert early.json()["retry_after_seconds"] == 20

    clock.now += 20
    assert _say(client, member, channel_id).status_code == 200


def test_slow_mode_cannot_be_dodged_with_an_old_timestamp(client: TestClient, clock):
    _, owner = _user("owner", owner=True)
    _, member = _user("member")
    channel_id = _channel(client, owner, "text", slow_mode_seconds=30)

    _say(client, member, channel_id, sent_at="2020-01-01T00:00:00+00:00")

    assert _say(client, member, channel_id).status_code == 429


def test_slow_mode_is_per_person_and_per_channel(client: TestClient, clock):
    _, owner = _user("owner", owner=True)
    _, one = _user("one")
    _, two = _user("two")
    slow = _channel(client, owner, "text", slow_mode_seconds=30)
    other = _channel(client, owner, "text", slow_mode_seconds=30)

    assert _say(client, one, slow).status_code == 200
    assert _say(client, two, slow).status_code == 200
    assert _say(client, one, other).status_code == 200


def test_moderators_are_not_held_back(client: TestClient, clock):
    _, owner = _user("owner", owner=True)
    channel_id = _channel(client, owner, "text", slow_mode_seconds=30)
    assert [_say(client, owner, channel_id).status_code for _ in range(2)] == [200, 200]


def test_a_message_refused_for_another_reason_does_not_use_up_the_turn(
    client: TestClient, clock
):
    _, owner = _user("owner", owner=True)
    _, member = _user("member")
    channel_id = _channel(client, owner, "text", slow_mode_seconds=30)

    missing = _say(client, member, channel_id, reply_to_message_id="nope")
    assert missing.status_code == 404, missing.text

    assert _say(client, member, channel_id).status_code == 200


# ── people limit ──────────────────────────────────────────────────


def test_a_full_call_turns_newcomers_away_but_not_those_inside(client: TestClient):
    _, owner = _user("owner", owner=True)
    _, second = _user("second")
    _, third = _user("third")
    channel_id = _channel(client, owner, "voice", user_limit=2)

    session = _join(client, owner, channel_id).json()["session_id"]
    assert _join(client, second, channel_id).status_code == 200

    full = _join(client, third, channel_id)
    assert full.status_code == 409, full.text
    assert full.json()["error_code"] == "channels.call_full"
    # Reconnecting takes no new place.
    assert _join(client, second, channel_id).status_code == 200

    left = client.post(
        f"/api/v1/voice/sessions/{session}/leave", json={"auth_token": owner}
    )
    assert left.status_code == 200, left.text
    assert _join(client, third, channel_id).status_code == 200


# ── sound quality ─────────────────────────────────────────────────


def test_the_channels_quality_wins_over_the_callers(client: TestClient):
    _, owner = _user("owner", owner=True)
    channel_id = _channel(client, owner, "voice", audio_quality="high")
    joined = _join(client, owner, channel_id, quality_profile="low")
    assert joined.json()["quality_profile"] == "high"


def test_a_new_quality_reaches_those_who_join_a_running_call(client: TestClient):
    _, owner = _user("owner", owner=True)
    _, member = _user("member")
    channel_id = _channel(client, owner, "voice")
    assert _join(client, owner, channel_id).json()["quality_profile"] == "balanced"

    _update(client, owner, channel_id, audio_quality="low")

    assert _join(client, member, channel_id).json()["quality_profile"] == "low"


def test_an_empty_quality_goes_back_to_the_instances(client: TestClient):
    _, owner = _user("owner", owner=True)
    channel_id = _channel(client, owner, "voice", audio_quality="high")
    reply = _update(client, owner, channel_id, audio_quality="")
    assert reply.json()["channel_data"]["audio_quality"] is None


# ── upgrading ─────────────────────────────────────────────────────


def test_the_migration_adds_the_columns_to_an_older_database(tmp_path):
    import importlib.util
    from pathlib import Path

    import sqlalchemy as sa
    from alembic.operations import Operations
    from alembic.runtime.migration import MigrationContext

    import pufferblow.database.migrations as migrations

    path = Path(migrations.__path__[0]) / "versions" / "0018_channel_rules.py"
    spec = importlib.util.spec_from_file_location("m0018", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    engine = sa.create_engine(f"sqlite:///{tmp_path / 'old.db'}")
    with engine.begin() as connection:
        connection.execute(sa.text("CREATE TABLE channels (channel_id TEXT)"))
        connection.execute(sa.text("INSERT INTO channels VALUES ('c1')"))
        with Operations.context(MigrationContext.configure(connection)):
            module.upgrade()
            module.upgrade()  # safe to run twice
        row = connection.execute(sa.text("SELECT * FROM channels")).mappings().one()
    assert (row["slow_mode_seconds"], row["user_limit"], row["audio_quality"]) == (
        0,
        0,
        None,
    )
