"""The audit log: what is written to it, how it is paged and filtered, and what a reader may not see in it."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from pufferblow.core.bootstrap import api_initializer
from pufferblow.database.tables.activity_audit import ActivityAudit
from pufferblow.services.audit.recorder import UNKNOWN, change, record

LOG = "/api/v1/system/audit-log"


def _person(username: str, *, owner: bool = False) -> tuple[str, str]:
    user = api_initializer.user_manager.sign_up(
        username=username, password="a-long-password", is_owner=owner
    )
    tokens = api_initializer.auth_token_manager.issue_session_tokens(
        user_id=str(user.user_id), origin_server=user.origin_server
    )
    return str(user.user_id), tokens["access_token"]


def _reader(client: TestClient, owner_token: str, *extra: str) -> str:
    """Someone who may read the log, and nothing else but ``extra``."""
    user_id, token = _person("reader")
    role = client.post(
        "/api/v1/system/roles",
        json={
            "auth_token": owner_token,
            "role_name": "Log readers",
            "privileges_ids": ["view_audit_logs", *extra],
        },
    ).json()["role"]["role_id"]
    client.put(
        f"/api/v1/system/users/{user_id}/roles",
        json={"auth_token": owner_token, "roles_ids": ["user", role]},
    )
    return token


def _log(client: TestClient, token: str, **params) -> dict:
    reply = client.get(LOG, params={"auth_token": token, **params})
    assert reply.status_code == 200, reply.text
    return reply.json()


def _channel(client: TestClient, token: str, name: str, private: bool = False) -> str:
    reply = client.post(
        "/api/v1/channels/create/",
        json={"auth_token": token, "channel_name": name, "is_private": private},
    )
    assert reply.status_code == 200, reply.text
    return reply.json()["channel_data"]["channel_id"]


def _write(actor: str, action: str = "channel_created", **details) -> None:
    record(api_initializer.database_handler, action, actor, action, **details)


# ── comparing ─────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("before", "after", "expected"),
    [
        ("a", "b", {"field": "f", "before": "a", "after": "b"}),
        ("a", "a", None),
        ("", None, None),
        (0, 5, {"field": "f", "before": 0, "after": 5}),
        (None, False, {"field": "f", "before": None, "after": False}),
        (["a", "b"], ["b", "c"], {"field": "f", "added": ["c"], "removed": ["a"]}),
        (["a", "b"], ["b", "a"], None),
        (UNKNOWN, "b", {"field": "f", "after": "b"}),
    ],
)
def test_a_change_says_what_was_there_before(before, after, expected):
    assert change("f", before, after) == expected


# ── paging and filters ────────────────────────────────────────────


def test_pages_join_up_without_repeats_or_gaps(client: TestClient):
    owner, token = _person("owner", owner=True)
    for n in range(7):
        _write(owner, channel_name=f"c{n}")

    seen, cursor = [], None
    while True:
        page = _log(client, token, limit=3, **({"before": cursor} if cursor else {}))
        seen += [entry["target"]["name"] for entry in page["entries"]]
        # Something new at the top must not push an entry onto the next page a second time.
        _write(owner, channel_name="late")
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert seen == [f"c{n}" for n in reversed(range(7))]


def test_sign_ins_are_only_listed_when_asked_for(client: TestClient):
    owner, token = _person("owner", owner=True)
    _write(owner, "user_signed_in")
    _write(owner, channel_name="general")

    assert [e["action"] for e in _log(client, token)["entries"]] == ["channel_created"]
    quiet = _log(client, token, group="signins")["entries"]
    assert [e["action"] for e in quiet] == ["user_signed_in"]


def test_filters_by_group_and_refuses_one_that_does_not_exist(client: TestClient):
    owner, token = _person("owner", owner=True)
    _write(owner, channel_name="general")
    _write(owner, "role_deleted", role_id="x", role_name="Helper")

    entries = _log(client, token, group="roles")["entries"]
    assert [e["action"] for e in entries] == ["role_deleted"]
    assert client.get(
        LOG, params={"auth_token": token, "group": "nope"}
    ).status_code in (400, 422)


def test_a_person_is_found_as_the_one_who_acted_and_the_one_acted_on(
    client: TestClient,
):
    owner, token = _person("owner", owner=True)
    cass, _ = _person("cass")
    other, _ = _person("other")
    _write(cass, channel_name="by-cass")
    _write(owner, "user_banned", target_user_id=cass)
    _write(owner, "user_banned", target_user_id=other)

    page = _log(client, token, person=cass)
    assert [e["action"] for e in page["entries"]] == ["user_banned", "channel_created"]
    assert page["entries"][0]["target"]["name"] == "cass"
    assert page["person"]["username"] == "cass"


def test_filters_by_time(client: TestClient):
    owner, token = _person("owner", owner=True)
    now = datetime.now(UTC)
    for days in (3, 2, 1):
        api_initializer.database_handler.create_activity_audit_entry(
            ActivityAudit(
                activity_id=str(uuid.uuid4()),
                activity_type="channel_created",
                user_id=owner,
                title="t",
                metadata_json=json.dumps({"channel_name": f"{days} ago"}),
                created_at=now - timedelta(days=days),
            )
        )
    page = _log(
        client,
        token,
        since=(now - timedelta(days=2, hours=1)).isoformat(),
        until=(now - timedelta(days=1, hours=1)).isoformat(),
    )
    assert [e["target"]["name"] for e in page["entries"]] == ["2 ago"]
    assert datetime.fromisoformat(page["entries"][0]["created_at"]).tzinfo


def test_people_to_filter_by(client: TestClient):
    owner, token = _person("owner", owner=True)
    cass, _ = _person("cass_100")
    _person("cassandra")
    _write(cass)
    _write(owner)
    _write(cass, "user_signed_in")

    def people(q: str = "") -> list[str]:
        reply = client.get(f"{LOG}/people", params={"auth_token": token, "q": q})
        return [p["username"] for p in reply.json()["people"]]

    assert people() == ["owner", "cass_100"]
    assert people("CASS") == ["cass_100", "cassandra"]
    # An underscore is a letter here, not "any letter".
    assert people("s_1") == ["cass_100"]


def test_needs_the_privilege(client: TestClient):
    _, token = _person("nobody")
    for path in (LOG, f"{LOG}/people"):
        assert client.get(path, params={"auth_token": token}).status_code == 403


# ── what is written ───────────────────────────────────────────────


def test_channels_are_followed_from_first_to_last(client: TestClient):
    _, token = _person("owner", owner=True)
    channel = _channel(client, token, "general")
    url = f"/api/v1/channels/{channel}"
    client.put(
        f"{url}/update",
        json={
            "auth_token": token,
            "channel_name": "lobby",
            "topic": "Say hello",
            "slow_mode_seconds": 30,
        },
    )
    # Sent back as it is: nothing to write down.
    client.put(f"{url}/update", json={"auth_token": token, "channel_name": "lobby"})
    client.delete(f"{url}/delete", params={"auth_token": token})

    entries = _log(client, token, group="channels")["entries"]
    assert [e["action"] for e in entries] == [
        "channel_deleted",
        "channel_updated",
        "channel_created",
    ]
    assert entries[0]["target"]["name"] == "lobby"
    assert entries[1]["changes"] == [
        {"field": "channel_name", "before": "general", "after": "lobby"},
        {"field": "topic", "before": None, "after": "Say hello"},
        {"field": "slow_mode_seconds", "before": 0, "after": 30},
    ]


def test_categories_are_written_down(client: TestClient):
    _, token = _person("owner", owner=True)
    made = client.post(
        "/api/v1/channels/categories", json={"auth_token": token, "name": "Games"}
    ).json()["category"]["category_id"]
    url = f"/api/v1/channels/categories/{made}"
    client.put(url, json={"auth_token": token, "name": "Play"})
    client.delete(url, params={"auth_token": token})

    entries = _log(client, token, group="channels")["entries"]
    assert [(e["action"], e["target"]["name"]) for e in entries] == [
        ("category_deleted", "Play"),
        ("category_updated", "Play"),
        ("category_created", "Games"),
    ]


def test_one_save_of_the_settings_is_one_entry_with_only_what_changed(
    client: TestClient,
):
    _, token = _person("owner", owner=True)
    name = client.get("/api/v1/system/server-info").json()["server_info"]["server_name"]
    client.put(
        "/api/v1/system/server-info",
        json={
            "auth_token": token,
            "server_name": name,
            "welcome_message": "Come in",
            "join_mode": "invite",
        },
    )
    entries = _log(client, token)["entries"]
    assert len(entries) == 1
    fields = {c["field"]: c for c in entries[0]["changes"]}
    assert set(fields) == {"welcome_message", "join_mode"}
    assert fields["join_mode"]["before"] == "open"
    assert fields["join_mode"]["after"] == "invite"


def test_roles_say_what_was_added_and_removed(client: TestClient):
    _, token = _person("owner", owner=True)
    cass, _ = _person("cass")
    role = client.post(
        "/api/v1/system/roles",
        json={
            "auth_token": token,
            "role_name": "Helper",
            "privileges_ids": ["mute_users"],
        },
    ).json()["role"]["role_id"]
    client.put(
        f"/api/v1/system/roles/{role}",
        json={
            "auth_token": token,
            "role_name": "Helper",
            "privileges_ids": ["kick_users"],
        },
    )
    client.put(
        f"/api/v1/system/users/{cass}/roles",
        json={"auth_token": token, "roles_ids": ["user", role]},
    )
    given, updated, _ = _log(client, token, group="roles")["entries"]
    assert given["target"]["name"] == "cass"
    assert given["changes"] == [{"field": "roles", "added": ["Helper"], "removed": []}]
    assert updated["changes"] == [
        {"field": "privileges", "added": ["kick_users"], "removed": ["mute_users"]}
    ]


def test_runtime_settings_name_what_changed_and_never_the_value(client: TestClient):
    _, token = _person("owner", owner=True)
    reply = client.put(
        "/api/v1/system/runtime-config",
        json={"auth_token": token, "settings": {"RTC_JOIN_SECRET": "hunter2-hunter2"}},
    )
    assert reply.status_code == 200, reply.text
    page = _log(client, token)
    assert page["entries"][0]["changes"] == [{"field": "RTC_JOIN_SECRET"}]
    assert "hunter2" not in json.dumps(page)


# ── what a reader may not see ─────────────────────────────────────


def test_private_channels_are_not_named_to_someone_who_cannot_see_them(
    client: TestClient,
):
    _, owner_token = _person("owner", owner=True)
    reader = _reader(client, owner_token)
    channel = _channel(client, owner_token, "secret-plans", private=True)
    client.put(
        f"/api/v1/channels/{channel}/update",
        json={"auth_token": owner_token, "topic": "The secret-plans topic"},
    )
    # Opening it up later does not name what it was while it was private.
    client.put(
        f"/api/v1/channels/{channel}/update",
        json={"auth_token": owner_token, "is_private": False},
    )

    page = _log(client, reader, group="channels")
    assert len(page["entries"]) == 3
    assert "secret-plans" not in json.dumps(page)
    old = client.post(
        "/api/v1/system/recent-activity", json={"auth_token": reader, "limit": 50}
    )
    assert len(old.json()["activities"]) >= 3
    assert "secret-plans" not in old.text
    assert "secret-plans" in json.dumps(_log(client, owner_token, group="channels"))


def test_blocked_addresses_are_only_shown_to_those_who_manage_them(client: TestClient):
    _, owner_token = _person("owner", owner=True)
    reader = _reader(client, owner_token)
    client.post(
        "/api/v1/blocked-ips/block",
        json={"auth_token": owner_token, "ip": "203.0.113.9", "reason": "spam"},
    )
    assert "203.0.113.9" in json.dumps(_log(client, owner_token, group="access"))
    page = _log(client, reader, group="access")
    assert [e["action"] for e in page["entries"]] == ["ip_blocked"]
    assert "203.0.113.9" not in json.dumps(page)


def test_entries_from_before_this_version_are_still_listed(client: TestClient):
    owner, token = _person("owner", owner=True)
    _write(owner, "join_access_changed", code_tail="AB12")
    _write(owner, "something_nobody_knows")
    entries = _log(client, token)["entries"]
    assert [(e["title"], e["group"]) for e in entries] == [
        ("something_nobody_knows", "server"),
        ("join_access_changed", "access"),
    ]
    assert entries[1]["details"] == {"code_tail": "AB12"}
