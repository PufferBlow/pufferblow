"""The paged member list, and bans and timeouts that hold however long the audit log gets."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient

from pufferblow.core.bootstrap import api_initializer
from pufferblow.database.schema import member_restrictions
from pufferblow.database.tables.activity_audit import ActivityAudit
from pufferblow.database.tables.member_restrictions import MemberRestrictions
from pufferblow.database.tables.users import Users

ROUTE = "/api/v1/server/members"


def _db():
    return api_initializer.database_handler


def _person(name: str, role: str = "user", owner: bool = False):
    user = api_initializer.user_manager.sign_up(
        username=name, password="12345678", is_owner=owner
    )
    if not owner:
        _db().update_user_roles(str(user.user_id), [role])
    token = api_initializer.auth_token_manager.issue_session_tokens(
        user_id=str(user.user_id), origin_server=user.origin_server
    )["access_token"]
    return str(user.user_id), token


def _add(names, **values):
    """Accounts straight into the database: signing up hundreds is slow and not what is tested."""
    start = datetime(2030, 1, 1, tzinfo=UTC)
    with _db().database_session() as session:
        session.add_all(
            Users(
                username=name,
                created_at=start + timedelta(minutes=n),
                **{"roles_ids": ["user"], **values},
            )
            for n, name in enumerate(names)
        )
        session.commit()


def _get(client: TestClient, token: str, **params):
    reply = client.get(ROUTE, params={"auth_token": token, **params})
    assert reply.status_code == 200, reply.text
    return reply.json()


def _names(page):
    return [m["username"] for m in page["members"]]


@pytest.fixture
def owner(client):
    return _person("the_owner", owner=True)[1]


def test_every_member_is_on_exactly_one_page(client, owner):
    _add(f"fish{n:03}" for n in range(120))
    seen = []
    for page in (1, 2, 3):
        found = _get(client, owner, page=page)
        assert (found["page"], found["pages"], found["per_page"]) == (page, 3, 50)
        seen += _names(found)
    assert found["counts"]["active"] == 121
    assert seen == sorted(seen) and len(set(seen)) == 121


def test_a_page_past_the_end_is_the_last_one(client, owner):
    _add(f"fish{n}" for n in range(5))
    found = _get(client, owner, page=99, per_page=4)
    assert (found["page"], found["pages"], len(found["members"])) == (2, 2, 2)
    assert _get(client, owner, q="nobody")["page"] == 1


def test_limits_on_what_can_be_asked(client, owner):
    for bad in ({"per_page": 101}, {"page": 0}, {"state": "x"}, {"sort": "x"}):
        reply = client.get(ROUTE, params={"auth_token": owner, **bad})
        assert reply.status_code == 400, bad


def test_search_is_by_part_of_the_name_and_takes_it_literally(client, owner):
    _add(["Big_Fin", "bigXfin", "100%", "small"])
    assert _names(_get(client, owner, q="BIG_")) == ["Big_Fin"]
    assert _names(_get(client, owner, q="%")) == ["100%"]
    uid = _get(client, owner, q="small")["members"][0]["user_id"]
    assert _names(_get(client, owner, q=uid)) == ["small"]


def test_role_filter_matches_the_whole_id(client, owner):
    _add(["a"], roles_ids=["mod"])
    _add(["b"], roles_ids=["mod_jr", "user"])
    assert _names(_get(client, owner, role="mod")) == ["a"]
    assert _names(_get(client, owner, role="mod_jr")) == ["b"]
    # Everyone has the default role, written on them or not.
    assert _get(client, owner, role="user")["counts"]["active"] == 3


def test_sorting(client, owner):
    _add(["c_first", "a_second", "b_third"])
    _add(["here"], status="online")
    _add(["gone"], last_seen=datetime(2031, 1, 1))
    joined = [n for n in _names(_get(client, owner, sort="oldest")) if n[1] == "_"]
    assert joined == ["c_first", "a_second", "b_third"]
    newest = [n for n in _names(_get(client, owner, sort="newest")) if n[1] == "_"]
    assert newest == joined[::-1]
    seen = _names(_get(client, owner, sort="seen"))
    assert seen.index("here") < seen.index("gone") < seen.index("c_first")


def test_states_and_their_counts(client, owner):
    people = {n: _person(n)[0] for n in ("plain", "timed", "banned", "kicked")}
    _add(["waiting"], membership_status="pending")
    _add(["fedi_x"], membership_status="remote")
    mod = "/api/v1/moderation/users"
    assert (
        client.post(
            f"{mod}/{people['timed']}/timeout",
            json={"auth_token": owner, "duration_minutes": 5, "reason": "spam"},
        ).status_code
        == 201
    )
    client.post(
        f"{mod}/{people['banned']}/ban", json={"auth_token": owner, "reason": "bot"}
    )
    client.post(f"{ROUTE}/{people['kicked']}/kick", json={"auth_token": owner})

    found = _get(client, owner)
    assert _names(found) == ["plain", "the_owner", "timed"]
    assert found["counts"] == {"active": 3, "timed_out": 1, "banned": 1, "removed": 1}
    [timed] = _get(client, owner, state="timed_out")["members"]
    assert timed["moderation_state"]["timeout_reason"] == "spam"
    assert timed["moderation_state"]["by"] == "the_owner"
    [banned] = _get(client, owner, state="banned")["members"]
    assert banned["username"] == "banned"
    assert banned["moderation_state"]["ban_reason"] == "bot"
    assert _names(_get(client, owner, state="removed")) == ["kicked"]

    client.delete(f"{mod}/{people['timed']}/timeout", params={"auth_token": owner})
    client.delete(f"{mod}/{people['banned']}/ban", params={"auth_token": owner})
    counts = _get(client, owner)["counts"]
    assert counts == {"active": 4, "timed_out": 0, "banned": 0, "removed": 1}


def test_who_may_see_it_and_that_it_holds_no_secrets(client, owner):
    _, member = _person("member")
    _, moderator = _person("mod", role="moderator")
    assert client.get(ROUTE, params={"auth_token": member}).status_code == 403
    text = json.dumps(_get(client, moderator))
    for secret in ("password", "auth_token", "joined_servers"):
        assert secret not in text


def _audit(kind: str, target: str, minute: int, **meta):
    _db().create_activity_audit_entry(
        ActivityAudit(
            activity_id=str(uuid.uuid4()),
            activity_type=kind,
            user_id=str(uuid.uuid4()),
            title=kind,
            metadata_json=json.dumps({"target_user_id": target, **meta}),
            created_at=datetime(2030, 1, 1, tzinfo=UTC) + timedelta(minutes=minute),
        )
    )


def test_a_ban_outlasts_hundreds_of_later_actions(client, owner):
    target, token = _person("banned")
    client.post(f"/api/v1/moderation/users/{target}/ban", json={"auth_token": owner})
    other = str(uuid.uuid4())
    for n in range(510):
        _audit("user_unbanned", other, minute=n + 10**6)
    assert api_initializer.user_manager.is_banned(target)
    reply = client.post("/api/v1/users/profile", json={"auth_token": token})
    assert reply.status_code == 403


def test_bans_from_before_the_table_are_carried_over_once(client):
    later = (datetime.now(UTC) + timedelta(days=9)).isoformat()
    banned, freed, timed = (str(uuid.uuid4()) for _ in range(3))
    _audit("user_banned", banned, 1, reason="old")
    _audit("user_banned", freed, 1)
    _audit("user_unbanned", freed, 2)
    _audit("user_timed_out", timed, 1, expires_at=later)
    _audit("user_banned", "not-an-id", 1)
    with _db().database_engine.begin() as conn:
        conn.execute(sa.delete(MemberRestrictions))
        member_restrictions.apply(conn)

    users = api_initializer.user_manager
    assert users.get_user_moderation_state(banned)["ban_reason"] == "old"
    assert not users.is_banned(freed)
    assert users.is_timed_out(timed)

    # An unban since then is not undone by the next start.
    _db().clear_ban(banned)
    users.invalidate_user_moderation_state(banned)  # as the unban route does
    with _db().database_engine.begin() as conn:
        member_restrictions.apply(conn)
    assert not users.is_banned(banned)
