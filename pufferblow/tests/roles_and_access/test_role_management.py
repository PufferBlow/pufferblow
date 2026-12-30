"""Who may change which roles, and what happens to the people holding them."""

from __future__ import annotations

import json

import sqlalchemy as sa
from fastapi.testclient import TestClient

from pufferblow.core.bootstrap import api_initializer
from pufferblow.database.schema import live_privileges

MANAGE = "manage_server_privileges"


def _account(name: str, *, owner: bool = False):
    user = api_initializer.user_manager.sign_up(
        username=name, password="12345678", is_owner=owner
    )
    tokens = api_initializer.auth_token_manager.issue_session_tokens(
        user_id=str(user.user_id), origin_server=user.origin_server
    )
    return str(user.user_id), tokens["access_token"]


def _create(client: TestClient, token: str, name: str, privileges: list[str]):
    return client.post(
        "/api/v1/system/roles",
        json={"auth_token": token, "role_name": name, "privileges_ids": privileges},
    )


def _update(client: TestClient, token: str, role_id: str, privileges: list[str]):
    return client.put(
        f"/api/v1/system/roles/{role_id}",
        json={
            "auth_token": token,
            "role_name": role_id.title(),
            "privileges_ids": privileges,
        },
    )


def _delete(client: TestClient, token: str, role_id: str):
    return client.delete(
        f"/api/v1/system/roles/{role_id}", params={"auth_token": token}
    )


def _assign(client: TestClient, token: str, user_id: str, roles: list[str]):
    return client.put(
        f"/api/v1/system/users/{user_id}/roles",
        json={"auth_token": token, "roles_ids": roles},
    )


def _privileges(user_id: str) -> set[str]:
    return api_initializer.user_manager.get_user_privileges(user_id=user_id)


def test_moderator_and_user_can_be_edited_but_not_the_owner(client: TestClient):
    _, owner = _account("owner_a", owner=True)
    member_id, _ = _account("member_a")

    assert _update(client, owner, "moderator", ["mute_users"]).status_code == 200
    assert (
        _update(client, owner, "user", ["send_messages", "create_channels"]).status_code
        == 200
    )
    assert "create_channels" in _privileges(member_id)
    assert _update(client, owner, "owner", []).status_code == 403

    roles = client.post("/api/v1/system/roles/list", json={"auth_token": owner}).json()[
        "roles"
    ]
    allowed = {r["role_id"]: (r["can_edit"], r["can_delete"]) for r in roles}
    assert allowed["owner"] == (False, False)
    assert allowed["moderator"] == (True, False)
    assert _delete(client, owner, "moderator").status_code == 403


def test_a_role_never_takes_the_basics_away(client: TestClient):
    owner_id, owner = _account("owner_b", owner=True)
    member_id, member = _account("member_b")
    _create(client, owner, "Artist", ["manage_stickers"])
    assert _assign(client, owner, member_id, ["artist"]).status_code == 200

    assert {"send_messages", "manage_stickers"} <= _privileges(member_id)
    profile = client.post("/api/v1/users/profile", json={"auth_token": member}).json()[
        "user_data"
    ]
    assert {"send_messages", "manage_stickers"} <= set(profile["resolved_privileges"])


def test_deleting_a_role_takes_it_off_its_holders(client: TestClient):
    _, owner = _account("owner_c", owner=True)
    both, _ = _account("both_c")
    only, _ = _account("only_c")
    _create(client, owner, "Helper", ["mute_users"])
    _assign(client, owner, both, ["moderator", "helper"])
    _assign(client, owner, only, ["helper"])

    assert _delete(client, owner, "helper").status_code == 200
    ids = api_initializer.user_manager.get_user_role_ids
    assert ids(user_id=both) == ["moderator"]
    assert ids(user_id=only) == ["user"]
    assert "mute_users" not in _privileges(only)
    assert _delete(client, owner, "helper").status_code == 404


def test_a_role_manager_hands_out_only_what_they_can_do(client: TestClient):
    owner_id, owner = _account("owner_d", owner=True)
    manager_id, manager = _account("manager_d")
    member_id, member = _account("member_d")
    _create(client, owner, "Steward", [MANAGE, "create_channels"])
    _create(client, owner, "Banner", ["ban_users"])
    _assign(client, owner, manager_id, ["user", "steward"])

    assert _create(client, member, "Nope", []).status_code == 403
    listed = client.post("/api/v1/system/privileges/list", json={"auth_token": manager})
    assert listed.status_code == 200

    # within reach
    assert _create(client, manager, "Builder", ["create_channels"]).status_code == 201
    assert _assign(client, manager, member_id, ["user", "builder"]).status_code == 200
    assert _update(client, manager, "builder", ["send_messages"]).status_code == 200

    # out of reach: granting, taking over, or removing more than they hold
    assert _create(client, manager, "Boss", ["ban_users"]).status_code == 403
    assert _update(client, manager, "builder", ["ban_users"]).status_code == 403
    assert _update(client, manager, "steward", [MANAGE, "ban_users"]).status_code == 403
    assert _update(client, manager, "banner", []).status_code == 403
    assert _update(client, manager, "moderator", []).status_code == 403
    assert _delete(client, manager, "banner").status_code == 403
    assert _assign(client, manager, member_id, ["user", "banner"]).status_code == 403
    assert _assign(client, manager, manager_id, ["moderator"]).status_code == 403
    assert _assign(client, manager, owner_id, ["owner", "builder"]).status_code == 403

    # someone who holds more than they do keeps it, and can still be given a role within reach
    _assign(client, owner, member_id, ["user", "banner"])
    assert _assign(client, manager, member_id, ["user"]).status_code == 403
    assert (
        _assign(client, manager, member_id, ["user", "banner", "builder"]).status_code
        == 200
    )


def test_an_existing_database_loses_the_dead_privileges_once(client: TestClient):
    database = api_initializer.database_handler
    engine = database.database_engine
    _account("owner_e", owner=True)

    def grants(conn, role_id: str) -> list[str]:
        row = conn.execute(
            sa.text("SELECT privileges_ids FROM roles WHERE role_id = :id"),
            {"id": role_id},
        ).scalar_one()
        return json.loads(row) if isinstance(row, str) else list(row)

    def give(conn, role_id: str, privileges: list[str]) -> None:
        conn.execute(
            sa.text("UPDATE roles SET privileges_ids = :p WHERE role_id = :id"),
            {"p": json.dumps(privileges), "id": role_id},
        )

    database.create_role("old", "Old", [])
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "INSERT INTO privileges (privilege_id, privilege_name, category, created_at)"
                " VALUES ('view_users', 'View Users', 'user_management', CURRENT_TIMESTAMP)"
            )
        )
        give(conn, "user", ["send_messages", "view_users", "view_files"])
        give(conn, "old", ["view_users", MANAGE, "view_files"])
        live_privileges.apply(conn)
        assert grants(conn, "user") == ["send_messages"]
        # it did nothing when it was ticked, so it must not turn into real power by itself
        assert grants(conn, "old") == ["view_files"]
        assert MANAGE in grants(conn, "owner")

        # what the owner chooses afterwards stays
        give(conn, "old", [MANAGE])
        give(conn, "user", ["send_messages", "view_files"])
        live_privileges.apply(conn)
        assert grants(conn, "old") == [MANAGE]
        assert "view_files" in grants(conn, "user")
    assert "view_users" not in database.get_privilege_ids()


def test_a_banned_role_manager_can_do_nothing(client: TestClient):
    _, owner = _account("owner_f", owner=True)
    manager_id, manager = _account("manager_f")
    _create(client, owner, "Steward", [MANAGE])
    _assign(client, owner, manager_id, ["steward"])
    assert _create(client, manager, "Before", []).status_code == 201
    banned = client.post(
        f"/api/v1/moderation/users/{manager_id}/ban", json={"auth_token": owner}
    )
    assert banned.status_code in (200, 201)
    assert _create(client, manager, "After", []).status_code == 403
