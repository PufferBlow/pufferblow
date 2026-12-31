"""Getting back into an account: recovery codes, and the reset code from the server owner or the command line."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select, update

from pufferblow.cli.cli import invoke
from pufferblow.core.bootstrap import api_initializer
from pufferblow.database.tables.account_recovery import AccountRecoveryCodes

NEW = "a-new-password"


def _signup(client: TestClient, name: str) -> dict:
    reply = client.post(
        "/api/v1/users/signup", json={"username": name, "password": "old-password"}
    )
    assert reply.status_code == 201, reply.text
    return reply.json()


def _owner() -> str:
    user = api_initializer.user_manager.sign_up(
        username=f"owner{uuid.uuid4().hex[:5]}", password="12345678", is_owner=True
    )
    return api_initializer.auth_token_manager.issue_session_tokens(
        user_id=str(user.user_id), origin_server=user.origin_server
    )["access_token"]


def _id(name: str) -> str:
    return str(api_initializer.database_handler.get_user(username=name).user_id)


def _recover(client: TestClient, name: str, code: str, password: str = NEW):
    return client.post(
        "/api/v1/users/recover",
        json={"username": name, "recovery_code": code, "new_password": password},
    )


def _signs_in(client: TestClient, name: str, password: str) -> bool:
    return (
        client.post(
            "/api/v1/users/signin", json={"username": name, "password": password}
        ).status_code
        == 200
    )


def test_a_code_from_sign_up_sets_a_new_password_once(client: TestClient):
    account = _signup(client, "ada")
    codes = account["recovery_codes"]
    assert len(codes) == 10 == len(set(codes))

    # Typed carelessly: case and dashes do not matter.
    reply = _recover(client, "ada", codes[0].lower().replace("-", " "))
    assert reply.status_code == 200, reply.text
    assert (
        reply.json()["recovery_codes_left"] == 9
        and "recovery_codes" not in reply.json()
    )
    assert _signs_in(client, "ada", NEW) and not _signs_in(
        client, "ada", "old-password"
    )
    assert _recover(client, "ada", codes[0], "another-password").status_code == 401

    # Signed out everywhere: the refresh token from before is no good.
    refreshed = client.post(
        "/api/v1/auth/refresh", json={"refresh_token": account["refresh_token"]}
    )
    assert refreshed.status_code >= 400, refreshed.text


def test_only_hashes_are_stored(client: TestClient):
    codes = _signup(client, "bob")["recovery_codes"]
    with api_initializer.database_handler.database_session() as session:
        stored = session.scalars(select(AccountRecoveryCodes.code_hash)).all()
    assert len(stored) == 10
    assert not any(c in h or c.replace("-", "") in h for c in codes for h in stored)


def test_wrong_code_and_unknown_name_look_the_same(client: TestClient):
    codes = _signup(client, "cat")["recovery_codes"]
    _signup(client, "dan")
    answers = [
        _recover(client, "cat", "0000-0000-0000-0000"),
        _recover(client, "nobody", codes[0]),
        _recover(client, "dan", codes[0]),  # someone else's code
    ]
    assert {a.status_code for a in answers} == {401}
    assert len({a.json()["error_code"] for a in answers}) == 1
    assert _recover(client, "cat", codes[0], "short").status_code == 400
    assert _recover(client, "cat", codes[0]).status_code == 200  # not used up by that


def test_new_codes_need_the_password_and_replace_the_old(client: TestClient):
    account = _signup(client, "eve")
    token, old = account["auth_token"], account["recovery_codes"]
    ask = {"auth_token": token, "password": "not-it"}
    assert client.post("/api/v1/users/recovery-codes", json=ask).status_code == 403
    ask["password"] = "old-password"
    new = client.post("/api/v1/users/recovery-codes", json=ask).json()["recovery_codes"]
    left = client.get("/api/v1/users/recovery-codes", params={"auth_token": token})
    assert left.json()["recovery_codes_left"] == 10
    assert _recover(client, "eve", old[0]).status_code == 401
    assert _recover(client, "eve", new[0]).status_code == 200


def test_the_owner_issues_a_reset_code(client: TestClient):
    owner = _owner()
    account = _signup(client, "fay")
    url = f"/api/v1/users/{_id('fay')}/reset-code"

    refused = client.post(url, json={"auth_token": account["auth_token"]})
    assert refused.status_code == 403
    first = client.post(url, json={"auth_token": owner}).json()["reset_code"]
    code = client.post(url, json={"auth_token": owner}).json()["reset_code"]
    assert _signs_in(client, "fay", "old-password")  # issuing changes nothing
    assert _recover(client, "fay", first).status_code == 401  # replaced

    reply = _recover(client, "fay", code)
    assert reply.status_code == 200, reply.text
    assert len(reply.json()["recovery_codes"]) == 10
    assert _recover(client, "fay", account["recovery_codes"][0]).status_code == 401

    kinds = [
        n.type
        for n in api_initializer.database_handler.list_notifications_for_user(
            _id("fay")
        )
    ]
    assert sorted(kinds) == ["password_reset_issued"] * 2 + ["password_reset_used"]
    log = client.get("/api/v1/system/audit-log", params={"auth_token": owner})
    if log.status_code == 200:
        assert (
            "password_reset_code_issued" in log.text and "account_recovered" in log.text
        )


def test_a_reset_code_expires_and_a_password_change_cancels_it(client: TestClient):
    owner = _owner()
    account = _signup(client, "gil")
    url = f"/api/v1/users/{_id('gil')}/reset-code"

    code = client.post(url, json={"auth_token": owner}).json()["reset_code"]
    with api_initializer.database_handler.database_session() as session:
        session.execute(
            update(AccountRecoveryCodes)
            .where(AccountRecoveryCodes.kind == "reset")
            .values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )
        session.commit()
    assert _recover(client, "gil", code).status_code == 401

    code = client.post(url, json={"auth_token": owner}).json()["reset_code"]
    api_initializer.user_manager.update_user_password(_id("gil"), "chosen-since")
    assert _recover(client, "gil", code).status_code == 401
    assert _recover(client, "gil", account["recovery_codes"][0]).status_code == 200


def test_the_owner_and_deleted_accounts_cannot_be_reset_this_way(client: TestClient):
    owner = _owner()
    owner_id = api_initializer.auth_token_manager.decode_access_token(owner)["sub"]
    reply = client.post(
        f"/api/v1/users/{owner_id}/reset-code", json={"auth_token": owner}
    )
    assert reply.status_code == 403 and "pufferblow recover" in reply.text

    codes = _signup(client, "hal")["recovery_codes"]
    user_id = _id("hal")
    api_initializer.user_manager.delete_account(user_id)
    url = f"/api/v1/users/{user_id}/reset-code"
    assert client.post(url, json={"auth_token": owner}).status_code == 404
    assert _recover(client, "hal", codes[0]).status_code == 401
    assert api_initializer.database_handler.count_recovery_codes(user_id)[0] == 0


def test_the_command_line_issues_a_code_the_owner_can_use(
    client: TestClient, database_uri, monkeypatch
):
    api_initializer.user_manager.sign_up(
        username="root", password="old-password", is_owner=True
    )
    monkeypatch.setattr("pufferblow.cli.common.load_config_or_exit", lambda: None)
    monkeypatch.setattr(
        "pufferblow.core.config.config_handler.ConfigHandler.resolve_database_uri",
        lambda self: database_uri,
    )
    monkeypatch.setattr("pufferblow.cli.common.load_runtime", lambda **_: None)

    status, out, _ = invoke(["recover", "root"])
    assert status == 0, out
    code = out.split("reset_code=")[1].split()[0]
    assert _recover(client, "root", code).status_code == 200
    assert invoke(["recover", "nobody"])[0] == 1
