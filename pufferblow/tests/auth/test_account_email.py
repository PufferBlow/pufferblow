"""Email addresses: verifying one, and resetting a password with it. Mail goes to a small SMTP server on localhost."""

from __future__ import annotations

import email
import re
import socketserver
import threading
from datetime import UTC, datetime, timedelta
from email import policy

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from pufferblow.core.bootstrap import api_initializer
from pufferblow.database.tables.account_email import AccountEmails


class _SMTP(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        def say(line: str) -> None:
            self.wfile.write(line.encode() + b"\r\n")

        say("220 test")
        recipient, data = "", None
        while raw := self.rfile.readline():
            if data is not None:
                if raw == b".\r\n":
                    message = email.message_from_bytes(data, policy=policy.default)
                    text = message.get_content().replace("\r\n", "\n")
                    self.server.inbox.append((recipient, text))
                    data = None
                    say("250 ok")
                else:
                    data += raw[1:] if raw.startswith(b"..") else raw
                continue
            command = raw.decode().strip()
            verb = command.split(" ")[0].upper()
            if verb == "RCPT":
                recipient = command.split("<")[1].split(">")[0]
            if verb == "DATA":
                data = b""
                say("354 go on")
            elif verb == "QUIT":
                say("221 bye")
                return
            else:
                say("250 ok")


@pytest.fixture
def inbox(client: TestClient, monkeypatch):
    """Every message sent, as ``(recipient, text)``."""
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _SMTP)
    server.daemon_threads = True
    server.inbox = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    config = api_initializer.config
    monkeypatch.setattr(config, "SMTP_HOST", "127.0.0.1")
    monkeypatch.setattr(config, "SMTP_PORT", server.server_address[1])
    monkeypatch.setattr(config, "SMTP_FROM", "server@example.org")
    monkeypatch.setattr(config, "SMTP_SECURITY", "none")
    monkeypatch.setattr(config, "EMAIL_REQUIRE_VERIFICATION", False)
    yield server.inbox
    server.shutdown()
    server.server_close()


@pytest.fixture
def required(inbox, monkeypatch):
    monkeypatch.setattr(api_initializer.config, "EMAIL_REQUIRE_VERIFICATION", True)
    return inbox


def _code(inbox) -> str:
    return re.search(r"\n    (\S+)\n", inbox[-1][1]).group(1)


def _signup(client: TestClient, name: str, address: str | None = None):
    body = {"username": name, "password": "old-password"}
    if address:
        body["email"] = address
    return client.post("/api/v1/users/signup", json=body)


def _signin(client: TestClient, name: str, password: str = "old-password"):
    return client.post(
        "/api/v1/users/signin", json={"username": name, "password": password}
    )


def _verify(client: TestClient, name: str, code: str):
    return client.post(
        "/api/v1/users/email/verify",
        json={"username": name, "verification_code": code},
    )


def test_a_required_address_is_verified_before_signing_in(client: TestClient, required):
    assert _signup(client, "ada").status_code == 400
    assert _signup(client, "ada", "not-an-address").status_code == 400

    reply = _signup(client, "ada", "Ada@Example.org")
    assert reply.status_code == 202 and reply.json()["status"] == "verify_email"
    assert (
        "auth_token" not in reply.json() and len(reply.json()["recovery_codes"]) == 10
    )
    assert required[-1][0] == "ada@example.org"

    refused = _signin(client, "ada")
    assert refused.json()["error_code"] == "auth.email_unverified"
    # A wrong password says nothing about the address.
    assert _signin(client, "ada", "wrong-one").status_code == 401
    assert _verify(client, "ada", "0000-0000-0000-0000").status_code == 401
    assert _verify(client, "ada", _code(required)).status_code == 200
    assert _signin(client, "ada").status_code == 200


def test_a_mistyped_address_can_be_corrected_without_a_session(
    client: TestClient, required
):
    _signup(client, "bob", "typo@example.org")
    old = _code(required)
    url = "/api/v1/users/email"
    body = {"username": "bob", "password": "nope-nope", "email": "bob@example.org"}
    assert client.post(url, json=body).status_code == 401

    body["password"] = "old-password"
    assert client.post(url, json=body).status_code == 202
    assert required[-1][0] == "bob@example.org"
    assert _verify(client, "bob", old).status_code == 401
    assert _verify(client, "bob", _code(required)).status_code == 200


def test_resending_waits_a_minute(client: TestClient, required):
    _signup(client, "cat", "cat@example.org")
    body = {"username": "cat", "password": "old-password"}
    assert client.post("/api/v1/users/email", json=body).status_code == 202
    assert len(required) == 1


def test_an_address_belongs_to_one_account(client: TestClient, required):
    _signup(client, "dan", "shared@example.org")
    refused = _signup(client, "eve", "SHARED@example.org")
    assert refused.json()["error_code"] == "auth.email_taken"
    # Refused before anything was made: the name is still free.
    assert _signup(client, "eve", "eve@example.org").status_code == 202
    assert _verify(client, "eve", _code(required)).status_code == 200
    change = {"username": "dan", "password": "old-password", "email": "eve@example.org"}
    assert client.post("/api/v1/users/email", json=change).status_code == 409


def test_an_unverified_claim_lapses_without_letting_its_account_in(
    client: TestClient, required
):
    _signup(client, "squatter", "real@example.org")
    with api_initializer.database_handler.database_session() as session:
        session.execute(
            update(AccountEmails).values(
                created_at=datetime.now(UTC) - timedelta(hours=25)
            )
        )
        session.commit()
    assert _signup(client, "owner_of_it", "real@example.org").status_code == 202
    assert _signin(client, "squatter").json()["error_code"] == "auth.email_unverified"


def test_signing_in_with_a_verified_address(client: TestClient, required):
    _signup(client, "kim", "kim@example.org")
    assert _signin(client, "kim@example.org").status_code == 401  # not proved yet
    assert _verify(client, "kim", _code(required)).status_code == 200
    reply = _signin(client, "KIM@example.org")
    assert reply.status_code == 200, reply.text
    assert _signin(client, "kim").status_code == 200
    assert _signin(client, "kim@example.org", "wrong-one").status_code == 401
    assert _signin(client, "nobody@example.org").status_code == 401
    entries = api_initializer.database_handler.list_activity_audit_entries(limit=50)
    assert "kim@example.org" not in str([(e.title, e.metadata_json) for e in entries])


def test_domain_rules(client: TestClient, inbox, monkeypatch, tmp_path):
    config = api_initializer.config
    listed = tmp_path / "blocked.txt"
    listed.write_text("# throwaway\nmailinator.com\n")
    monkeypatch.setattr(config, "EMAIL_BLOCKED_DOMAINS_FILE", str(listed))
    monkeypatch.setattr(config, "EMAIL_BLOCKED_DOMAINS", ("bad.example",))
    for address in ("a@mailinator.com", "a@x.MAILINATOR.com", "a@bad.example"):
        reply = _signup(client, "lee", address)
        assert reply.json()["error_code"] == "auth.email_domain_refused", address
    monkeypatch.setattr(config, "EMAIL_ALLOWED_DOMAINS", ("example.org",))
    assert _signup(client, "lee", "a@elsewhere.net").status_code == 400
    assert _signup(client, "lee", "a@notexample.org").status_code == 400
    assert _signup(client, "lee", "a@team.example.org").status_code == 201


def test_registering_needs_an_address_once_mail_is_set_up(client: TestClient, inbox):
    assert _signup(client, "max").json()["error_code"] == "auth.email_invalid"
    assert _signup(client, "max", "max@example.org").status_code == 201


def test_addresses_are_not_stored_in_the_clear(client: TestClient, inbox):
    token = _signup(client, "fay", "fay@example.org").json()["auth_token"]
    with api_initializer.database_handler.database_session() as session:
        row = session.scalars(select(AccountEmails)).one()
        assert b"fay" not in row.address and "fay" not in row.lookup
    status = client.get("/api/v1/users/email", params={"auth_token": token}).json()
    assert (status["email"], status["pending_email"]) == (None, "fay@example.org")


def test_resetting_the_password_by_email(client: TestClient, inbox):
    account = _signup(client, "gil", "gil@example.org").json()
    ask = {"username": "gil"}
    url = "/api/v1/users/recover/email"

    # Not to an address nobody has proved, and the answer does not say which case it is.
    unverified = client.post(url, json=ask)
    nobody = client.post(url, json={"username": "nobody"})
    assert unverified.json() == nobody.json() and len(inbox) == 1

    verification = _code(inbox)
    assert (
        client.post(
            "/api/v1/users/recover",
            json={
                "username": "gil",
                "recovery_code": verification,
                "new_password": "not-with-this-one",
            },
        ).status_code
        == 401
    )
    assert _verify(client, "gil", verification).status_code == 200

    assert client.post(url, json=ask).json() == unverified.json()
    code = _code(inbox)
    assert _verify(client, "gil", code).status_code == 401
    reply = client.post(
        "/api/v1/users/recover",
        json={"username": "gil", "recovery_code": code, "new_password": "brand-new-1"},
    )
    assert reply.status_code == 200, reply.text
    assert "just replaced" in inbox[-1][1]
    assert _signin(client, "gil", "brand-new-1").status_code == 200
    # The codes kept from sign-up are still good.
    assert reply.json()["recovery_codes_left"] == len(account["recovery_codes"])


def test_without_mail_there_are_no_addresses_and_nobody_is_locked_out(
    client: TestClient, monkeypatch
):
    monkeypatch.setattr(api_initializer.config, "SMTP_HOST", None)
    monkeypatch.setattr(api_initializer.config, "EMAIL_REQUIRE_VERIFICATION", True)
    reply = _signup(client, "hal", "hal@example.org")
    assert reply.json()["error_code"] == "auth.email_not_configured"
    assert _signup(client, "hal").status_code == 201
    assert _signin(client, "hal").status_code == 200
    reset = client.post("/api/v1/users/recover/email", json={"username": "hal"})
    assert reset.status_code == 503


def test_accounts_without_an_address_keep_working_when_it_becomes_required(
    client: TestClient, inbox, monkeypatch
):
    api_initializer.user_manager.sign_up(username="ivy", password="old-password")
    monkeypatch.setattr(api_initializer.config, "EMAIL_REQUIRE_VERIFICATION", True)
    assert _signin(client, "ivy").status_code == 200


def test_deleting_the_account_forgets_the_address(client: TestClient, inbox):
    _signup(client, "jon", "jon@example.org")
    user_id = str(api_initializer.database_handler.get_user(username="jon").user_id)
    api_initializer.user_manager.delete_account(user_id)
    assert api_initializer.database_handler.list_account_emails(user_id) == []


def test_settings_come_from_config_or_the_environment(monkeypatch, tmp_path):
    from pufferblow.core.config.config_handler import ConfigHandler

    handler = ConfigHandler()
    handler.config_toml_path = tmp_path / "config.toml"
    monkeypatch.setenv("PUFFERBLOW_SMTP_HOST", "from-env")
    monkeypatch.setenv("PUFFERBLOW_EMAIL_REQUIRE_VERIFICATION", "true")
    config = handler.build_bootstrap_config()
    assert config.SMTP_HOST == "from-env" and config.EMAIL_REQUIRE_VERIFICATION
    monkeypatch.delenv("PUFFERBLOW_EMAIL_REQUIRE_VERIFICATION")
    assert handler.build_bootstrap_config().EMAIL_REQUIRE_VERIFICATION  # the default
    handler.config_toml_path.write_text(
        '[email]\nsmtp_host = "from-file"\nsmtp_port = 465\nsmtp_security = "tls"\n'
        "require_verification = false\n"
    )
    config = handler.build_bootstrap_config()
    assert (config.SMTP_HOST, config.SMTP_PORT, config.SMTP_SECURITY) == (
        "from-file",
        465,
        "tls",
    )
    assert not config.EMAIL_REQUIRE_VERIFICATION


def test_server_info_says_whether_the_server_sends_email(
    client: TestClient, monkeypatch, required
):
    def sends_email():
        info = client.get("/api/v1/system/server-info").json()["server_info"]
        return info["sends_email"]

    assert sends_email() is True
    monkeypatch.setattr(api_initializer.config, "SMTP_HOST", None)
    assert sends_email() is False
