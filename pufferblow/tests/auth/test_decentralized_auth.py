"""Node-to-instance sessions: challenge, signed response, session token, introspection and revocation."""

from __future__ import annotations

import hashlib
import hmac

from fastapi.testclient import TestClient

BASE = "/api/v1/auth/decentralized"
SECRET = "node-shared-secret"


def _sign(nonce: str, secret: str = SECRET) -> str:
    return hmac.new(secret.encode(), nonce.encode(), hashlib.sha256).hexdigest()


def _challenge(client: TestClient, account, node_id: str = "node-1"):
    return client.post(
        f"{BASE}/challenge", json={"auth_token": account.auth_token, "node_id": node_id}
    )


def _verify(
    client: TestClient,
    challenge: dict,
    signature: str | None = None,
    secret: str = SECRET,
):
    return client.post(
        f"{BASE}/verify",
        json={
            "challenge_id": challenge["challenge_id"],
            "node_public_key": "pubkey",
            "challenge_signature": (
                signature
                if signature is not None
                else _sign(challenge["challenge_nonce"], secret)
            ),
            "shared_secret": secret,
        },
    )


def _session(client: TestClient, account) -> dict:
    reply = _verify(client, _challenge(client, account).json())
    assert reply.status_code == 200, reply.text
    return reply.json()


def test_a_challenge_needs_a_signed_in_user(client: TestClient):
    reply = client.post(
        f"{BASE}/challenge", json={"auth_token": "nope", "node_id": "n"}
    )

    assert reply.status_code in (400, 401, 403, 404)


def test_the_handshake_ends_in_a_session_with_chat_scopes(client: TestClient, account):
    challenge = _challenge(client, account)
    assert challenge.status_code == 200, challenge.text

    session = _verify(client, challenge.json())

    assert session.status_code == 200, session.text
    body = session.json()
    assert body["node_id"] == "node-1" and body["scopes"] == ["chat:read", "chat:write"]
    assert len(body["session_token"]) >= 40


def test_a_wrong_signature_is_refused_and_the_challenge_stays_usable(
    client: TestClient, account
):
    challenge = _challenge(client, account).json()

    bad = _verify(client, challenge, signature="0" * 64)
    good = _verify(client, challenge)

    assert bad.status_code == 401 and good.status_code == 200


def test_a_challenge_can_only_be_used_once(client: TestClient, account):
    challenge = _challenge(client, account).json()
    assert _verify(client, challenge).status_code == 200

    assert _verify(client, challenge).status_code == 409


def test_an_unknown_challenge_is_a_404(client: TestClient):
    reply = client.post(
        f"{BASE}/verify",
        json={
            "challenge_id": "00000000-0000-0000-0000-000000000000",
            "node_public_key": "k",
            "challenge_signature": "s",
            "shared_secret": "x",
        },
    )

    assert reply.status_code in (400, 404, 422)


def test_introspection_reports_who_the_session_belongs_to(client: TestClient, account):
    session = _session(client, account)

    reply = client.post(
        f"{BASE}/introspect", json={"session_token": session["session_token"]}
    )

    assert reply.status_code == 200, reply.text
    body = reply.json()
    assert (
        body["active"] is True
        and body["user_id"] == account.user_id
        and body["session_id"] == session["session_id"]
    )


def test_introspecting_a_made_up_token_is_a_401(client: TestClient):
    assert (
        client.post(f"{BASE}/introspect", json={"session_token": "made-up"}).status_code
        == 401
    )


def test_the_owner_can_revoke_a_session_and_it_stops_working(
    client: TestClient, account
):
    session = _session(client, account)

    revoked = client.post(
        f"{BASE}/revoke",
        json={"auth_token": account.auth_token, "session_id": session["session_id"]},
    )

    assert revoked.status_code == 200, revoked.text
    assert (
        client.post(
            f"{BASE}/introspect", json={"session_token": session["session_token"]}
        ).status_code
        == 401
    )


def test_nobody_can_revoke_someone_elses_session(
    client: TestClient, account, make_account
):
    session = _session(client, account)
    stranger = make_account("stranger")

    reply = client.post(
        f"{BASE}/revoke",
        json={"auth_token": stranger.auth_token, "session_id": session["session_id"]},
    )

    assert reply.status_code == 404
    assert (
        client.post(
            f"{BASE}/introspect", json={"session_token": session["session_token"]}
        ).status_code
        == 200
    )


def test_an_expired_challenge_is_refused(client: TestClient, account):
    import datetime

    from sqlalchemy import update

    from pufferblow.api.database.tables.decentralized_sessions import (
        DecentralizedAuthChallenge,
    )
    from pufferblow.core.bootstrap import api_initializer

    challenge = _challenge(client, account).json()
    with api_initializer.database_handler.database_session() as session:
        session.execute(
            update(DecentralizedAuthChallenge).values(
                expires_at=datetime.datetime.now(datetime.UTC)
                - datetime.timedelta(minutes=1)
            )
        )
        session.commit()

    assert _verify(client, challenge).status_code == 401
