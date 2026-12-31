"""The public voice routes (/api/v1/voice) and the SFU's signed callbacks (/api/internal/v1/voice)."""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from pufferblow.core.bootstrap import api_initializer

VOICE = "/api/v1/voice"
INTERNAL = "/api/internal/v1/voice"


def _owner() -> str:
    user = api_initializer.user_manager.sign_up(
        username=f"owner_{uuid.uuid4().hex[:6]}", password="12345678", is_owner=True
    )
    return api_initializer.auth_token_manager.issue_session_tokens(
        user_id=str(user.user_id), origin_server=user.origin_server
    )["access_token"]


def _voice_channel(client: TestClient, token: str, private: bool = False) -> str:
    made = client.post(
        "/api/v1/channels/create/",
        json={
            "auth_token": token,
            "channel_name": f"voice_{uuid.uuid4().hex[:6]}",
            "is_private": private,
            "channel_type": "voice",
        },
    )
    assert made.status_code == 200, made.text
    return made.json()["channel_data"]["channel_id"]


def _join(client: TestClient, token: str, channel_id: str, **body):
    return client.post(
        f"{VOICE}/channels/{channel_id}/sessions", json={"auth_token": token, **body}
    )


def _internal_headers(body: bytes) -> dict[str, str]:
    secret = api_initializer.voice_session_manager.internal_secret.encode("utf-8")
    return {
        "Content-Type": "application/json",
        "X-Pufferblow-Signature": "sha256="
        + hmac.new(secret, body, hashlib.sha256).hexdigest(),
    }


def _signed(client: TestClient, path: str, payload: dict):
    body = json.dumps(payload).encode("utf-8")
    return client.post(
        f"{INTERNAL}{path}", content=body, headers=_internal_headers(body)
    )


# ── joining ───────────────────────────────────────────────────────


def test_joining_a_voice_channel_returns_the_sfu_credentials(client: TestClient):
    token = _owner()
    channel_id = _voice_channel(client, token)

    reply = _join(client, token, channel_id, quality_profile="high")

    assert reply.status_code == 200, reply.text
    body = reply.json()
    assert body["session_id"] and body["join_token"] and body["signaling_url"]
    assert body["quality_profile"] == "high" and body["participant_count"] == 1


def test_a_second_person_joins_the_same_session(client: TestClient, account):
    token = _owner()
    channel_id = _voice_channel(client, token)
    first = _join(client, token, channel_id).json()

    second = _join(client, account.auth_token, channel_id)

    assert second.status_code == 200, second.text
    assert (
        second.json()["session_id"] == first["session_id"]
        and second.json()["participant_count"] == 2
    )


def test_people_joining_an_empty_channel_together_share_one_session(
    client: TestClient, make_account
):
    channel_id = _voice_channel(client, _owner())
    people = [make_account("together").user_id for _ in range(6)]
    start = threading.Barrier(len(people))

    def join(user_id: str) -> str:
        start.wait()
        return api_initializer.voice_session_manager.create_or_join_session(
            user_id=user_id, channel_id=channel_id
        )["session_id"]

    with ThreadPoolExecutor(len(people)) as pool:
        assert len(set(pool.map(join, people))) == 1


def test_an_unknown_quality_profile_is_refused(client: TestClient):
    token = _owner()
    channel_id = _voice_channel(client, token)

    assert _join(client, token, channel_id, quality_profile="ultra").status_code == 400


def test_a_bad_token_cannot_join(client: TestClient):
    channel_id = _voice_channel(client, _owner())

    assert _join(client, "not-a-token", channel_id).status_code in (400, 401, 403, 404)


def test_a_private_voice_channel_keeps_outsiders_out(client: TestClient, account):
    token = _owner()
    channel_id = _voice_channel(client, token, private=True)

    assert _join(client, account.auth_token, channel_id).status_code in (403, 404)


def test_joining_a_channel_that_does_not_exist_fails(client: TestClient):
    assert _join(client, _owner(), str(uuid.uuid4())).status_code in (400, 404)


# ── participants and status ───────────────────────────────────────


def test_participants_are_empty_before_anyone_joins(client: TestClient):
    token = _owner()
    channel_id = _voice_channel(client, token)

    reply = client.get(
        f"{VOICE}/channels/{channel_id}/participants", params={"auth_token": token}
    )

    assert reply.status_code == 200
    assert reply.json()["participant_count"] == 0 and reply.json()["session_id"] is None


def test_a_joined_person_is_listed_as_connected_until_the_sfu_says_they_left(
    client: TestClient,
):
    token = _owner()
    channel_id = _voice_channel(client, token)
    join = _join(client, token, channel_id).json()
    url = f"{VOICE}/channels/{channel_id}/participants"

    listed = client.get(url, params={"auth_token": token}).json()
    claims = _signed(
        client, "/consume-join-token", {"join_token": join["join_token"]}
    ).json()["claims"]
    _signed(
        client,
        "/events",
        {
            "event_type": "participant_left",
            "payload": {"session_id": join["session_id"], "user_id": claims["sub"]},
        },
    )
    after = client.get(url, params={"auth_token": token}).json()

    assert [p["is_connected"] for p in listed["participants"]] == [True]
    assert after["participants"] == []


def test_session_status_is_readable_and_unknown_sessions_are_404(client: TestClient):
    token = _owner()
    channel_id = _voice_channel(client, token)
    session_id = _join(client, token, channel_id).json()["session_id"]

    found = client.get(f"{VOICE}/sessions/{session_id}", params={"auth_token": token})
    missing = client.get(
        f"{VOICE}/sessions/{uuid.uuid4()}", params={"auth_token": token}
    )

    assert found.status_code == 200 and found.json()["channel_id"] == channel_id
    assert missing.status_code == 404


def test_session_status_respects_channel_access(client: TestClient, account):
    token = _owner()
    channel_id = _voice_channel(client, token, private=True)
    session_id = _join(client, token, channel_id).json()["session_id"]

    assert client.get(
        f"{VOICE}/sessions/{session_id}", params={"auth_token": account.auth_token}
    ).status_code in (403, 404)


# ── actions and leaving ───────────────────────────────────────────


def _act(
    client: TestClient,
    token: str,
    session_id: str,
    action: str,
    payload: dict | None = None,
):
    return client.post(
        f"{VOICE}/sessions/{session_id}/actions",
        json={"auth_token": token, "action": action, "payload": payload or {}},
    )


def test_a_participant_can_mute_and_deafen_themselves(client: TestClient):
    token = _owner()
    session_id = _join(client, token, _voice_channel(client, token)).json()[
        "session_id"
    ]

    assert (
        _act(client, token, session_id, "mute_self", {"muted": True}).status_code == 200
    )
    assert (
        _act(client, token, session_id, "deafen_self", {"deafened": True}).status_code
        == 200
    )


def test_an_unsupported_action_is_a_400(client: TestClient):
    token = _owner()
    session_id = _join(client, token, _voice_channel(client, token)).json()[
        "session_id"
    ]

    assert _act(client, token, session_id, "kick_everyone").status_code == 400


def test_someone_who_is_not_in_the_session_cannot_act_in_it(
    client: TestClient, account
):
    token = _owner()
    session_id = _join(client, token, _voice_channel(client, token)).json()[
        "session_id"
    ]

    assert _act(client, account.auth_token, session_id, "mute_self").status_code == 400


def test_leaving_ends_the_session_when_the_last_person_goes(client: TestClient):
    token = _owner()
    channel_id = _voice_channel(client, token)
    session_id = _join(client, token, channel_id).json()["session_id"]

    left = client.post(
        f"{VOICE}/sessions/{session_id}/leave", json={"auth_token": token}
    )

    assert left.status_code == 200, left.text
    assert (
        client.get(
            f"{VOICE}/channels/{channel_id}/participants", params={"auth_token": token}
        ).json()["participant_count"]
        == 0
    )


def test_leaving_a_session_you_are_not_in_is_a_400(client: TestClient, account):
    token = _owner()
    session_id = _join(client, token, _voice_channel(client, token)).json()[
        "session_id"
    ]

    assert (
        client.post(
            f"{VOICE}/sessions/{session_id}/leave",
            json={"auth_token": account.auth_token},
        ).status_code
        == 400
    )


# ── the SFU's callbacks ───────────────────────────────────────────


def test_internal_routes_refuse_an_unsigned_or_wrongly_signed_request(
    client: TestClient,
):
    body = json.dumps({"join_token": "x"}).encode()

    unsigned = client.post(
        f"{INTERNAL}/consume-join-token",
        content=body,
        headers={"Content-Type": "application/json"},
    )
    forged = client.post(
        f"{INTERNAL}/consume-join-token",
        content=body,
        headers={
            "Content-Type": "application/json",
            "X-Pufferblow-Signature": "sha256=" + "0" * 64,
        },
    )

    assert unsigned.status_code == 401 and forged.status_code == 401


def test_a_join_token_is_one_time_and_returns_trusted_claims(client: TestClient):
    token = _owner()
    channel_id = _voice_channel(client, token)
    join = _join(client, token, channel_id).json()

    first = _signed(client, "/consume-join-token", {"join_token": join["join_token"]})
    again = _signed(client, "/consume-join-token", {"join_token": join["join_token"]})

    assert first.status_code == 200, first.text
    claims = first.json()["claims"]
    assert (
        claims["session_id"] == join["session_id"]
        and claims["channel_id"] == channel_id
    )
    assert again.status_code == 401  # replay


def test_a_made_up_join_token_is_401_and_a_malformed_body_is_400(client: TestClient):
    assert (
        _signed(client, "/consume-join-token", {"join_token": "garbage"}).status_code
        == 401
    )
    assert _signed(client, "/consume-join-token", {"wrong": "shape"}).status_code == 400


def test_sfu_events_drive_participant_state(client: TestClient):
    token = _owner()
    channel_id = _voice_channel(client, token)
    join = _join(client, token, channel_id).json()
    claims = _signed(
        client, "/consume-join-token", {"join_token": join["join_token"]}
    ).json()["claims"]
    event = {"session_id": join["session_id"], "user_id": claims["sub"]}

    joined = _signed(
        client, "/events", {"event_type": "participant_joined", "payload": event}
    )
    listed = client.get(
        f"{VOICE}/channels/{channel_id}/participants", params={"auth_token": token}
    ).json()
    left = _signed(
        client, "/events", {"event_type": "participant_left", "payload": event}
    )

    assert joined.status_code == 202, joined.text
    assert listed["participant_count"] == 1 and len(listed["participants"]) == 1
    assert left.status_code == 202 and left.json()["result"]["participant_count"] == 0


def test_an_event_without_a_session_id_is_a_400(client: TestClient):
    assert (
        _signed(
            client, "/events", {"event_type": "participant_joined", "payload": {}}
        ).status_code
        == 400
    )


def test_the_session_ended_event_closes_the_session(client: TestClient):
    token = _owner()
    channel_id = _voice_channel(client, token)
    join = _join(client, token, channel_id).json()

    ended = _signed(
        client,
        "/events",
        {"event_type": "session_ended", "payload": {"session_id": join["session_id"]}},
    )

    assert ended.status_code == 202 and ended.json()["result"]["session_ended"] is True
    assert (
        client.get(
            f"{VOICE}/channels/{channel_id}/participants", params={"auth_token": token}
        ).json()["session_id"]
        is None
    )


# ── bootstrap and heartbeat ───────────────────────────────────────


def _bootstrap(
    client: TestClient,
    payload: dict,
    nonce: str,
    timestamp: int | None = None,
    secret: bytes | None = None,
):
    body = json.dumps(payload).encode("utf-8")
    ts = timestamp or int(time.time())
    key = secret or api_initializer.voice_session_manager.bootstrap_secret.encode(
        "utf-8"
    )
    signature = hmac.new(
        key, f"{ts}.{nonce}.".encode() + body, hashlib.sha256
    ).hexdigest()
    headers = {
        "Content-Type": "application/json",
        "X-Pufferblow-Timestamp": str(ts),
        "X-Pufferblow-Nonce": nonce,
        "X-Pufferblow-Signature": f"sha256={signature}",
    }
    return client.post(f"{INTERNAL}/bootstrap-config", content=body, headers=headers)


def test_bootstrap_hands_a_valid_request_the_sfu_config(client: TestClient):
    reply = _bootstrap(client, {"service": "media-sfu", "nonce": "n-1"}, "n-1")

    assert reply.status_code == 200, reply.text
    assert "internal_secret" in reply.json()["config"]


def test_bootstrap_refuses_replays_stale_timestamps_and_wrong_keys(client: TestClient):
    assert (
        _bootstrap(client, {"service": "media-sfu", "nonce": "n-2"}, "n-2").status_code
        == 200
    )
    assert (
        _bootstrap(client, {"service": "media-sfu", "nonce": "n-2"}, "n-2").status_code
        == 401
    )  # nonce replay
    assert (
        _bootstrap(
            client,
            {"service": "media-sfu", "nonce": "n-3"},
            "n-3",
            timestamp=int(time.time()) - 86400,
        ).status_code
        == 401
    )
    assert (
        _bootstrap(
            client, {"service": "media-sfu", "nonce": "n-4"}, "n-4", secret=b"wrong-key"
        ).status_code
        == 401
    )


def test_bootstrap_refuses_other_services_and_a_mismatched_nonce(client: TestClient):
    assert (
        _bootstrap(
            client, {"service": "something-else", "nonce": "n-5"}, "n-5"
        ).status_code
        == 400
    )
    assert (
        _bootstrap(
            client, {"service": "media-sfu", "nonce": "inside"}, "outside"
        ).status_code
        == 400
    )


def test_a_heartbeat_registers_the_instance_and_a_bad_one_is_refused(
    client: TestClient,
):
    good = _signed(
        client,
        "/instances/heartbeat",
        {
            "instance_id": "sfu-a",
            "region": "eu",
            "signaling_url": "wss://sfu-a.example.org/rtc/v1/ws",
            "current_peers": 3,
            "max_total_peers": 100,
        },
    )
    bad = _signed(
        client, "/instances/heartbeat", {"instance_id": "", "signaling_url": "wss://x"}
    )

    assert good.status_code == 202, good.text
    assert bad.status_code == 400


# ── dropping people who lost access ───────────────────────────────


def _in_voice(client: TestClient, *, private: bool = False):
    """An owner, a voice channel and a member who has joined it."""
    owner = _owner()
    channel_id = _voice_channel(client, owner, private=private)
    member = api_initializer.user_manager.sign_up(
        username=f"member_{uuid.uuid4().hex[:6]}", password="12345678"
    )
    user_id = str(member.user_id)
    token = api_initializer.auth_token_manager.issue_session_tokens(
        user_id=user_id, origin_server=member.origin_server
    )["access_token"]
    if private:
        api_initializer.database_handler.add_user_to_channel(user_id, channel_id)
    session = api_initializer.voice_session_manager.create_or_join_session(
        user_id=user_id, channel_id=channel_id
    )
    return user_id, token, channel_id, session


def _check(client: TestClient, session_id: str, *user_ids: str) -> list[dict]:
    held = [{"session_id": session_id, "user_id": u} for u in user_ids]
    reply = _signed(client, "/participants/check", {"participants": held})
    assert reply.status_code == 200, reply.text
    return reply.json()["remove"]


def _ban(user_id: str) -> None:
    """As the moderation route does it."""
    api_initializer.database_handler.set_ban(user_id, by=user_id, reason=None)
    api_initializer.user_manager.invalidate_user_moderation_state(user_id)


def _block_home(user_id: str, channel_id: str) -> None:
    database = api_initializer.database_handler
    database.update_user_origin_server(user_id=user_id, origin_server="bad.example")
    database.upsert_peer("bad.example", "blocked")


@pytest.mark.parametrize(
    "lose, private",
    [
        (lambda u, c: _ban(u), False),
        (
            lambda u, c: api_initializer.database_handler.set_membership_status(
                u, "kicked"
            ),
            False,
        ),
        (_block_home, False),
        (
            lambda u, c: api_initializer.database_handler.remove_user_from_channel(
                u, c
            ),
            True,
        ),
        (lambda u, c: api_initializer.database_handler.delete_channel(c), False),
    ],
    ids=["banned", "kicked", "home-blocked", "off-the-list", "channel-deleted"],
)
def test_someone_who_loses_access_is_dropped(client: TestClient, lose, private):
    user_id, _, channel_id, session = _in_voice(client, private=private)
    session_id = session["session_id"]
    assert _check(client, session_id, user_id) == []

    lose(user_id, channel_id)

    [dropped] = _check(client, session_id, user_id)
    assert (dropped["user_id"], dropped["session_id"]) == (user_id, session_id)
    status = api_initializer.voice_session_manager.get_session_status(session_id)
    assert not any(p["is_connected"] for p in status["participants"])


def test_a_token_issued_before_a_ban_is_refused(client: TestClient):
    user_id, _, _, session = _in_voice(client)
    _ban(user_id)

    reply = _signed(
        client, "/consume-join-token", {"join_token": session["join_token"]}
    )

    assert reply.status_code == 401, reply.text


def test_checking_participants_needs_the_signature(client: TestClient):
    reply = client.post(f"{INTERNAL}/participants/check", json={"participants": []})
    assert reply.status_code == 401
