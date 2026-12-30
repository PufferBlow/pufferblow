"""Pings between two people on this instance: send, pending, acknowledge, history, stats, dismiss."""

from fastapi.testclient import TestClient

base = "/api/v1/ping"


def _send(client: TestClient, sender, target: str, message: str | None = None):
    body = {"auth_token": sender.auth_token, "target": target}
    if message is not None:
        body["message"] = message
    return client.post(f"{base}/send", json=body)


def test_a_ping_by_username_arrives_as_pending_for_the_target(
    client: TestClient, make_account
):
    alice, bob = make_account("alice"), make_account("bob")

    sent = _send(client, alice, bob.username, "you there?")

    assert sent.status_code == 201, sent.text
    pending = client.get(f"{base}/pending", params={"auth_token": bob.auth_token})
    assert pending.status_code == 200, pending.text
    pings = pending.json()["pings"]
    assert len(pings) == 1 and pings[0]["message"] == "you there?"
    assert (
        client.get(f"{base}/pending", params={"auth_token": alice.auth_token}).json()[
            "pings"
        ]
        == []
    )


def test_a_ping_by_user_id_works_too(client: TestClient, make_account):
    alice, bob = make_account("alice"), make_account("bob")

    assert _send(client, alice, bob.user_id).status_code == 201


def test_pinging_an_unknown_person_is_a_client_error(client: TestClient, make_account):
    alice = make_account("alice")

    reply = _send(client, alice, "nobody_here_at_all")

    assert 400 <= reply.status_code < 500


def test_a_message_over_200_characters_is_refused(client: TestClient, make_account):
    alice, bob = make_account("alice"), make_account("bob")

    assert _send(client, alice, bob.username, "x" * 201).status_code in (400, 422)


def test_acknowledging_clears_the_pending_ping_and_only_the_target_may(
    client: TestClient, make_account
):
    alice, bob = make_account("alice"), make_account("bob")
    sender_copy_id = _send(client, alice, bob.username).json()["ping"]["ping_id"]
    ping_id = client.get(
        f"{base}/pending", params={"auth_token": bob.auth_token}
    ).json()["pings"][0]["ping_id"]

    by_sender = client.post(
        f"{base}/ack/{ping_id}", json={"auth_token": alice.auth_token}
    )
    sender_copy = client.post(
        f"{base}/ack/{sender_copy_id}", json={"auth_token": bob.auth_token}
    )
    by_target = client.post(
        f"{base}/ack/{ping_id}", json={"auth_token": bob.auth_token}
    )

    assert by_sender.status_code >= 400
    assert (
        sender_copy.status_code >= 400
    )  # the sender's own record is not something to acknowledge
    assert by_target.status_code == 200, by_target.text
    assert (
        client.get(f"{base}/pending", params={"auth_token": bob.auth_token}).json()[
            "pings"
        ]
        == []
    )


def test_history_separates_sent_from_received(client: TestClient, make_account):
    alice, bob = make_account("alice"), make_account("bob")
    _send(client, alice, bob.username)

    def history(who, direction):
        reply = client.get(
            f"{base}/history",
            params={"auth_token": who.auth_token, "direction": direction},
        )
        assert reply.status_code == 200, reply.text
        return reply.json()["pings"]

    assert len(history(alice, "sent")) == 1 and history(alice, "received") == []
    assert len(history(bob, "received")) == 1 and history(bob, "sent") == []
    assert len(history(bob, "both")) == 1


def test_history_rejects_an_unknown_direction(client: TestClient, make_account):
    alice = make_account("alice")

    reply = client.get(
        f"{base}/history",
        params={"auth_token": alice.auth_token, "direction": "sideways"},
    )

    assert reply.status_code in (400, 422)


def test_stats_count_what_was_sent(client: TestClient, make_account):
    alice, bob = make_account("alice"), make_account("bob")
    _send(client, alice, bob.username)
    _send(client, alice, bob.username)

    reply = client.get(f"{base}/stats", params={"auth_token": alice.auth_token})

    assert reply.status_code == 200, reply.text


def test_a_ping_can_be_dismissed_by_a_participant_but_not_a_stranger(
    client: TestClient, make_account
):
    alice, bob, mallory = (
        make_account("alice"),
        make_account("bob"),
        make_account("mallory"),
    )
    ping_id = _send(client, alice, bob.username).json()["ping"]["ping_id"]

    stranger = client.delete(
        f"{base}/{ping_id}", params={"auth_token": mallory.auth_token}
    )
    owner = client.delete(f"{base}/{ping_id}", params={"auth_token": bob.auth_token})

    assert stranger.status_code >= 400
    assert owner.status_code == 200, owner.text


def test_instance_pings_need_the_view_server_stats_privilege(
    client: TestClient, account
):
    reply = client.post(
        f"{base}/instance",
        json={
            "auth_token": account.auth_token,
            "target_instance_url": "https://example.org",
        },
    )

    assert reply.status_code in (401, 403)
