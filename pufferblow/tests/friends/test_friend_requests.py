"""Friend graph: requests, accepting, rejecting, unfriending and request blocks."""

import pytest
from fastapi.testclient import TestClient

from pufferblow.core.bootstrap import api_initializer
from pufferblow.realtime.protocol.events import FRIENDS_CHANGED

base = "/api/v1/friends"


def _send(client: TestClient, sender, target_user_id: str):
    return client.post(
        f"{base}/requests",
        params={"auth_token": sender.auth_token},
        json={"target_user_id": target_user_id},
    )


def _befriend(client: TestClient, a, b) -> str:
    sent = _send(client, a, b.user_id)
    assert sent.status_code == 201, sent.text
    friendship_id = sent.json()["friendship"]["friendship_id"]
    accepted = client.post(
        f"{base}/requests/{friendship_id}/accept", params={"auth_token": b.auth_token}
    )
    assert accepted.status_code == 200, accepted.text
    return friendship_id


def test_a_request_shows_up_as_outgoing_for_the_sender_and_incoming_for_the_target(
    client: TestClient, make_account
):
    alice, bob = make_account("alice"), make_account("bob")

    sent = _send(client, alice, bob.user_id)

    assert sent.status_code == 201
    assert sent.json()["friendship"]["status"] == "pending"
    alice_requests = client.get(
        f"{base}/requests", params={"auth_token": alice.auth_token}
    ).json()
    bob_requests = client.get(
        f"{base}/requests", params={"auth_token": bob.auth_token}
    ).json()
    assert len(alice_requests["outgoing"]) == 1 and alice_requests["incoming"] == []
    assert len(bob_requests["incoming"]) == 1 and bob_requests["outgoing"] == []


def test_a_request_can_name_the_target_by_username(client: TestClient, make_account):
    alice, bob = make_account("alice"), make_account("bob")

    sent = client.post(
        f"{base}/requests",
        params={"auth_token": alice.auth_token},
        json={"target_username": bob.username},
    )

    assert sent.status_code == 201, sent.text


def test_an_unknown_username_is_a_404_and_no_target_is_a_400(
    client: TestClient, make_account
):
    alice = make_account("alice")

    unknown = client.post(
        f"{base}/requests",
        params={"auth_token": alice.auth_token},
        json={"target_username": "nobody_here"},
    )
    nothing = client.post(
        f"{base}/requests", params={"auth_token": alice.auth_token}, json={}
    )

    assert unknown.status_code == 404
    assert nothing.status_code == 400


def test_you_cannot_befriend_yourself(client: TestClient, make_account):
    alice = make_account("alice")

    assert _send(client, alice, alice.user_id).status_code == 400


def test_only_the_addressee_can_accept(client: TestClient, make_account):
    alice, bob = make_account("alice"), make_account("bob")
    friendship_id = _send(client, alice, bob.user_id).json()["friendship"][
        "friendship_id"
    ]

    by_sender = client.post(
        f"{base}/requests/{friendship_id}/accept",
        params={"auth_token": alice.auth_token},
    )
    by_target = client.post(
        f"{base}/requests/{friendship_id}/accept", params={"auth_token": bob.auth_token}
    )

    assert by_sender.status_code >= 400
    assert by_target.status_code == 200


def test_accepted_friends_list_each_other_and_can_unfriend(
    client: TestClient, make_account
):
    alice, bob = make_account("alice"), make_account("bob")
    _befriend(client, alice, bob)

    alice_friends = client.get(base, params={"auth_token": alice.auth_token}).json()[
        "friends"
    ]
    bob_friends = client.get(base, params={"auth_token": bob.auth_token}).json()[
        "friends"
    ]
    assert [f["other_user_id"] for f in alice_friends] == [bob.user_id]
    assert [f["other_user_id"] for f in bob_friends] == [alice.user_id]

    removed = client.delete(
        f"{base}/{bob.user_id}", params={"auth_token": alice.auth_token}
    )
    assert removed.json()["removed"] is True
    assert (
        client.get(base, params={"auth_token": bob.auth_token}).json()["friends"] == []
    )


def test_unfriending_a_stranger_is_harmless(client: TestClient, make_account):
    alice, bob = make_account("alice"), make_account("bob")

    reply = client.delete(
        f"{base}/{bob.user_id}", params={"auth_token": alice.auth_token}
    )

    assert reply.status_code == 200 and reply.json()["removed"] is False


def test_the_sender_can_cancel_and_the_target_can_reject(
    client: TestClient, make_account
):
    alice, bob, carol = (
        make_account("alice"),
        make_account("bob"),
        make_account("carol"),
    )
    cancelled = _send(client, alice, bob.user_id).json()["friendship"]["friendship_id"]
    rejected = _send(client, carol, bob.user_id).json()["friendship"]["friendship_id"]

    assert (
        client.delete(
            f"{base}/requests/{cancelled}", params={"auth_token": alice.auth_token}
        ).json()["deleted"]
        is True
    )
    assert (
        client.delete(
            f"{base}/requests/{rejected}", params={"auth_token": bob.auth_token}
        ).json()["deleted"]
        is True
    )
    assert (
        client.get(f"{base}/requests", params={"auth_token": bob.auth_token}).json()[
            "incoming"
        ]
        == []
    )


def test_a_stranger_cannot_cancel_someone_elses_request(
    client: TestClient, make_account
):
    alice, bob, mallory = (
        make_account("alice"),
        make_account("bob"),
        make_account("mallory"),
    )
    friendship_id = _send(client, alice, bob.user_id).json()["friendship"][
        "friendship_id"
    ]

    reply = client.delete(
        f"{base}/requests/{friendship_id}", params={"auth_token": mallory.auth_token}
    )

    assert reply.status_code >= 400
    assert (
        len(
            client.get(
                f"{base}/requests", params={"auth_token": bob.auth_token}
            ).json()["incoming"]
        )
        == 1
    )


def test_blocking_drops_the_pending_request_and_refuses_new_ones(
    client: TestClient, make_account
):
    alice, bob = make_account("alice"), make_account("bob")
    _send(client, alice, bob.user_id)

    blocked = client.post(
        f"{base}/blocks",
        params={"auth_token": bob.auth_token},
        json={"target_user_id": alice.user_id},
    )

    assert blocked.status_code == 201, blocked.text
    assert (
        client.get(f"{base}/requests", params={"auth_token": bob.auth_token}).json()[
            "incoming"
        ]
        == []
    )
    assert _send(client, alice, bob.user_id).status_code >= 400
    listed = client.get(f"{base}/blocks", params={"auth_token": bob.auth_token}).json()[
        "blocks"
    ]
    assert len(listed) == 1


def test_unblocking_lets_requests_through_again_and_is_idempotent(
    client: TestClient, make_account
):
    alice, bob = make_account("alice"), make_account("bob")
    client.post(
        f"{base}/blocks",
        params={"auth_token": bob.auth_token},
        json={"target_user_id": alice.user_id},
    )

    first = client.delete(
        f"{base}/blocks/{alice.user_id}", params={"auth_token": bob.auth_token}
    )
    second = client.delete(
        f"{base}/blocks/{alice.user_id}", params={"auth_token": bob.auth_token}
    )

    assert first.json()["removed"] is True and second.json()["removed"] is False
    assert _send(client, alice, bob.user_id).status_code == 201


def test_blocking_an_unknown_user_is_a_404(client: TestClient, make_account):
    bob = make_account("bob")

    reply = client.post(
        f"{base}/blocks",
        params={"auth_token": bob.auth_token},
        json={"target_user_id": "00000000-0000-0000-0000-000000000000"},
    )

    assert reply.status_code == 404


def test_every_friends_route_needs_a_valid_token(client: TestClient):
    assert client.get(base, params={"auth_token": "nope"}).status_code in (
        400,
        401,
        404,
    )
    assert client.get(
        f"{base}/requests", params={"auth_token": "nope"}
    ).status_code in (400, 401, 404)


@pytest.fixture
def announced(monkeypatch) -> list:
    """Every event the server publishes during the test."""
    events: list = []

    async def publish_all(batch):
        events.extend(batch)

    monkeypatch.setattr(api_initializer.event_publisher, "publish_all", publish_all)
    return events


def _told(events) -> list[tuple]:
    told = [
        (e.data["change"], e.target_user_id, e.data["user_id"], e.data["by"])
        for e in events
        if e.name == FRIENDS_CHANGED
    ]
    events.clear()
    return told


def test_both_people_are_told_when_a_request_is_sent_accepted_and_undone(
    client: TestClient, make_account, announced
):
    alice, bob = make_account("alice"), make_account("bob")
    a, b = str(alice.user_id), str(bob.user_id)

    friendship_id = _send(client, alice, bob.user_id).json()["friendship"][
        "friendship_id"
    ]
    assert _told(announced) == [("requested", a, b, a), ("requested", b, a, a)]

    client.post(
        f"{base}/requests/{friendship_id}/accept", params={"auth_token": bob.auth_token}
    )
    assert _told(announced) == [("accepted", b, a, b), ("accepted", a, b, b)]

    client.delete(f"{base}/{bob.user_id}", params={"auth_token": alice.auth_token})
    assert _told(announced) == [("removed", a, b, a), ("removed", b, a, a)]


def test_declining_a_request_tells_both_people(
    client: TestClient, make_account, announced
):
    alice, bob = make_account("alice"), make_account("bob")
    a, b = str(alice.user_id), str(bob.user_id)
    friendship_id = _send(client, alice, bob.user_id).json()["friendship"][
        "friendship_id"
    ]
    announced.clear()

    client.delete(
        f"{base}/requests/{friendship_id}", params={"auth_token": bob.auth_token}
    )

    assert _told(announced) == [("removed", b, a, b), ("removed", a, b, b)]


def test_nobody_is_told_when_nothing_changed(
    client: TestClient, make_account, announced
):
    alice, bob = make_account("alice"), make_account("bob")
    _befriend(client, alice, bob)
    announced.clear()

    _send(client, alice, bob.user_id)
    client.delete(
        f"{base}/{make_account('carol').user_id}",
        params={"auth_token": alice.auth_token},
    )

    assert _told(announced) == []
