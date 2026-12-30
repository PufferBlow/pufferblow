"""Admin routes: the blocked-IP list and the background-task controls."""

import uuid

from fastapi.testclient import TestClient

from pufferblow.core.bootstrap import api_initializer


def _owner_token() -> str:
    """The token of an instance owner (signing up through the API never makes one)."""
    user = api_initializer.user_manager.sign_up(
        username=f"owner_{uuid.uuid4().hex[:6]}", password="12345678", is_owner=True
    )
    return api_initializer.auth_token_manager.issue_session_tokens(
        user_id=str(user.user_id), origin_server=user.origin_server
    )["access_token"]


# ── blocked IPs ───────────────────────────────────────────────────


def test_the_blocked_list_starts_empty(client: TestClient):
    reply = client.post("/api/v1/blocked-ips/list", json={"auth_token": _owner_token()})

    assert reply.status_code == 200 and reply.json()["blocked_ips"] == []


def test_block_list_unblock_round_trip(client: TestClient):
    token = _owner_token()

    blocked = client.post(
        "/api/v1/blocked-ips/block",
        json={"auth_token": token, "ip": "203.0.113.7", "reason": "scraping"},
    )
    listed = client.post("/api/v1/blocked-ips/list", json={"auth_token": token}).json()[
        "blocked_ips"
    ]
    unblocked = client.post(
        "/api/v1/blocked-ips/unblock", json={"auth_token": token, "ip": "203.0.113.7"}
    )

    assert blocked.status_code == 201
    assert [entry["ip"] for entry in listed] == ["203.0.113.7"]
    assert unblocked.status_code == 200
    assert (
        client.post("/api/v1/blocked-ips/list", json={"auth_token": token}).json()[
            "blocked_ips"
        ]
        == []
    )


def test_blocking_the_same_address_twice_is_a_400(client: TestClient):
    token = _owner_token()
    body = {"auth_token": token, "ip": "203.0.113.8", "reason": "abuse"}
    client.post("/api/v1/blocked-ips/block", json=body)

    assert client.post("/api/v1/blocked-ips/block", json=body).status_code == 400


def test_unblocking_an_address_that_is_not_blocked_is_a_400(client: TestClient):
    reply = client.post(
        "/api/v1/blocked-ips/unblock",
        json={"auth_token": _owner_token(), "ip": "203.0.113.9"},
    )

    assert reply.status_code == 400


def test_something_that_is_not_an_ip_address_is_refused(client: TestClient):
    token = _owner_token()

    for bad in ("not-an-ip", "999.999.999.999", "1.2.3", "1.2.3.4/24"):
        reply = client.post(
            "/api/v1/blocked-ips/block",
            json={"auth_token": token, "ip": bad, "reason": "x"},
        )
        assert reply.status_code == 400, (bad, reply.text)
    assert (
        client.post("/api/v1/blocked-ips/list", json={"auth_token": token}).json()[
            "blocked_ips"
        ]
        == []
    )


def test_ipv6_is_accepted_and_stored_in_its_short_form(client: TestClient):
    token = _owner_token()

    reply = client.post(
        "/api/v1/blocked-ips/block",
        json={
            "auth_token": token,
            "ip": "2001:0db8:0000:0000:0000:0000:0000:0001",
            "reason": "x",
        },
    )
    listed = client.post("/api/v1/blocked-ips/list", json={"auth_token": token}).json()[
        "blocked_ips"
    ]

    assert reply.status_code == 201, reply.text
    assert [entry["ip"] for entry in listed] == ["2001:db8::1"]
    assert (
        client.post(
            "/api/v1/blocked-ips/block",
            json={"auth_token": token, "ip": "::1", "reason": "loopback"},
        ).status_code
        == 201
    )


def test_an_ordinary_member_cannot_touch_the_blocked_list(client: TestClient, account):
    for route, extra in (
        ("list", {}),
        ("block", {"ip": "203.0.113.10", "reason": "x"}),
        ("unblock", {"ip": "203.0.113.10"}),
    ):
        reply = client.post(
            f"/api/v1/blocked-ips/{route}",
            json={"auth_token": account.auth_token, **extra},
        )
        assert reply.status_code in (401, 403), (route, reply.status_code)


# ── background tasks ──────────────────────────────────────────────


def _register(name: str, func, **kwargs) -> None:
    api_initializer.background_tasks_manager.register_task(
        name, func, interval_minutes=60, **kwargs
    )


def test_status_lists_registered_tasks_with_readable_names(client: TestClient):
    _register("storage_cleanup", lambda: None)

    reply = client.post(
        "/api/v1/background-tasks/status", json={"auth_token": _owner_token()}
    )

    assert reply.status_code == 200, reply.text
    task = reply.json()["tasks"]["storage_cleanup"]
    assert (
        task["name"] == "Storage Cleanup"
        and task["enabled"] is True
        and task["last_run"] is None
    )


def test_running_an_async_task_counts_the_run(client: TestClient):
    ran = []

    async def job():
        ran.append(1)

    _register("demo_async", job)
    token = _owner_token()

    reply = client.post(
        "/api/v1/background-tasks/run",
        json={"auth_token": token, "task_id": "demo_async"},
    )

    assert reply.status_code == 200, reply.text
    assert ran == [1]
    task = client.post(
        "/api/v1/background-tasks/status", json={"auth_token": token}
    ).json()["tasks"]["demo_async"]
    assert task["last_run"] is not None


def test_running_a_plain_function_task_works_too(client: TestClient):
    ran = []
    _register("demo_sync", lambda: ran.append(1))

    reply = client.post(
        "/api/v1/background-tasks/run",
        json={"auth_token": _owner_token(), "task_id": "demo_sync"},
    )

    assert reply.status_code == 200, reply.text
    assert ran == [1]


def test_a_task_that_receives_keyword_arguments_gets_them(client: TestClient):
    seen = {}
    _register("demo_kwargs", lambda **kw: seen.update(kw), greeting="hi")

    reply = client.post(
        "/api/v1/background-tasks/run",
        json={"auth_token": _owner_token(), "task_id": "demo_kwargs"},
    )

    assert reply.status_code == 200, reply.text
    assert seen == {"greeting": "hi"}


def test_a_failing_task_is_a_400_and_unknown_one_is_refused(client: TestClient):
    def boom():
        raise RuntimeError("nope")

    _register("demo_boom", boom)
    token = _owner_token()

    failed = client.post(
        "/api/v1/background-tasks/run",
        json={"auth_token": token, "task_id": "demo_boom"},
    )
    unknown = client.post(
        "/api/v1/background-tasks/run",
        json={"auth_token": token, "task_id": "no_such_task"},
    )

    assert failed.status_code == 400
    assert unknown.status_code >= 400


def test_a_task_can_be_disabled_and_enabled(client: TestClient):
    _register("demo_toggle", lambda: None)
    token = _owner_token()

    off = client.post(
        "/api/v1/background-tasks/toggle",
        json={"auth_token": token, "task_id": "demo_toggle", "enabled": False},
    )
    status = client.post(
        "/api/v1/background-tasks/status", json={"auth_token": token}
    ).json()["tasks"]["demo_toggle"]
    on = client.post(
        "/api/v1/background-tasks/toggle",
        json={"auth_token": token, "task_id": "demo_toggle", "enabled": True},
    )

    assert off.json()["enabled"] is False and status["enabled"] is False
    assert on.json()["enabled"] is True


def test_toggling_an_unknown_task_is_a_404(client: TestClient):
    reply = client.post(
        "/api/v1/background-tasks/toggle",
        json={"auth_token": _owner_token(), "task_id": "no_such_task", "enabled": True},
    )

    assert reply.status_code == 404


def test_an_ordinary_member_cannot_use_the_task_controls(client: TestClient, account):
    for route, extra in (
        ("status", {}),
        ("run", {"task_id": "x"}),
        ("toggle", {"task_id": "x", "enabled": True}),
    ):
        reply = client.post(
            f"/api/v1/background-tasks/{route}",
            json={"auth_token": account.auth_token, **extra},
        )
        assert reply.status_code in (401, 403), (route, reply.status_code)
