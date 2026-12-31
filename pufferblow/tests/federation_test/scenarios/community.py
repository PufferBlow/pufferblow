"""The server as a community: found, followed, left, decided on by a moderator, and removed from.

Instance A is the community; a person on instance B follows it, standing in for someone on other software.
"""

from __future__ import annotations

import time

import httpx
from common import INSTANCE_A, Reporter
from topology import ADMIN_A, BOB, DAVE

COMMUNITY = f"{INSTANCE_A}/ap/community"
ADDRESS = f"community@{INSTANCE_A.split('://', 1)[1]}"


def _switch(enabled: bool) -> httpx.Response:
    return httpx.put(
        f"{INSTANCE_A}/api/v1/federation/community",
        json={"auth_token": ADMIN_A.auth_token, "enabled": enabled},
        timeout=15.0,
    )


def _join_mode(mode: str) -> httpx.Response:
    return httpx.put(
        f"{INSTANCE_A}/api/v1/system/server-info",
        json={"auth_token": ADMIN_A.auth_token, "join_mode": mode},
        timeout=15.0,
    )


def _ask(user, action: str) -> httpx.Response:
    response = httpx.post(
        f"{user.base_url}/api/v1/federation/{action}",
        json={"auth_token": user.auth_token, "remote_handle": ADDRESS},
        timeout=15.0,
    )
    time.sleep(2.0)  # the question and the answer are both queued deliveries
    return response


def _members() -> int:
    return httpx.get(f"{COMMUNITY}/followers", timeout=5.0).json()["totalItems"]


def _follows(user) -> bool:
    page = httpx.get(
        f"{user.base_url}/ap/users/{user.user_id}/following",
        params={"page": 1},
        timeout=5.0,
    ).json()
    return COMMUNITY in page.get("orderedItems", [])


def _pending() -> list[dict]:
    return httpx.get(
        f"{INSTANCE_A}/api/v1/server/join-requests",
        params={"auth_token": ADMIN_A.auth_token, "status": "pending"},
        timeout=10.0,
    ).json()["requests"]


def run(reporter: Reporter) -> None:
    reporter.section("Community — off until the owner turns it on")
    closed = httpx.get(COMMUNITY, timeout=5.0)
    reporter.check("no community before it is on", closed.status_code == 404)
    reply = _switch(True)
    reporter.check("the owner turns it on", reply.status_code == 200, reply.text)
    group = httpx.get(COMMUNITY, timeout=5.0).json()
    reporter.check("it is a Group", group.get("type") == "Group", str(group))

    reporter.section("Community — follow and leave")
    before = _members()
    reply = _ask(BOB, "follow")
    reporter.check("bob follows the community", reply.status_code == 200, reply.text)
    reporter.check("bob is counted as a member", _members() == before + 1)
    reporter.check("bob's server has the follow", _follows(BOB))
    listed = httpx.get(f"{COMMUNITY}/followers", timeout=5.0).json()
    reporter.check("a stranger sees no names", "orderedItems" not in listed)
    _ask(BOB, "unfollow")
    reporter.check("bob has left", _members() == before)

    reporter.section("Community — a moderator decides")
    reply = _join_mode("request")
    reporter.check("joining needs approval", reply.status_code == 200, reply.text)
    _ask(DAVE, "follow")
    waiting = _pending()
    reporter.check("dave waits for a moderator", len(waiting) == 1, str(waiting))
    reporter.check("dave is not counted yet", _members() == before)
    if waiting:
        reply = httpx.post(
            f"{INSTANCE_A}/api/v1/server/join-requests/{waiting[0]['request_id']}/approve",
            json={"auth_token": ADMIN_A.auth_token},
            timeout=15.0,
        )
        reporter.check("the moderator approves", reply.status_code == 200, reply.text)
        time.sleep(2.0)
        reporter.check("dave is a member", _members() == before + 1)

        reporter.section("Community — removal reaches the other server")
        reply = httpx.post(
            f"{INSTANCE_A}/api/v1/server/members/{waiting[0]['user_id']}/kick",
            json={"auth_token": ADMIN_A.auth_token},
            timeout=15.0,
        )
        reporter.check(
            "the moderator removes dave", reply.status_code == 200, reply.text
        )
        time.sleep(2.0)
        reporter.check("dave is no longer counted", _members() == before)
        reporter.check("dave's server dropped the follow", not _follows(DAVE))

    _join_mode("open")
    _switch(False)
