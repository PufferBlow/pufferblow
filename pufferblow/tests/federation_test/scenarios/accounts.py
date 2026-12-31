"""Across two servers: approving a follower, a changed profile reaching them, and a follow each way."""

from __future__ import annotations

import re
import time

import httpx
from common import INSTANCE_A, INSTANCE_B, Reporter
from topology import ALICE, BOB


def _post(path: str, base: str, **body) -> httpx.Response:
    response = httpx.post(f"{base}{path}", json=body, timeout=15.0)
    time.sleep(2.0)
    return response


def _collection(user, name: str) -> list[str]:
    return (
        httpx.get(
            f"{user.base_url}/ap/users/{user.user_id}/{name}",
            params={"page": 1},
            timeout=5.0,
        )
        .json()
        .get("orderedItems", [])
    )


def run(reporter: Reporter) -> None:
    reporter.section("Accounts — a follower waits for approval")
    reply = httpx.put(
        f"{INSTANCE_B}/api/v1/federation/followers/approval",
        json={"auth_token": BOB.auth_token, "required": True},
        timeout=10.0,
    )
    reporter.check("bob decides who follows", reply.status_code == 200, reply.text)
    _post(
        "/api/v1/federation/follow",
        INSTANCE_A,
        auth_token=ALICE.auth_token,
        remote_handle=BOB.handle,
    )
    reporter.check(
        "alice is not a follower yet",
        ALICE.actor_uri() not in _collection(BOB, "followers"),
    )
    reply = _post(
        "/api/v1/federation/followers/requests",
        INSTANCE_B,
        auth_token=BOB.auth_token,
        actor=ALICE.actor_uri(),
        approve=True,
    )
    reporter.check("bob approves alice", reply.status_code == 200, reply.text)
    reporter.check(
        "alice follows bob", ALICE.actor_uri() in _collection(BOB, "followers")
    )
    reporter.check(
        "alice's server heard", BOB.actor_uri() in _collection(ALICE, "following")
    )

    reporter.section("Accounts — a changed profile reaches the other server")
    about = f"changed at {int(time.time())}"
    httpx.put(
        f"{INSTANCE_B}/api/v1/users/profile",
        json={"auth_token": BOB.auth_token, "about": about},
        timeout=10.0,
    )
    time.sleep(3.0)
    listed = httpx.get(
        f"{INSTANCE_A}/api/v1/users/list",
        params={"auth_token": ALICE.auth_token},
        timeout=10.0,
    )
    reporter.check("alice's server shows the new text", about in listed.text)

    picture = re.search(r'"avatar_url":\s*"(/api/v1/remote-file\?[^"]+)"', listed.text)
    reporter.check(
        "bob's picture has an address on alice's server", picture is not None
    )
    if picture:
        fetched = httpx.get(f"{INSTANCE_A}{picture.group(1)}", timeout=30.0)
        reporter.check(
            "alice's server fetches bob's picture",
            fetched.status_code == 200
            and fetched.headers["content-type"].startswith("image/"),
            f"{fetched.status_code} {fetched.headers.get('content-type')}",
        )

    _post(
        "/api/v1/federation/unfollow",
        INSTANCE_A,
        auth_token=ALICE.auth_token,
        remote_handle=BOB.handle,
    )
    httpx.put(
        f"{INSTANCE_B}/api/v1/federation/followers/approval",
        json={"auth_token": BOB.auth_token, "required": False},
        timeout=10.0,
    )
