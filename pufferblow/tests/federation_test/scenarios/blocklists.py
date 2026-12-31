"""Block lists: A shares its own, B reads it over a signed request and picks from it."""

from __future__ import annotations

import httpx
from common import INSTANCE_A, INSTANCE_B, Reporter
from topology import ADMIN_A, ADMIN_B

HOST_A = INSTANCE_A.split("://", 1)[1]
BAD = "suspicious.example"


def _share(sharing: str) -> None:
    httpx.put(
        f"{INSTANCE_A}/api/v1/federation/blocklist-sharing",
        json={"auth_token": ADMIN_A.auth_token, "sharing": sharing},
        timeout=15.0,
    ).raise_for_status()


def _view() -> httpx.Response:
    return httpx.get(
        f"{INSTANCE_B}/api/v1/federation/peers/{HOST_A}/blocklist",
        params={"auth_token": ADMIN_B.auth_token},
        timeout=15.0,
    )


def run(reporter: Reporter) -> None:
    reporter.section("Block lists — one server reads and takes from another's")
    httpx.post(
        f"{INSTANCE_A}/api/v1/federation/peers",
        json={
            "auth_token": ADMIN_A.auth_token,
            "host": BAD,
            "status": "blocked",
            "reasons": ["spam"],
            "note": "a note that stays here",
        },
        timeout=15.0,
    )

    refused = _view()
    reporter.check(
        "a private list is not shown", refused.status_code == 404, refused.text
    )

    _share("federating")
    unsigned = httpx.get(f"{INSTANCE_A}/ap/blocklist", timeout=15.0)
    reporter.check("an unsigned request is not shown it", unsigned.status_code == 404)

    seen = _view()
    blocks = {b["host"]: b for b in seen.json().get("blocks", [])}
    reporter.check(
        "a server it federates with reads it by signing",
        blocks.get(BAD, {}).get("reasons") == ["spam"],
        seen.text,
    )
    reporter.check("the note is not shared", "stays here" not in seen.text, seen.text)

    adopted = httpx.post(
        f"{INSTANCE_B}/api/v1/federation/peers/adopt",
        json={
            "auth_token": ADMIN_B.auth_token,
            "source": HOST_A,
            "blocks": [{"host": BAD, "reasons": ["spam"]}],
        },
        timeout=15.0,
    )
    reporter.check(
        "the chosen host is blocked",
        adopted.json().get("added") == [BAD],
        adopted.text,
    )
    again = _view().json()["blocks"]
    reporter.check(
        "it then shows as blocked here",
        any(b["host"] == BAD and b["blocked_here"] for b in again),
        str(again),
    )
    _share("private")
