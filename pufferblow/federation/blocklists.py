"""Reading another instance's block list.

Everything in it is somebody else's word: hosts are checked, reasons are kept to our own list, and nothing is
applied. The owner picks what to take.
"""

from __future__ import annotations

import json
import socket
from collections.abc import Callable
from datetime import datetime

from pufferblow.database.mixins.federation_mixin import MAX_SHARED_BLOCKS
from pufferblow.federation.nodeinfo import (
    Signer,
    assert_public,
    private_federation_allowed,
    public_request,
)
from pufferblow.federation.peers import BLOCK_REASONS, PeerError, normalize_host

#: Room for a full list.
MAX_LIST_BYTES = 2_000_000


async def fetch_blocklist(
    host: str, *, is_local: Callable[[str], bool], signer: Signer | None
) -> list[dict] | None:
    """The blocks ``host`` shows us, or None if it shows none (not shared, down, or not making sense).

    Raises :class:`~pufferblow.federation.nodeinfo.UnsafeHost` for an address that is not fetched.
    """
    assert_public(host, socket.getaddrinfo, None)
    lab = private_federation_allowed() and host.split(":")[0] in {
        "localhost",
        "127.0.0.1",
    }
    try:
        _, body = await public_request(
            "GET",
            f"{'http' if lab else 'https'}://{host}/ap/blocklist",
            headers={"Accept": "application/json"},
            signer=signer,
            max_bytes=MAX_LIST_BYTES,
        )
        entries = json.loads(body)["blocks"]
        return clean_blocklist(entries, is_local=is_local)
    except Exception:  # a peer that is down, slow, odd or hostile just gives nothing
        return None


def clean_blocklist(entries: list, *, is_local: Callable[[str], bool]) -> list[dict]:
    """Only well-formed entries for other people's hosts, one each."""
    blocks: dict[str, dict] = {}
    for entry in entries[:MAX_SHARED_BLOCKS]:
        if not isinstance(entry, dict) or not isinstance(entry.get("host"), str):
            continue
        try:
            host = normalize_host(entry["host"])
        except PeerError:
            continue
        if is_local(host):
            continue
        reasons = entry.get("reasons")
        reasons = reasons if isinstance(reasons, list) else []
        blocks[host] = {
            "host": host,
            "reasons": list(
                dict.fromkeys(r if r in BLOCK_REASONS else "other" for r in reasons)
            ),
            "blocked_at": _date(entry.get("blocked_at")),
        }
    return list(blocks.values())


def _date(value: object) -> str | None:
    try:
        return datetime.fromisoformat(value).isoformat()
    except (TypeError, ValueError):
        return None
