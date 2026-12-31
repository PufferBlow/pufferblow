"""Federation admin: the mode, the peers, and the rules for each.

Admins (and the owner) decide which instances this one federates with. See
``pufferblow/federation/peers.py`` for what the modes, statuses and switches mean.
"""

from __future__ import annotations

from fastapi import APIRouter, Body
from fastapi.concurrency import run_in_threadpool
from loguru import logger

from pufferblow.api.dependencies import require_server_owner
from pufferblow.api.schemas import AdoptedBlock
from pufferblow.core.bootstrap import api_initializer
from pufferblow.core.errors import ApiError, ErrorCode
from pufferblow.federation.blocklists import fetch_blocklist
from pufferblow.federation.nodeinfo import UnsafeHost, fetch_peer_info
from pufferblow.federation.peers import (
    BLOCK_REASONS,
    MODES,
    STATUSES,
    PeerError,
    normalize_host,
    validate_block,
)
from pufferblow.services.audit.recorder import changes_between, record

router = APIRouter(prefix="/api/v1/federation")

MAX_IMPORT = 500


def _bad(exc: PeerError) -> ApiError:
    return ApiError(
        ErrorCode.VALIDATION_FIELD_RANGE, message=str(exc), details={"field": exc.field}
    )


def _host(value: str) -> str:
    try:
        return normalize_host(value)
    except PeerError as exc:
        raise _bad(exc) from exc


def _audit(action: str, user_id: str, title: str, description: str, **meta) -> None:
    record(
        api_initializer.database_handler, action, user_id, title, description, **meta
    )


def _block_details(status: str, reasons: list[str] | None, note: str | None) -> dict:
    """``reasons`` and ``note`` to store with this status: required for a block, ignored otherwise."""
    if status != "blocked":
        return {}
    try:
        reasons, note = validate_block(reasons, note)
    except PeerError as exc:
        raise _bad(exc) from exc
    return {"reasons": reasons, "note": note}


async def _cut_off(host: str) -> None:
    """Close what a newly blocked server's people have open. From then on ``membership_error`` refuses them."""
    for user_id in api_initializer.database_handler.user_ids_from_host(host):
        await api_initializer.websockets_manager.disconnect_user(user_id)


def _counts(peers: list[dict]) -> dict[str, int]:
    return {
        status: sum(1 for p in peers if p["status"] == status) for status in STATUSES
    }


def _require_peer(host: str) -> dict:
    peer = api_initializer.database_handler.get_peer(host)
    if peer is None:
        raise ApiError(
            ErrorCode.RESOURCE_NOT_FOUND,
            message=f"No peer {host}.",
            details={"host": host},
        )
    return peer


@router.get("/deliveries", status_code=200)
def list_deliveries_route(auth_token: str, status: str | None = None, limit: int = 50):
    """Outgoing activities: how many are waiting, delivered or given up, and the newest of them.

    ``status`` is ``pending``, ``delivered`` or ``failed``. Message contents are never included.
    """
    require_server_owner(auth_token)
    database = api_initializer.database_handler
    rows = database.list_deliveries(status=status, limit=max(1, min(limit, 200)))
    return {
        "status_code": 200,
        "counts": database.count_deliveries(),
        "deliveries": [
            {
                "activity_type": row.activity_type,
                "inbox_url": row.inbox_url,
                "status": row.status,
                "attempts": row.attempts,
                "last_error": row.last_error,
                "created_at": row.created_at.isoformat(),
                "next_attempt_at": (
                    row.next_attempt_at.isoformat() if row.status == "pending" else None
                ),
            }
            for row in rows
        ],
    }


@router.get("/peers", status_code=200)
def list_peers_route(auth_token: str):
    """The federation mode, every peer, and how many are in each status."""
    require_server_owner(auth_token)
    database = api_initializer.database_handler
    peers = database.list_peers()
    return {
        "status_code": 200,
        "mode": database.get_federation_mode(),
        "modes": list(MODES),
        "counts": _counts(peers),
        "block_reasons": list(BLOCK_REASONS),
        "blocklist_sharing": database.get_blocklist_sharing(),
        "peers": peers,
    }


@router.put("/mode", status_code=200)
def set_mode_route(
    auth_token: str = Body(..., embed=True), mode: str = Body(..., embed=True)
):
    """Set the federation mode: ``open``, ``allowlist`` or ``closed``."""
    user_id = require_server_owner(auth_token)
    before = api_initializer.database_handler.get_federation_mode()
    try:
        api_initializer.database_handler.set_federation_mode(mode)
    except PeerError as exc:
        raise _bad(exc) from exc
    _audit(
        "federation_mode_changed",
        user_id,
        f"Federation mode set to {mode}",
        f"The federation mode is now '{mode}'.",
        changes=changes_between({"mode": before}, {"mode": mode}, ["mode"]),
        mode=mode,
    )
    return {"status_code": 200, "mode": mode}


@router.put("/blocklist-sharing", status_code=200)
def set_blocklist_sharing_route(
    auth_token: str = Body(..., embed=True), sharing: str = Body(..., embed=True)
):
    """Who may read the block list: ``private`` (the default), ``federating`` or ``public``."""
    user_id = require_server_owner(auth_token)
    database = api_initializer.database_handler
    before = database.get_blocklist_sharing()
    try:
        database.set_blocklist_sharing(sharing)
    except PeerError as exc:
        raise _bad(exc) from exc
    _audit(
        "blocklist_sharing_changed",
        user_id,
        f"Block list sharing set to {sharing}",
        f"The block list is now '{sharing}'.",
        changes=changes_between({"sharing": before}, {"sharing": sharing}, ["sharing"]),
        sharing=sharing,
    )
    return {"status_code": 200, "sharing": sharing}


@router.post("/peers", status_code=201)
async def add_peer_route(
    auth_token: str = Body(..., embed=True),
    host: str = Body(..., embed=True),
    status: str = Body("federating", embed=True),
    reasons: list[str] | None = Body(None, embed=True),
    note: str | None = Body(None, embed=True),
):
    """Add an instance by hand (approving it, by default). 409 if it is already a peer.

    Blocking needs ``reasons``; ``note`` is the owner's own and is never shared.
    """
    user_id = require_server_owner(auth_token)
    clean = _host(host)
    database = api_initializer.database_handler
    block = _block_details(status, reasons, note)
    try:
        peer, created = database.upsert_peer(
            clean, status, added_by=str(user_id), **block
        )
    except PeerError as exc:
        raise _bad(exc) from exc
    if not created:
        raise ApiError(
            ErrorCode.RESOURCE_CONFLICT,
            message=f"{clean} is already a peer.",
            details={"host": clean, "status": peer["status"]},
        )
    _audit(
        "peer_added",
        user_id,
        f"Peer {clean} added",
        f"{clean} was added as {status}.",
        host=clean,
        status=status,
        reasons=block.get("reasons"),
    )
    if status == "blocked":
        await _cut_off(clean)
    return {"status_code": 201, "peer": peer}


@router.put("/peers/{host}/status", status_code=200)
async def set_peer_status_route(
    host: str,
    auth_token: str = Body(..., embed=True),
    status: str = Body(..., embed=True),
    reasons: list[str] | None = Body(None, embed=True),
    note: str | None = Body(None, embed=True),
):
    """Accept (``federating``), ``limited``, ``blocked`` or ``pending`` for a peer.

    Blocking needs ``reasons``. Blocking a blocked peer again replaces them.
    """
    user_id = require_server_owner(auth_token)
    clean = _host(host)
    before = _require_peer(clean)
    try:
        block = _block_details(status, reasons, note)
        peer = api_initializer.database_handler.set_peer_status(clean, status, **block)
    except PeerError as exc:
        raise _bad(exc) from exc
    _audit(
        "peer_status_changed",
        user_id,
        f"Peer {clean} set to {status}",
        f"{clean} is now {status}.",
        changes=changes_between(before, peer, ["status", "block_reasons"]),
        host=clean,
        status=status,
    )
    if status == "blocked":
        await _cut_off(clean)
    return {"status_code": 200, "peer": peer}


@router.put("/peers/{host}/policy", status_code=200)
def set_peer_policy_route(
    host: str,
    auth_token: str = Body(..., embed=True),
    policy: dict = Body(..., embed=True),
):
    """Set some of a peer's switches: ``media``, ``voice``, ``discover`` (true or false)."""
    user_id = require_server_owner(auth_token)
    clean = _host(host)
    before = _require_peer(clean)
    try:
        peer = api_initializer.database_handler.set_peer_policy(clean, policy)
    except PeerError as exc:
        raise _bad(exc) from exc
    _audit(
        "peer_policy_changed",
        user_id,
        f"Policy for {clean} changed",
        f"Switches changed for {clean}.",
        changes=changes_between(before["policy"], peer["policy"], list(policy)),
        host=clean,
        policy=policy,
    )
    return {"status_code": 200, "peer": peer}


@router.delete("/peers/{host}", status_code=200)
def delete_peer_route(host: str, auth_token: str):
    """Forget a peer. If it federates again later it is treated as new.

    409 while it is blocked: forgetting it would lift the block without saying so.
    """
    user_id = require_server_owner(auth_token)
    clean = _host(host)
    if _require_peer(clean)["status"] == "blocked":
        raise ApiError(
            ErrorCode.RESOURCE_CONFLICT,
            message=f"{clean} is blocked. Unblock it before removing it.",
            details={"host": clean},
        )
    api_initializer.database_handler.delete_peer(clean)
    _audit(
        "peer_removed",
        user_id,
        f"Peer {clean} removed",
        f"{clean} was removed.",
        host=clean,
    )
    return {"status_code": 200, "removed": True}


@router.post("/peers/{host}/refresh", status_code=200)
async def refresh_peer_route(host: str, auth_token: str = Body(..., embed=True)):
    """Ask the peer what it is (software, version, users) and keep the answer. Never sends anything to a private address."""
    await run_in_threadpool(require_server_owner, auth_token)
    clean = _host(host)
    _require_peer(clean)
    try:
        info = await fetch_peer_info(clean)
    except UnsafeHost as exc:
        raise ApiError(
            ErrorCode.VALIDATION_FIELD_RANGE,
            message=str(exc),
            details={"field": "host"},
        ) from exc
    if info is None:
        return {
            "status_code": 200,
            "found": False,
            "peer": api_initializer.database_handler.get_peer(clean),
        }
    peer = api_initializer.database_handler.set_peer_info(
        clean, software=info["software"], version=info["version"], users=info["users"]
    )
    return {"status_code": 200, "found": True, "peer": peer}


@router.post("/peers/import", status_code=200)
async def import_peers_route(
    auth_token: str = Body(..., embed=True),
    hosts: list[str] = Body(..., embed=True),
    status: str = Body("blocked", embed=True),
    reasons: list[str] | None = Body(None, embed=True),
    note: str | None = Body(None, embed=True),
):
    """Add a list of hosts with one status (a shared blocklist, usually). Hosts already known keep what they have.

    Blocking needs ``reasons``, which apply to every host added.

    Returns what was added, what was skipped because it was already a peer, and what was not a valid host.
    """
    user_id = require_server_owner(auth_token)
    if status not in STATUSES:
        raise ApiError(
            ErrorCode.VALIDATION_FIELD_RANGE,
            message=f"status must be one of {list(STATUSES)}.",
            details={"field": "status"},
        )
    if len(hosts) > MAX_IMPORT:
        raise ApiError(
            ErrorCode.VALIDATION_FIELD_RANGE,
            message=f"Import at most {MAX_IMPORT} hosts at a time.",
            details={"field": "hosts", "max": MAX_IMPORT},
        )
    database = api_initializer.database_handler
    block = _block_details(status, reasons, note)
    added: list[str] = []
    skipped: list[str] = []
    invalid: list[str] = []
    for raw in dict.fromkeys(
        h.strip() for h in hosts if h and h.strip() and not h.strip().startswith("#")
    ):
        try:
            clean = normalize_host(raw)
        except PeerError:
            invalid.append(raw[:80])
            continue
        if clean in added or clean in skipped:
            continue
        _, created = database.upsert_peer(clean, status, added_by=str(user_id), **block)
        (added if created else skipped).append(clean)
    if added:
        _audit(
            "peers_imported",
            user_id,
            f"{len(added)} peers imported",
            f"{len(added)} hosts were added as {status}.",
            status=status,
            count=len(added),
            reasons=block.get("reasons"),
        )
    if status == "blocked":
        for host in added:
            await _cut_off(host)
    logger.info(
        f"Federation import by {user_id}: added={len(added)} skipped={len(skipped)} invalid={len(invalid)}"
    )
    return {"status_code": 200, "added": added, "skipped": skipped, "invalid": invalid}


@router.get("/peers/{host}/blocklist", status_code=200)
async def view_blocklist_route(host: str, auth_token: str):
    """Whom another instance blocks, if it shows us, and which of those are blocked here already.

    Nothing is taken from it: see ``/peers/adopt``.
    """
    await run_in_threadpool(require_server_owner, auth_token)
    clean = _host(host)
    activitypub = api_initializer.activitypub_manager
    try:
        blocks = await fetch_blocklist(
            clean,
            is_local=activitypub.peer_policy.is_local,
            signer=activitypub._fetch_signer(),
        )
    except UnsafeHost as exc:
        raise ApiError(
            ErrorCode.VALIDATION_FIELD_RANGE,
            message=str(exc),
            details={"field": "host"},
        ) from exc
    if blocks is None:
        raise ApiError(
            ErrorCode.RESOURCE_NOT_FOUND,
            message=f"{clean} does not show its block list.",
            details={"host": clean},
        )
    peers = await run_in_threadpool(api_initializer.database_handler.list_peers)
    blocked = {peer["host"] for peer in peers if peer["status"] == "blocked"}
    for block in blocks:
        block["blocked_here"] = block["host"] in blocked
    return {"status_code": 200, "host": clean, "blocks": blocks}


@router.post("/peers/adopt", status_code=200)
async def adopt_blocks_route(
    auth_token: str = Body(..., embed=True),
    source: str = Body(..., embed=True),
    blocks: list[AdoptedBlock] = Body(..., embed=True, max_length=MAX_IMPORT),
):
    """Block the chosen hosts from ``source``'s list, known here or not. Those already blocked are left as they are.

    Each needs reasons, usually theirs. A note is not shared between instances, so ``other`` gets one saying where
    it came from. Everything is checked before anything is blocked.
    """
    user_id = await run_in_threadpool(require_server_owner, auth_token)
    origin = _host(source)
    is_local = api_initializer.activitypub_manager.peer_policy.is_local
    chosen: dict[str, dict] = {}
    for block in blocks:
        host = _host(block.host)
        if is_local(host):
            raise _bad(PeerError("That is this instance."))
        note = block.note or (
            f"Adopted from {origin}" if "other" in block.reasons else None
        )
        chosen[host] = _block_details("blocked", block.reasons, note)

    database = api_initializer.database_handler
    added: list[str] = []
    skipped: list[str] = []
    for host, why in chosen.items():
        if database.adopt_block(
            host, **why, adopted_from=origin, added_by=str(user_id)
        ):
            added.append(host)
            await _cut_off(host)
        else:
            skipped.append(host)
    if added:
        _audit(
            "blocks_adopted",
            user_id,
            f"{len(added)} blocks adopted from {origin}",
            f"Blocked {', '.join(added[:20])} from the list of {origin}.",
            source=origin,
            count=len(added),
        )
    return {"status_code": 200, "added": added, "skipped": skipped}
