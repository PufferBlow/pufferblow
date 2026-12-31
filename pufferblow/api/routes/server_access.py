"""Who may join this server: invitation codes, and approving requests to join.

The owner and moderators hold the privileges (``manage_invites``, ``manage_join_requests``). The join mode itself is set
with the other server settings (``PUT /api/v1/system/server-info``, ``join_mode``).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Body, Query
from fastapi.concurrency import run_in_threadpool

from pufferblow.api.dependencies import require_any_privilege, require_privilege
from pufferblow.core.bootstrap import api_initializer
from pufferblow.core.errors import ApiError, ErrorCode
from pufferblow.services.audit.recorder import record
from pufferblow.services.instance.join_announce import announce_decision
from pufferblow.services.roles.constants import DEFAULT_ROLE_ID

router = APIRouter(prefix="/api/v1/server")

MAX_NOTE = 120
#: Holding any of these makes someone staff for the purpose of who may remove whom.
STAFF_PRIVILEGES = ("kick_users", "ban_users", "manage_join_requests")
#: Any of these is a reason to need the member list. What the list then lets someone do is up to each route.
MEMBER_LIST_PRIVILEGES = (
    "kick_users",
    "ban_users",
    "mute_users",
    "manage_server_privileges",
)
STATUSES = ("pending", "approved", "denied")


# ── the member list ───────────────────────────────────────────


@router.get("/members", status_code=200)
def list_members_route(
    auth_token: str,
    q: str = Query(default="", max_length=64),
    role: str | None = Query(default=None, max_length=64),
    state: Literal["active", "timed_out", "banned", "removed"] = "active",
    sort: Literal["name", "newest", "oldest", "seen"] = "name",
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=50, ge=1, le=100),
):
    """One page of members. ``counts`` says how many match ``q`` and ``role`` in every state, not only the one asked for."""
    require_any_privilege(auth_token, MEMBER_LIST_PRIVILEGES)
    # Everyone has the default role, whether or not it is written on them.
    found = api_initializer.user_manager.list_members(
        query=q,
        role_id=None if role == DEFAULT_ROLE_ID else role,
        state=state,
        sort=sort,
        page=page,
        per_page=per_page,
    )
    return {"status_code": 200, "per_page": per_page, **found}


# ── removing someone ──────────────────────────────────────────


@router.post("/members/{user_id}/kick", status_code=200)
async def kick_member_route(
    user_id: str,
    auth_token: str = Body(..., embed=True),
    reason: str | None = Body(default=None, embed=True, max_length=300),
):
    """Take someone's membership away. Their account stays; they just cannot get into this server any more."""
    actor_id = await run_in_threadpool(require_privilege, auth_token, "kick_users")
    users = api_initializer.user_manager
    database = api_initializer.database_handler
    if str(actor_id) == str(user_id):
        raise ApiError(
            ErrorCode.VALIDATION_FIELD_RANGE,
            message="You cannot remove yourself.",
            details={"field": "user_id"},
        )
    target = database.get_user(user_id=user_id)
    if target is None:
        raise ApiError(ErrorCode.RESOURCE_NOT_FOUND)
    if users.is_server_owner(user_id=user_id):
        raise ApiError(
            ErrorCode.AUTH_PRIVILEGE_DENIED,
            message="The server owner cannot be removed.",
        )
    # Only someone who is a member right now can be removed (not a person waiting, declined, already removed or erased).
    if (getattr(target, "membership_status", "active") or "active") not in (
        "active",
        "federated",
    ):
        raise ApiError(ErrorCode.RESOURCE_NOT_FOUND)
    # Members are removed by staff; staff (anyone who can themselves remove or ban people, whatever their role is
    # called) are removed only by the owner.
    if not users.is_server_owner(user_id=actor_id) and any(
        users.has_privilege(user_id=user_id, privilege_id=p) for p in STAFF_PRIVILEGES
    ):
        raise ApiError(
            ErrorCode.AUTH_PRIVILEGE_DENIED,
            message="Only the owner can remove a moderator.",
        )
    api_initializer.activitypub_manager.remove_community_member(user_id)
    database.set_membership_status(user_id, "kicked")
    await api_initializer.websockets_manager.disconnect_user(user_id)
    record(
        database,
        "member_removed",
        actor_id,
        f"{target.username} was removed",
        "A moderator removed this person from the server.",
        target_user_id=str(user_id),
        target_username=target.username,
        reason=reason,
    )
    return {"status_code": 200, "removed": True, "user_id": str(user_id)}


@router.post("/members/{user_id}/reinstate", status_code=200)
def reinstate_member_route(user_id: str, auth_token: str = Body(..., embed=True)):
    """Let someone who was removed back in."""
    actor_id = require_privilege(auth_token, "kick_users")
    database = api_initializer.database_handler
    target = database.get_user(user_id=user_id)
    if target is None or getattr(target, "membership_status", "active") != "kicked":
        raise ApiError(ErrorCode.RESOURCE_NOT_FOUND)
    # Someone who was here only by following gets no membership back by this; they may follow again.
    follower = database.community_follower_of(user_id)
    if follower and follower["state"] == "removed":
        database.delete_community_follower(follower["actor_uri"])
        database.set_membership_status(user_id, "remote")
    else:
        database.set_membership_status(user_id, "active")
    record(
        api_initializer.database_handler,
        "member_reinstated",
        actor_id,
        f"{target.username} was let back in",
        "A moderator reinstated this person.",
        target_user_id=str(user_id),
        target_username=target.username,
    )
    return {"status_code": 200, "reinstated": True, "user_id": str(user_id)}


# ── invitation codes ──────────────────────────────────────────


@router.get("/invites", status_code=200)
def list_invites_route(auth_token: str):
    """Every invitation code, newest first, with how it stands (``active``, ``used_up``, ``expired`` or ``revoked``)."""
    require_privilege(auth_token, "manage_invites")
    database = api_initializer.database_handler
    return {
        "status_code": 200,
        "join_mode": database.get_join_mode(),
        "invites": database.list_invites(),
    }


@router.post("/invites", status_code=201)
def create_invite_route(
    auth_token: str = Body(..., embed=True),
    note: str | None = Body(default=None, embed=True, max_length=MAX_NOTE),
    max_uses: int | None = Body(default=None, embed=True, ge=1, le=100_000),
    expires_in_hours: int | None = Body(default=None, embed=True, ge=1, le=24 * 365),
):
    """Make an invitation code. ``max_uses`` and ``expires_in_hours`` are optional limits; without them it lasts until revoked."""
    user_id = require_privilege(auth_token, "manage_invites")
    expires_at = (
        datetime.now(UTC) + timedelta(hours=expires_in_hours)
        if expires_in_hours
        else None
    )
    invite = api_initializer.database_handler.create_invite(
        created_by=user_id, note=note, max_uses=max_uses, expires_at=expires_at
    )
    label = f" ({invite['note']})" if invite["note"] else ""
    record(
        api_initializer.database_handler,
        "invite_created",
        user_id,
        "Invitation code created",
        f"A code was made{label}",
        code_tail=invite["code"][-4:],
        note=invite["note"],
        max_uses=max_uses,
        expires_in_hours=expires_in_hours,
    )
    return {"status_code": 201, "invite": invite}


@router.delete("/invites/{code}", status_code=200)
def revoke_invite_route(code: str, auth_token: str):
    """End a code now. People already in stay in."""
    user_id = require_privilege(auth_token, "manage_invites")
    if not api_initializer.database_handler.revoke_invite(code.strip().upper()):
        raise ApiError(
            ErrorCode.RESOURCE_NOT_FOUND, message="No such active invitation code."
        )
    record(
        api_initializer.database_handler,
        "invite_revoked",
        user_id,
        "Invitation code revoked",
        "A code was revoked",
        code_tail=code.strip().upper()[-4:],
    )
    return {"status_code": 200, "revoked": True}


# ── requests to join ──────────────────────────────────────────


@router.get("/join-requests", status_code=200)
def list_join_requests_route(auth_token: str, status: str | None = None):
    """Requests to join, newest first. ``status`` narrows to ``pending``, ``approved`` or ``denied``."""
    require_privilege(auth_token, "manage_join_requests")
    if status is not None and status not in STATUSES:
        raise ApiError(
            ErrorCode.VALIDATION_FIELD_RANGE,
            message=f"status must be one of {list(STATUSES)}.",
            details={"field": "status"},
        )
    database = api_initializer.database_handler
    return {
        "status_code": 200,
        "join_mode": database.get_join_mode(),
        "pending": database.count_join_requests("pending"),
        "requests": database.list_join_requests(status),
    }


async def _decide(auth_token: str, request_id: str, status: str) -> dict:
    user_id = require_privilege(auth_token, "manage_join_requests")
    database = api_initializer.database_handler
    decided = database.decide_join_request(
        request_id, status=status, decided_by=user_id
    )
    if decided is None:
        raise ApiError(
            ErrorCode.RESOURCE_NOT_FOUND,
            message="That request doesn't exist or was already decided.",
            details={"request_id": request_id},
        )
    if decided["kind"] == "local" and decided["user_id"]:
        # The account was made when they asked; this is what lets them sign in (or keeps them out).
        database.set_membership_status(
            decided["user_id"], "active" if status == "approved" else "denied"
        )
    if decided["kind"] == "follow":
        await run_in_threadpool(
            api_initializer.activitypub_manager.decide_community_follow,
            decided,
            approved=status == "approved",
        )
    record(
        database,
        "join_request_decided",
        user_id,
        f"Request to join {status}",
        f"{decided['handle']}'s request to join was {status}",
        request_id=request_id,
        handle=decided["handle"],
        decision=status,
        target_user_id=decided["user_id"],
        target_username=decided["handle"],
        kind=decided["kind"],
    )
    await announce_decision(decided)
    return {
        "status_code": 200,
        "request": decided,
        "pending": database.count_join_requests("pending"),
    }


@router.post("/join-requests/{request_id}/approve", status_code=200)
async def approve_join_request_route(
    request_id: str, auth_token: str = Body(..., embed=True)
):
    """Let them in. A local account can sign in at once; someone from another server gets in the next time they check."""
    return await _decide(auth_token, request_id, "approved")


@router.post("/join-requests/{request_id}/deny", status_code=200)
async def deny_join_request_route(
    request_id: str, auth_token: str = Body(..., embed=True)
):
    """Decline. They are told the next time they try."""
    return await _decide(auth_token, request_id, "denied")
