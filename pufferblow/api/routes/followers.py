"""Who may follow you from other servers.

``PUT /api/v1/federation/followers/approval`` chooses whether you decide; the ``requests`` routes list and answer
the people waiting.
"""

from __future__ import annotations

from fastapi import APIRouter, Body

from pufferblow.api.dependencies import get_current_user
from pufferblow.core.bootstrap import api_initializer
from pufferblow.core.errors import ApiError, ErrorCode

router = APIRouter(prefix="/api/v1/federation/followers")


def _waiting(user_id: str) -> list[dict]:
    database = api_initializer.database_handler
    actor = database.get_activitypub_actor_by_user_id(user_id=user_id)
    if actor is None:
        return []
    return [
        {"actor": row.remote_actor_uri, "asked_at": row.created_at.isoformat()}
        for row in database.list_activitypub_followers(
            local_actor_uri=actor.actor_uri, accepted_only=False
        )
        if not row.accepted
    ]


@router.get("/requests", status_code=200)
def list_follow_requests_route(auth_token: str):
    user_id = get_current_user(auth_token)
    return {
        "status_code": 200,
        "approval_required": api_initializer.database_handler.approves_followers(
            user_id
        ),
        "requests": _waiting(user_id),
    }


@router.post("/requests", status_code=200)
def decide_follow_request_route(
    auth_token: str = Body(..., embed=True),
    actor: str = Body(..., embed=True, max_length=512),
    approve: bool = Body(..., embed=True),
):
    user_id = get_current_user(auth_token)
    if not api_initializer.activitypub_manager.decide_follow(
        user_id, actor, approve=approve
    ):
        raise ApiError(ErrorCode.RESOURCE_NOT_FOUND)
    return {"status_code": 200, "approved": approve}


@router.put("/approval", status_code=200)
def set_follow_approval_route(
    auth_token: str = Body(..., embed=True),
    required: bool = Body(..., embed=True),
):
    user_id = get_current_user(auth_token)
    api_initializer.database_handler.set_approves_followers(user_id, required)
    api_initializer.activitypub_manager.announce_profile(user_id)
    return {"status_code": 200, "approval_required": required}
