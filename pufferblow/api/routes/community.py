"""The owner's switch for the community other software can follow.

``GET /api/v1/federation/community`` says whether it is on, its address and how many joined by following it.
``PUT /api/v1/federation/community`` turns it on or off, or renames it.
"""

from __future__ import annotations

from fastapi import APIRouter, Body

from pufferblow.api.dependencies import require_server_owner
from pufferblow.core.bootstrap import api_initializer
from pufferblow.core.errors import ApiError, ErrorCode
from pufferblow.services.audit.recorder import changes_between, record

router = APIRouter(prefix="/api/v1/federation")


def _state() -> dict:
    database = api_initializer.database_handler
    enabled, name = database.get_community()
    host = api_initializer.activitypub_manager.canonical_base_url().split("://", 1)[-1]
    return {
        "enabled": enabled,
        "name": name,
        "address": f"{name}@{host}",
        "followers": len(database.community_members()),
        "join_mode": database.get_join_mode(),
    }


@router.get("/community", status_code=200)
def get_community_route(auth_token: str):
    require_server_owner(auth_token)
    return {"status_code": 200, **_state()}


@router.put("/community", status_code=200)
def set_community_route(
    auth_token: str = Body(..., embed=True),
    enabled: bool | None = Body(default=None, embed=True),
    name: str | None = Body(default=None, embed=True, max_length=64),
):
    user_id = require_server_owner(auth_token)
    before = _state()
    try:
        api_initializer.activitypub_manager.set_community(
            enabled=before["enabled"] if enabled is None else enabled,
            name=before["name"] if name is None else name,
        )
    except ValueError as exc:
        raise ApiError(
            ErrorCode.VALIDATION_FIELD_RANGE,
            message=str(exc),
            details={"field": "name"},
        ) from exc
    after = _state()
    record(
        api_initializer.database_handler,
        "community_changed",
        user_id,
        "Community settings changed",
        f"The community {after['address']} is {'on' if after['enabled'] else 'off'}.",
        changes=changes_between(before, after, ["enabled", "name"]),
    )
    return {"status_code": 200, **after}
