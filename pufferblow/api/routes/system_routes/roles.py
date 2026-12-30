"""Instance role and privilege management routes."""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends, Form, HTTPException, UploadFile
from fastapi.concurrency import run_in_threadpool

from pufferblow.api.dependencies import get_current_user
from pufferblow.api.routes.system_routes.shared import (
    log_activity,
    parse_upload_auth_form,
    require_component,
    require_privilege,
)
from pufferblow.api.schemas import (
    PrivilegeListRequest,
    RoleCreateRequest,
    RoleListRequest,
    RoleUpdateRequest,
    UserRolesUpdateRequest,
)
from pufferblow.core.bootstrap import api_initializer
from pufferblow.core.errors import ApiError, ErrorCode
from pufferblow.services.appearance.role_badges import (
    IMAGE_MAX_BYTES,
    MAX_BADGED_ROLES,
    RoleBadgeError,
    check_badge,
    check_badge_image,
    effective_badge,
)
from pufferblow.services.audit.recorder import changes_between
from pufferblow.services.roles.constants import (
    DEFAULT_ROLE_ID,
    OWNER_ROLE_ID,
    RESERVED_ROLE_IDS,
)

router = APIRouter(prefix="/api/v1/system")


async def _refresh_channel_access() -> None:
    """Let open sockets follow a privilege change now instead of on their next reconnect."""
    manager = api_initializer.websockets_manager
    if manager is not None and api_initializer.authorizer is not None:
        await manager.refresh_channel_access(api_initializer.authorizer)


MANAGE_ROLES = "manage_server_privileges"


def _require_role_manager(auth_token: str) -> tuple[str, set[str] | None]:
    """Who is asking, and the privileges they may hand out (None for the owner: all of them)."""
    user_manager = require_component("user_manager")
    user_id = require_privilege(auth_token, MANAGE_ROLES)
    if user_manager.is_server_owner(user_id=user_id):
        return user_id, None
    return user_id, user_manager.get_user_privileges(user_id=user_id)


def _check_reach(reach: set[str] | None, privileges_ids) -> None:
    """Refuse to touch or hand out a privilege the person asking does not hold themselves."""
    beyond = sorted(set(privileges_ids or []) - reach) if reach is not None else []
    if beyond:
        raise ApiError(
            ErrorCode.AUTH_PRIVILEGE_DENIED,
            user_message="You can only manage roles that allow no more than you can do yourself.",
            details={"privileges": beyond},
        )


def _slugify_role_name(role_name: str) -> str:
    """Generate a stable role identifier from the display name."""
    slug = re.sub(r"[^a-z0-9]+", "-", role_name.lower()).strip("-")
    return slug or "custom-role"


def _serialize_role(database_handler, role) -> dict:
    """Return a client-safe role payload."""
    return {
        "role_id": role.role_id,
        "role_name": role.role_name,
        "privileges_ids": list(role.privileges_ids or []),
        "is_system": database_handler.is_system_role(role.role_id),
        "user_count": database_handler.count_users_for_role(role.role_id),
        "can_edit": role.role_id != OWNER_ROLE_ID,
        "can_delete": not database_handler.is_system_role(role.role_id),
        "badge": effective_badge(
            role.role_id, getattr(role, "badge", None), role.privileges_ids or []
        ),
    }


def _checked_badge(badge: dict, privileges_ids: list[str]) -> dict:
    """The badge to store, or a 400 naming what is wrong with it."""
    try:
        return check_badge(badge, privileges_ids)
    except RoleBadgeError as exc:
        raise ApiError(
            ErrorCode.VALIDATION_FIELD_RANGE,
            message=str(exc),
            details={"field": f"badge.{exc.field}"},
        ) from exc


@router.post("/roles/list", status_code=200)
def list_roles_route(request: RoleListRequest):
    """List instance roles for the active home instance."""
    get_current_user(request.auth_token)
    database_handler = require_component("database_handler")
    return {
        "status_code": 200,
        "roles": [
            _serialize_role(database_handler, role)
            for role in database_handler.list_roles()
        ],
    }


@router.post("/privileges/list", status_code=200)
def list_privileges_route(request: PrivilegeListRequest):
    """List privileges that can be attached to custom roles."""
    _require_role_manager(request.auth_token)
    database_handler = require_component("database_handler")
    return {
        "status_code": 200,
        "privileges": [
            {
                "privilege_id": privilege.privilege_id,
                "privilege_name": privilege.privilege_name,
                "category": privilege.category,
            }
            for privilege in database_handler.list_privileges()
        ],
    }


@router.post("/roles", status_code=201)
def create_role_route(request: RoleCreateRequest):
    """Create a custom instance role."""
    actor_id, reach = _require_role_manager(request.auth_token)
    database_handler = require_component("database_handler")
    role_name = request.role_name.strip()
    if not role_name:
        raise HTTPException(status_code=422, detail="Role name cannot be empty.")

    valid_privileges = database_handler.get_privilege_ids()
    unknown_privileges = sorted(set(request.privileges_ids) - valid_privileges)
    if unknown_privileges:
        raise HTTPException(
            status_code=422,
            detail=f"Unknown privileges: {', '.join(unknown_privileges)}",
        )

    _check_reach(reach, request.privileges_ids)

    badge = (
        _checked_badge(request.badge, request.privileges_ids)
        if request.badge is not None
        else None
    )
    if badge is not None and database_handler.count_badged_roles() >= MAX_BADGED_ROLES:
        raise ApiError(
            ErrorCode.VALIDATION_FIELD_RANGE,
            message=f"A server can have at most {MAX_BADGED_ROLES} badged roles.",
            details={"field": "badge", "limit": MAX_BADGED_ROLES},
        )

    role_id = _slugify_role_name(role_name)
    if role_id in RESERVED_ROLE_IDS:
        raise HTTPException(
            status_code=409,
            detail="That role name maps to a reserved system role identifier.",
        )
    if database_handler.role_exists(role_id):
        raise HTTPException(
            status_code=409,
            detail="A role with this identifier already exists on this instance.",
        )

    role = database_handler.create_role(
        role_id=role_id,
        role_name=role_name,
        privileges_ids=request.privileges_ids,
        badge=badge,
    )
    log_activity(
        activity_type="role_created",
        user_id=actor_id,
        title=f"Role {role.role_name} created",
        description=f"Custom role '{role.role_name}' was created.",
        metadata={
            "role_id": role.role_id,
            "role_name": role.role_name,
            "privileges_ids": role.privileges_ids,
        },
    )
    return {
        "status_code": 201,
        "message": "Role created successfully.",
        "role": _serialize_role(database_handler, role),
    }


@router.put("/roles/{role_id}", status_code=200)
async def update_role_route(role_id: str, request: RoleUpdateRequest):
    """Update a role. Every role but the owner's can be changed, the built-in ones included."""
    reply = await run_in_threadpool(_update_role, role_id, request)
    # Everyone holding this role may have gained or lost private channels.
    await _refresh_channel_access()
    return reply


def _role_snapshot(role) -> dict:
    """A role's name, badge and permissions as the audit log compares them."""
    badge = getattr(role, "badge", None) or {}
    return {
        "role_name": role.role_name,
        "badge_tone": badge.get("tone"),
        "badge_glyph": badge.get("glyph"),
        "privileges": list(role.privileges_ids or []),
    }


def _update_role(role_id: str, request: RoleUpdateRequest) -> dict:
    actor_id, reach = _require_role_manager(request.auth_token)
    database_handler = require_component("database_handler")
    role_name = request.role_name.strip()
    if not role_name:
        raise HTTPException(status_code=422, detail="Role name cannot be empty.")

    if role_id == OWNER_ROLE_ID:
        raise HTTPException(status_code=403, detail="The owner role cannot be edited.")

    current = database_handler.get_role(role_id)
    if current is None:
        raise HTTPException(status_code=404, detail="Role not found.")

    valid_privileges = database_handler.get_privilege_ids()
    unknown_privileges = sorted(set(request.privileges_ids) - valid_privileges)
    if unknown_privileges:
        raise HTTPException(
            status_code=422,
            detail=f"Unknown privileges: {', '.join(unknown_privileges)}",
        )

    _check_reach(reach, current.privileges_ids)
    _check_reach(reach, request.privileges_ids)

    badge = None
    if request.badge is not None and not request.remove_badge:
        badge = _checked_badge(request.badge, request.privileges_ids)
        if (
            not getattr(current, "badge", None)
            and database_handler.count_badged_roles() >= MAX_BADGED_ROLES
        ):
            raise ApiError(
                ErrorCode.VALIDATION_FIELD_RANGE,
                message=f"A server can have at most {MAX_BADGED_ROLES} badged roles.",
                details={"field": "badge", "limit": MAX_BADGED_ROLES},
            )

    before = _role_snapshot(current)
    updated_role = database_handler.update_role(
        role_id=role_id,
        role_name=role_name,
        privileges_ids=request.privileges_ids,
        badge=badge,
        clear_badge=request.remove_badge,
    )
    if updated_role is None:
        raise HTTPException(status_code=404, detail="Role not found.")

    log_activity(
        activity_type="role_updated",
        user_id=actor_id,
        title=f"Role {updated_role.role_name} updated",
        description=f"Role '{updated_role.role_name}' was updated.",
        metadata={
            "role_id": updated_role.role_id,
            "role_name": updated_role.role_name,
            "changes": changes_between(before, _role_snapshot(updated_role), before),
            "privileges_ids": updated_role.privileges_ids,
            "badge": effective_badge(
                updated_role.role_id,
                getattr(updated_role, "badge", None),
                updated_role.privileges_ids or [],
            ),
        },
    )
    return {
        "status_code": 200,
        "message": "Role updated successfully.",
        "role": _serialize_role(database_handler, updated_role),
    }


@router.delete("/roles/{role_id}", status_code=200)
async def delete_role_route(role_id: str, auth_token: str):
    """Delete a custom role. Whoever holds it loses it and keeps their other roles."""
    reply = await run_in_threadpool(_delete_role, role_id, auth_token)
    await _refresh_channel_access()
    return reply


def _delete_role(role_id: str, auth_token: str) -> dict:
    actor_id, reach = _require_role_manager(auth_token)
    database_handler = require_component("database_handler")

    if database_handler.is_system_role(role_id):
        raise HTTPException(
            status_code=403,
            detail="Built-in instance roles cannot be deleted.",
        )

    role = database_handler.get_role(role_id)
    if role is None:
        raise HTTPException(status_code=404, detail="Role not found.")
    _check_reach(reach, role.privileges_ids)
    holders = database_handler.count_users_for_role(role_id)
    if not database_handler.delete_role(role_id):
        raise HTTPException(status_code=404, detail="Role not found.")

    log_activity(
        activity_type="role_deleted",
        user_id=actor_id,
        title=f"Role {role.role_name} deleted",
        description=f"Custom role '{role.role_name}' was deleted.",
        metadata={
            "role_id": role_id,
            "role_name": role.role_name,
            "holders": holders,
        },
    )
    return {"status_code": 200, "message": "Role deleted successfully."}


@router.put("/users/{target_user_id}/roles", status_code=200)
async def update_user_roles_route(target_user_id: str, request: UserRolesUpdateRequest):
    """Replace a user's assigned role ids on this instance."""
    reply = await run_in_threadpool(_update_user_roles, target_user_id, request)
    await _refresh_channel_access()
    return reply


def _update_user_roles(target_user_id: str, request: UserRolesUpdateRequest) -> dict:
    actor_id, reach = _require_role_manager(request.auth_token)
    database_handler = require_component("database_handler")
    user_manager = require_component("user_manager")

    if not user_manager.check_user(user_id=target_user_id):
        raise HTTPException(status_code=404, detail="Target user not found.")

    normalized_role_ids = list(dict.fromkeys(request.roles_ids or [DEFAULT_ROLE_ID]))
    missing_role_ids = [
        role_id
        for role_id in normalized_role_ids
        if not database_handler.role_exists(role_id)
    ]
    if missing_role_ids:
        raise HTTPException(
            status_code=422,
            detail=f"Unknown roles: {', '.join(sorted(missing_role_ids))}",
        )

    if reach is not None:
        held = set(user_manager.get_user_role_ids(user_id=target_user_id))
        if OWNER_ROLE_ID in held:
            raise ApiError(
                ErrorCode.AUTH_PRIVILEGE_DENIED,
                user_message="Only the owner can change the owner's roles.",
            )
        for role_id in held ^ set(normalized_role_ids):
            role = database_handler.get_role(role_id)
            _check_reach(reach, role.privileges_ids if role is not None else [])

    names = {role.role_id: role.role_name for role in database_handler.list_roles()}
    before = user_manager.get_user_role_ids(user_id=target_user_id)
    try:
        updated_user = user_manager.update_user_roles(
            target_user_id=target_user_id,
            role_ids=normalized_role_ids,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    log_activity(
        activity_type="user_roles_updated",
        user_id=actor_id,
        title=f"Roles updated for {updated_user.username}",
        description=f"Updated instance roles for user '{updated_user.username}'.",
        metadata={
            "target_user_id": target_user_id,
            "target_username": updated_user.username,
            "changes": changes_between(
                {"roles": [names.get(role_id, role_id) for role_id in before]},
                {
                    "roles": [
                        names.get(role_id, role_id)
                        for role_id in updated_user.roles_ids or []
                    ]
                },
                ["roles"],
            ),
            "roles_ids": updated_user.roles_ids,
        },
    )
    return {
        "status_code": 200,
        "message": "User roles updated successfully.",
        "user": {
            "user_id": str(updated_user.user_id),
            "username": updated_user.username,
            "roles_ids": list(updated_user.roles_ids or []),
        },
    }


@router.post("/role-badge-images", status_code=201)
async def upload_role_badge_image_route(
    form_data=Depends(parse_upload_auth_form),
    file: UploadFile = Form(..., description="A 128 x 128 PNG under 256 KB"),
):
    """Upload the picture for an image badge; the role's badge then points at the returned `url`."""
    actor_id, _ = await run_in_threadpool(_require_role_manager, form_data.auth_token)
    storage_manager = require_component("storage_manager")

    content = await file.read(IMAGE_MAX_BYTES + 1)
    try:
        check_badge_image(content)
    except RoleBadgeError as exc:
        raise ApiError(
            ErrorCode.VALIDATION_FIELD_RANGE,
            message=str(exc),
            details={"field": "file"},
        ) from exc
    await file.seek(0)

    storage_url, _, _, _, _ = await storage_manager.upload_file(
        file=file,
        user_id=actor_id,
        reference_type="role_badge",
        force_category="badges",
        check_duplicates=True,
    )
    return {
        "status_code": 201,
        "message": "Badge picture uploaded.",
        "url": storage_url,
    }
