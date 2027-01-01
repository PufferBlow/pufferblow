"""Instance-sticker HTTP surface.

Thin wrappers around ``StickersManager``; all the business logic
lives there. The split keeps these handlers free of validation +
caching concerns so they read as "extract auth token → dispatch →
serialise."

Routes:

    GET    /api/v1/stickers             list active stickers (any signed-in user)
    GET    /api/v1/stickers/all         list everything including inactive (admins)
    POST   /api/v1/stickers             upload + register a sticker (admins)
    PATCH  /api/v1/stickers/{id}        rename / re-alias / activate (admins)
    DELETE /api/v1/stickers/{id}        remove from catalog (admins)
    POST   /api/v1/stickers/{id}/pass   take it to another server (any signed-in user)
    GET    /api/v1/stickers/passes/{p}  what a pass is for (the other server)
    GET    /api/v1/stickers/outside     which servers' stickers a channel takes

Permission model: anyone signed in can LIST active stickers (the
chat picker needs the library to render). All write paths and the
"include inactive" listing are gated by ``manage_stickers``, which
ships granted to the ``owner`` role by default.

Why not split the management routes onto ``/api/v1/admin/stickers``?
The four management verbs all target the same resource ID space as
the public list, so keeping them under one prefix means clients
don't have to know two different URL trees. The privilege gate is
the boundary, not the URL.
"""

from __future__ import annotations

from fastapi import APIRouter, Body, File, Form, Query, UploadFile, exceptions
from fastapi.concurrency import run_in_threadpool

from pufferblow.api.dependencies import get_current_user, require_privilege
from pufferblow.core.bootstrap import api_initializer
from pufferblow.core.errors import ApiError, ErrorCode
from pufferblow.services.audit.recorder import changes_between, record
from pufferblow.services.stickers.across_servers import (
    MAX_SERVERS,
    PASS_TTL_SECONDS,
    server_host,
)
from pufferblow.services.stickers.stickers_manager import StickersError

router = APIRouter(prefix="/api/v1/stickers")


def _raise_from_stickers_error(exc: StickersError) -> None:
    """Translate a manager exception into the FastAPI exception."""
    raise exceptions.HTTPException(status_code=exc.status_code, detail=str(exc))


def _record(action: str, user_id: str, sticker: dict, **more) -> None:
    kind = sticker.get("kind") or "sticker"
    name = sticker.get("alias") if kind == "emoji" else None
    name = name or sticker.get("display_name")
    record(
        api_initializer.database_handler,
        action,
        user_id,
        f"{kind.capitalize()} {name} {action.removeprefix('sticker_')}",
        sticker_id=str(sticker["sticker_id"]),
        sticker_name=name,
        kind=kind,
        **more,
    )


@router.get("", status_code=200)
def list_stickers_route(auth_token: str):
    """Return all active stickers, picker-ordered.

    Open to any signed-in user — the chat picker needs the library
    to render and we don't want to mask the existence of stickers
    from regular users. Deactivated stickers are filtered server-
    side; the management view (``GET /all``) is admin-only.
    """
    # Lightweight auth check — we don't need the user_id, just
    # confirmation that the token is valid. ``get_current_user``
    # raises 401 on miss which is the right behavior.
    get_current_user(auth_token)
    stickers = api_initializer.stickers_manager.list_active()
    return {"status_code": 200, "stickers": stickers}


@router.get("/all", status_code=200)
def list_all_stickers_route(auth_token: str):
    """Return every sticker including deactivated ones (admin view)."""
    require_privilege(auth_token, "manage_stickers")
    stickers = api_initializer.stickers_manager.list_all()
    return {"status_code": 200, "stickers": stickers}


@router.post("", status_code=201)
async def upload_sticker_route(
    auth_token: str,
    file: UploadFile = File(
        ..., description="Sticker file (PNG/WebP/GIF/JPEG, ≤512 KB)"
    ),
    display_name: str = Form(..., description="User-facing label"),
    alias: str | None = Form(
        default=None, description="Optional shortcode (required for an emoji)"
    ),
    kind: str = Form(default="sticker", description="sticker or emoji"),
):
    """Upload + catalog a new sticker.

    Multipart body (matches the channel-attachment upload pattern):

      * ``file`` — the sticker bytes
      * ``display_name`` — required label shown in the picker grid
      * ``alias`` — optional unique shortcode, e.g. ``party_parrot``

    Returns the canonical wire shape of the new sticker row, so the
    client can append to its cached library list without a refetch.
    """
    user_id = await run_in_threadpool(require_privilege, auth_token, "manage_stickers")
    try:
        sticker = await api_initializer.stickers_manager.upload_sticker(
            file=file,
            user_id=user_id,
            display_name=display_name,
            alias=alias,
            kind=kind,
        )
    except StickersError as exc:
        _raise_from_stickers_error(exc)
    _record("sticker_created", user_id, sticker)
    return {"status_code": 201, "sticker": sticker}


@router.patch("/{sticker_id}", status_code=200)
def update_sticker_route(
    sticker_id: str,
    auth_token: str,
    display_name: str | None = Body(default=None, embed=True),
    alias: str | None = Body(default=None, embed=True),
    is_active: bool | None = Body(default=None, embed=True),
):
    """Patch a sticker's metadata.

    Pass only the fields the admin actually changed:

      * ``display_name`` — rename without re-uploading bytes
      * ``alias`` — assign / change the shortcode; pass ``""`` to
        clear it (no alias). Uniqueness is enforced server-side.
      * ``is_active`` — soft-deactivate without losing the row, so
        usage stats / history are preserved.

    Returns the refreshed sticker.
    """
    user_id = require_privilege(auth_token, "manage_stickers")
    before = api_initializer.stickers_manager.get(sticker_id) or {}
    try:
        sticker = api_initializer.stickers_manager.update(
            sticker_id=sticker_id,
            display_name=display_name,
            alias=alias,
            is_active=is_active,
        )
    except StickersError as exc:
        _raise_from_stickers_error(exc)
    changes = changes_between(before, sticker, ("display_name", "alias", "is_active"))
    if changes:
        _record("sticker_updated", user_id, sticker, changes=changes)
    return {"status_code": 200, "sticker": sticker}


@router.delete("/{sticker_id}", status_code=200)
def delete_sticker_route(sticker_id: str, auth_token: str):
    """Hard-delete a sticker.

    Already-sent messages keep rendering because they reference the
    storage URL directly. The underlying file is left to the
    orphan-cleanup background task — it'll be removed once no
    other reference holds it.
    """
    user_id = require_privilege(auth_token, "manage_stickers")
    sticker = api_initializer.stickers_manager.get(sticker_id)
    removed = api_initializer.stickers_manager.delete(sticker_id)
    if not removed:
        raise exceptions.HTTPException(status_code=404, detail="Sticker not found.")
    if sticker is not None:
        _record("sticker_deleted", user_id, sticker)
    return {"status_code": 200, "deleted": True}


# ── stickers across servers (see services/stickers/across_servers.py) ──


@router.post("/{sticker_id}/pass", status_code=200)
def issue_pass_route(
    sticker_id: str,
    auth_token: str,
    server: str = Body(..., embed=True, description="The server it will be sent on"),
):
    """A pass to send this server's sticker on another server. It works there only, for two minutes."""
    get_current_user(auth_token)
    sticker = api_initializer.stickers_manager.get(sticker_id)
    return {
        "status_code": 200,
        "pass": api_initializer.outside_stickers.issue(sticker, server),
        "expires_in": PASS_TTL_SECONDS,
    }


@router.get("/passes/{token}", status_code=200)
def redeem_pass_route(token: str, server: str):
    """What a pass is for. Asked by the server the sticker is being sent on, which has no account here."""
    sticker_id = api_initializer.outside_stickers.read(token, server)
    sticker = api_initializer.stickers_manager.get(sticker_id) if sticker_id else None
    if sticker is None or not sticker["is_active"]:
        raise ApiError(ErrorCode.STICKERS_NOT_AVAILABLE)
    return {
        "status_code": 200,
        "sticker": api_initializer.outside_stickers.describe(sticker),
    }


@router.get("/outside", status_code=200)
def outside_stickers_route(
    auth_token: str,
    channel_id: str,
    servers: str = Query(..., description="Hosts, separated by commas"),
):
    """Whether stickers from each of these servers can be sent in a channel, and if not, what stops it.

    ``reason`` is ``role``, ``channel`` or ``server``. Sending is judged by the same rules.
    """
    principal = api_initializer.user_principal_resolver.resolve(auth_token)
    api_initializer.authorizer.require_channel_access(principal, channel_id)
    channel = api_initializer.channels_manager.get_channel(channel_id=channel_id)
    answer = {}
    for name in [s.strip() for s in servers.split(",") if s.strip()][:MAX_SERVERS]:
        reason = api_initializer.outside_stickers.reason_against(
            principal, channel, server_host(name)
        )
        answer[name] = {"allowed": reason is None, "reason": reason}
    return {"status_code": 200, "servers": answer}
