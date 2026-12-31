"""Core application routes."""

from __future__ import annotations

from fastapi import APIRouter, responses

from pufferblow.api.schemas import RefreshTokenRequest
from pufferblow.core.bootstrap import api_initializer
from pufferblow.core.config.config_model import instance_id_of
from pufferblow.core.errors import ApiError, ErrorCode

router = APIRouter()


@router.get("/")
def redirect_route():
    """Redirect root to API info route."""
    return responses.RedirectResponse("/api/v1/info")


@router.get("/api/v1", status_code=200)
def home_route():
    """Redirect API root to info route."""
    return responses.RedirectResponse("/api/v1/info")


@router.get("/api/v1/info", status_code=200)
def server_info_route():
    """Get minimal server status payload."""
    return {"status_code": 200}


@router.post("/api/v1/auth/refresh", status_code=200)
def refresh_auth_token(request: RefreshTokenRequest):
    """Refresh an access token using a valid refresh token."""
    try:
        payload = api_initializer.auth_token_manager.validate_refresh_token(
            refresh_token=request.refresh_token
        )
    except ValueError as exc:
        # The validator's ValueError message tells us which case
        # we're in. ``expired`` keeps a distinct user-facing copy
        # (the client can show "session expired" naturally), and
        # any other rejection collapses to "invalid" — the client
        # behaviour is the same regardless (drop both tokens,
        # bounce to login).
        reason_text = str(exc).lower()
        code = (
            ErrorCode.AUTH_REFRESH_TOKEN_EXPIRED
            if "expired" in reason_text
            else ErrorCode.AUTH_REFRESH_TOKEN_INVALID
        )
        raise ApiError(code, message=str(exc)) from exc

    user_id = str(payload["uid"])
    user = api_initializer.database_handler.get_user(user_id=user_id)
    if user is None:
        # User row gone after a valid refresh token — same
        # client-side outcome as an invalid token, so we report
        # the same code.
        raise ApiError(
            ErrorCode.AUTH_REFRESH_TOKEN_INVALID,
            message=f"Refresh token valid but user_id={user_id} no longer exists.",
        )

    refused = api_initializer.user_manager.membership_error(user_id)
    if refused:
        raise ApiError(refused)
    if api_initializer.user_manager.is_banned(user_id):
        raise ApiError(ErrorCode.AUTH_USER_BANNED, details={"user_id": user_id})

    api_initializer.auth_token_manager.revoke_refresh_token(request.refresh_token)
    # The token names the server it is for. Someone who joined from another server has their home as `origin_server`,
    # but a session here is a session for this server.
    session_tokens = api_initializer.auth_token_manager.issue_session_tokens(
        user_id=user_id,
        origin_server=instance_id_of(api_initializer.config),
    )

    return {
        "status_code": 200,
        "message": "Token refreshed successfully",
        "auth_token": session_tokens["access_token"],
        "refresh_token": session_tokens["refresh_token"],
        "token_type": session_tokens["token_type"],
        "auth_token_expire_time": session_tokens["access_token_expires_at"],
        "refresh_token_expire_time": session_tokens["refresh_token_expires_at"],
    }


@router.post("/api/v1/auth/revoke", status_code=200)
def revoke_refresh_token_route(request: RefreshTokenRequest):
    """Revoke a refresh token (logout session)."""
    api_initializer.auth_token_manager.revoke_refresh_token(request.refresh_token)
    return {
        "status_code": 200,
        "message": "Refresh token revoked successfully",
    }
