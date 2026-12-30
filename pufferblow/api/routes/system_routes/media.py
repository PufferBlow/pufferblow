"""Server media upload routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, UploadFile

from .shared import (
    log_activity,
    parse_upload_auth_form,
    require_component,
    require_privilege,
)

router = APIRouter()


async def _upload_server_media(
    *,
    auth_token: str,
    upload: UploadFile,
    field_name: str,
    force_category: str,
    reference_type: str,
) -> dict:
    """Upload avatar/banner media and update server row."""
    user_id = require_privilege(auth_token, "manage_server_settings")
    database_handler = require_component("database_handler")
    storage_manager = require_component("storage_manager")
    current_server = database_handler.get_server()
    if current_server is None:
        raise HTTPException(
            status_code=404,
            detail="Server instance has not been initialized yet.",
        )

    try:
        storage_url, _, _, _, _ = await storage_manager.upload_file(
            file=upload,
            user_id=user_id,
            reference_type=reference_type,
            force_category=force_category,
            # The same picture again reuses the file already stored. The previous picture's file is left alone for
            # the same reason: a message or a profile may be showing it.
            check_duplicates=True,
        )
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    # Resolve the LQIP URL for the just-uploaded asset so the
    # client can paint the placeholder immediately without a
    # follow-up `/system/info` fetch. Falls through to None for
    # any failure — client treats it as "no LQIP available".
    from pufferblow.services.users.user_manager import _resolve_storage_lqip_url

    lqip_url = _resolve_storage_lqip_url(storage_url, database_handler)

    if field_name == "avatar_url":
        # Uploading is choosing the picture: flip the kind with the url so clients draw it.
        database_handler.update_server_appearance(
            server_id=current_server.server_id,
            avatar_url=storage_url,
            avatar_kind="image",
        )
        log_activity(
            activity_type="server_avatar_updated",
            user_id=user_id,
            title="Server avatar updated",
            description=f"Server avatar was updated by user {user_id}",
            metadata={"avatar_url": storage_url, "updated_by": user_id},
        )
        return {
            "status_code": 201,
            "message": "Server avatar uploaded successfully",
            "avatar_url": storage_url,
            "avatar_lqip_url": lqip_url,
        }

    database_handler.update_server_appearance(
        server_id=current_server.server_id, banner_url=storage_url, banner_kind="image"
    )
    log_activity(
        activity_type="server_banner_updated",
        user_id=user_id,
        title="Server banner updated",
        description=f"Server banner was updated by user {user_id}",
        metadata={"banner_url": storage_url, "updated_by": user_id},
    )
    return {
        "status_code": 201,
        "message": "Server banner uploaded successfully",
        "banner_url": storage_url,
        "banner_lqip_url": lqip_url,
    }


@router.post("/api/v1/system/upload-avatar", status_code=201)
async def upload_server_avatar_route(
    form_data=Depends(parse_upload_auth_form),
    avatar: UploadFile = Form(..., description="Server avatar image file"),
):
    """Upload server avatar."""
    return await _upload_server_media(
        auth_token=form_data.auth_token,
        upload=avatar,
        field_name="avatar_url",
        force_category="avatars",
        reference_type="server_avatar",
    )


@router.post("/api/v1/system/upload-banner", status_code=201)
async def upload_server_banner_route(
    form_data=Depends(parse_upload_auth_form),
    banner: UploadFile = Form(..., description="Server banner image file"),
):
    """Upload server banner."""
    return await _upload_server_media(
        auth_token=form_data.auth_token,
        upload=banner,
        field_name="banner_url",
        force_category="banners",
        reference_type="server_banner",
    )
