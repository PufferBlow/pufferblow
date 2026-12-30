"""The storage screen: how full the instance is, every stored file a page at a time, and clearing up.

Reading needs ``view_files``, deleting ``delete_files``, clearing out what nothing uses ``manage_storage``, and
changing the limit ``manage_server_settings``.
"""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, HTTPException, Query
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field

from pufferblow.api.dependencies import require_privilege
from pufferblow.api.routes.system_routes.shared import log_activity
from pufferblow.core.bootstrap import api_initializer
from pufferblow.core.errors import ApiError, ErrorCode
from pufferblow.storage.library import MAX_PER_PAGE, StorageLibrary

router = APIRouter(prefix="/api/v1/storage")

GIB = 1024**3
MAX_LIMIT_GB = 1_000_000

_library: StorageLibrary | None = None


def get_library() -> StorageLibrary:
    """The library for the storage that is running now."""
    global _library
    storage = api_initializer.storage_manager
    if storage is None:
        raise HTTPException(
            status_code=503, detail="File uploads are disabled on this server."
        )
    if (
        _library is None
        or _library.storage is not storage
        or _library.database is not api_initializer.database_handler
    ):
        _library = StorageLibrary(
            api_initializer.database_handler, storage, api_initializer.config
        )
    return _library


def sees_private_channels(user_id: str) -> bool:
    return api_initializer.user_manager.has_privilege(
        user_id=user_id, privilege_id="view_private_channels"
    )


class DeleteFilesRequest(BaseModel):
    auth_token: str = Field(min_length=1)
    ids: list[str] = Field(min_length=1, max_length=MAX_PER_PAGE)


class ClearUnusedRequest(BaseModel):
    auth_token: str = Field(min_length=1)
    #: Also the files that were uploaded by themselves and that nothing here points to.
    include_loose: bool = False


class StorageLimitRequest(BaseModel):
    auth_token: str = Field(min_length=1)
    limit_gb: int = Field(ge=1, le=MAX_LIMIT_GB)


@router.get("/overview", status_code=200)
def storage_overview_route(auth_token: str) -> dict:
    """How much is stored, out of how much, what it is made of, and what could be freed."""
    require_privilege(auth_token, "view_files")
    return {"status_code": 200, "storage": get_library().overview()}


@router.get("/library", status_code=200)
def browse_storage_route(
    auth_token: str,
    q: str = Query(default="", max_length=200),
    kind: Literal["image", "video", "audio", "file", "profile", "emoji"] | None = None,
    state: Literal["used", "unused", "loose", "new"] | None = None,
    uploader: str | None = None,
    sort: Literal["newest", "oldest", "largest", "name"] = "newest",
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=50, ge=1, le=MAX_PER_PAGE),
) -> dict:
    """One page of the stored files, with who uploaded each and where it is used.

    A file that is only in a direct message, or in a private channel the caller cannot see, has no ``name`` and no
    ``url``.
    """
    user_id = require_privilege(auth_token, "view_files")
    return {
        "status_code": 200,
        **get_library().browse(
            query=q,
            kind=kind,
            state=state,
            uploader=uploader,
            sort=sort,
            page=page,
            per_page=per_page,
            sees_private=sees_private_channels(user_id),
        ),
    }


@router.post("/library/delete", status_code=200)
async def delete_stored_files_route(request: DeleteFilesRequest) -> dict:
    """Delete files by id. Pictures, badges and emoji in use are kept and come back in ``kept``."""
    user_id = await run_in_threadpool(
        require_privilege, request.auth_token, "delete_files"
    )
    result = await get_library().delete(request.ids)
    count = len(result["deleted"])
    if count:
        await run_in_threadpool(
            log_activity,
            activity_type="storage_files_deleted",
            user_id=user_id,
            title=f"Deleted {count} stored {'file' if count == 1 else 'files'}",
            description="Files were deleted from the storage screen",
            metadata={"files": count, "freed_bytes": result["freed_bytes"]},
        )
    return {"status_code": 200, **result}


@router.post("/library/clear-unused", status_code=200)
async def clear_unused_files_route(request: ClearUnusedRequest) -> dict:
    """Delete every file nothing uses. Anything that arrived in the last day is left alone."""
    user_id = await run_in_threadpool(
        require_privilege, request.auth_token, "manage_storage"
    )
    result = await get_library().clear_unused(request.include_loose)
    count = result["deleted_count"]
    if count:
        await run_in_threadpool(
            log_activity,
            activity_type="storage_cleaned_up",
            user_id=user_id,
            title=f"Cleared out {count} unused {'file' if count == 1 else 'files'}",
            description="Files nothing used any more were deleted",
            metadata={
                "files": count,
                "freed_bytes": result["freed_bytes"],
                "include_loose": request.include_loose,
            },
        )
    return {"status_code": 200, **result}


@router.put("/limit", status_code=200)
def change_storage_limit_route(request: StorageLimitRequest) -> dict:
    """Change how much the instance may store. Takes effect with the next upload."""
    user_id = require_privilege(request.auth_token, "manage_server_settings")
    backend = get_library().storage.backend
    if not hasattr(backend, "set_limit"):
        raise HTTPException(
            status_code=400, detail="Files are in a bucket, which has no limit here."
        )
    space = backend.space()
    if request.limit_gb * GIB < space["used_bytes"]:
        raise ApiError(
            ErrorCode.VALIDATION_FIELD_RANGE,
            message="That is less than what is already stored, so nobody could upload anything.",
            details={"field": "limit_gb"},
        )
    before = space["limit_bytes"] / GIB
    api_initializer.config_handler.write_config(
        database_handler=api_initializer.database_handler,
        config_updates={"STORAGE_ALLOCATED_GB": request.limit_gb},
    )
    api_initializer.config.STORAGE_ALLOCATED_GB = request.limit_gb
    backend.set_limit(request.limit_gb)
    log_activity(
        activity_type="storage_limit_changed",
        user_id=user_id,
        title=f"Storage limit set to {request.limit_gb} GB",
        description="How much the server may store was changed",
        metadata={"limit_gb": request.limit_gb, "previous_gb": round(before, 2)},
    )
    return {
        "status_code": 200,
        "limit_bytes": request.limit_gb * GIB,
    }
