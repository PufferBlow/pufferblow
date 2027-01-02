"""Storage management routes."""

from __future__ import annotations

import time
from collections.abc import AsyncIterator, Callable, Iterator
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Form, Request, UploadFile, exceptions, responses
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import delete, select

from pufferblow.api.dependencies import require_privilege
from pufferblow.api.schemas import (
    CleanupOrphanedRequest,
    StorageDeleteFileRequest,
    StorageFileInfoRequest,
    StorageFilesRequest,
)
from pufferblow.core.logger.logger import logger
from pufferblow.core.utils.http_datetime import http_last_modified
from pufferblow.database.tables.channels import Channels
from pufferblow.database.tables.file_objects import FileObjects, FileReferences
from pufferblow.database.tables.messages import Messages
from pufferblow.database.tables.users import Users
from pufferblow.federation import remote_files
from pufferblow.services.audit.recorder import record
from pufferblow.storage.path_utils import (
    DERIVED_DIRECTORIES,
    ORPHAN_GRACE_SECONDS,
    is_sha256_hash,
    normalize_storage_relative_path,
)

# Import api_initializer - will be set by register.py
api_initializer = None

router = APIRouter()

ALLOWED_UPLOAD_DIRECTORIES: set[str] = {
    "uploads",
    "avatars",
    "banners",
    "attachments",
    "stickers",
    "gifs",
    "images",
    "videos",
    "audio",
    "documents",
    "files",
    "config",
}

DIRECTORY_EXPANSION_MAP: dict[str, list[str]] = {
    "uploads": [
        "uploads",
        "attachments",
        "images",
        "videos",
        "audio",
        "documents",
        "files",
    ],
    "attachments": ["attachments", "images", "videos", "audio", "documents", "files"],
    "avatars": ["avatars"],
    "banners": ["banners"],
    "stickers": ["stickers"],
    "gifs": ["gifs"],
    "images": ["images"],
    "videos": ["videos"],
    "audio": ["audio"],
    "documents": ["documents"],
    "files": ["files"],
    "config": ["config"],
    "server": ["avatars", "banners"],
}


def set_api_initializer(initializer: Any) -> None:
    """Set the API initializer for this module."""
    global api_initializer
    api_initializer = initializer


def _get_storage_root() -> Path:
    """Return storage root path."""
    return Path(api_initializer.config.STORAGE_PATH)


def _build_public_storage_url(file_hash: str) -> str:
    """Build canonical public URL for a file hash."""
    return f"{api_initializer.config.STORAGE_BASE_URL.rstrip('/')}/{file_hash}"


def _canonical_file_identity(file_url: str) -> str:
    """
    Return a stable canonical identity string for a file URL.
    Hash-addressed URLs become 'hash:<sha256>'.
    Anything else falls through as-is.
    """
    if not file_url:
        return ""

    storage_base = api_initializer.config.STORAGE_BASE_URL.rstrip("/")
    stripped = file_url.strip()

    if stripped.startswith(f"{storage_base}/"):
        suffix = stripped[len(storage_base) + 1 :]
        if "/" not in suffix and is_sha256_hash(suffix):
            return f"hash:{suffix}"

    if is_sha256_hash(stripped.lstrip("/")):
        return f"hash:{stripped.lstrip('/')}"

    return stripped


async def _is_file_protected(file_url: str) -> bool:
    """Check if a file is currently in use as an avatar or banner.

    Database errors propagate: callers delete on ``False``, so a failed lookup must not look like one.
    """
    target = _canonical_file_identity(file_url)
    if not target:
        return False

    server_data = api_initializer.database_handler.get_server()
    server_urls = [server_data.avatar_url, server_data.banner_url]
    if any(_canonical_file_identity(url or "") == target for url in server_urls):
        return True

    with api_initializer.database_handler.database_session() as session:
        user_urls = session.execute(select(Users.avatar_url, Users.banner_url)).all()

    return any(
        _canonical_file_identity(url or "") == target
        for urls in user_urls
        for url in urls
    )


def _resolve_upload_category(directory: str) -> str | None:
    """Resolve user-facing upload directory to storage category."""
    if directory in {"uploads", "attachments"}:
        return None
    return directory


def _target_directories(directory: str, existing_dirs: list[str]) -> list[str]:
    """Expand a logical directory into concrete storage directories."""
    if directory == "all":
        return existing_dirs
    mapped = DIRECTORY_EXPANSION_MAP.get(directory)
    if mapped:
        return mapped
    return [directory]


def _load_referenced_paths() -> set[str] | None:
    """Load all referenced relative file paths, or None when the database cannot be read."""
    try:
        with api_initializer.database_handler.database_session() as session:
            rows = session.execute(
                select(FileObjects.file_path)
                .join(FileReferences, FileReferences.file_hash == FileObjects.file_hash)
                .distinct()
            ).all()
        return {str(row[0]).replace("\\", "/") for row in rows if row[0]}
    except Exception as exc:
        logger.warning(f"Failed to load referenced file paths: {exc}")
        return None


def _find_file_object(relative_path: str) -> tuple[str, str | None] | None:
    """Return ``(file_hash, lqip_path)`` for the registered file at a path, if there is one."""
    with api_initializer.database_handler.database_session() as session:
        row = session.execute(
            select(FileObjects.file_hash, FileObjects.lqip_path).where(
                FileObjects.file_path == relative_path
            )
        ).first()
    return (row[0], row[1]) if row else None


def _remove_file_metadata(file_hash: str) -> None:
    """Delete file object + references for a removed file hash."""
    try:
        with api_initializer.database_handler.database_session() as session:
            session.execute(
                delete(FileReferences).where(FileReferences.file_hash == file_hash)
            )
            session.execute(
                delete(FileObjects).where(FileObjects.file_hash == file_hash)
            )
            session.commit()
    except Exception as exc:
        logger.warning(f"Failed to delete file metadata for hash {file_hash}: {exc}")


def _build_storage_response(
    *,
    size: int,
    read: Callable[[int, int], Iterator[bytes]],
    media_type: str,
    filename: str,
    range_header: str | None,
    etag: str | None = None,
    extra_headers: dict | None = None,
) -> responses.Response:
    """Stream a stored file, or the byte range asked for. ``read(start, end)`` yields a part of it."""
    total_length = size
    base_headers: dict[str, str] = {
        "Content-Disposition": f"inline; filename={filename}",
        "Accept-Ranges": "bytes",
    }
    if etag:
        base_headers["ETag"] = etag
    if extra_headers:
        base_headers.update(extra_headers)

    if not range_header:
        return responses.StreamingResponse(
            read(0, total_length),
            media_type=media_type,
            headers={**base_headers, "Content-Length": str(total_length)},
        )

    try:
        units, _, raw_range = range_header.partition("=")
        if units.strip().lower() != "bytes" or not raw_range:
            raise ValueError("Unsupported range unit")

        first_range = raw_range.split(",", 1)[0].strip()
        start_text, _, end_text = first_range.partition("-")
        if not start_text and not end_text:
            raise ValueError("Invalid byte range")

        if start_text:
            start = int(start_text)
            end = int(end_text) if end_text else total_length - 1
        else:
            suffix_length = int(end_text)
            if suffix_length <= 0:
                raise ValueError("Invalid suffix length")
            start = max(total_length - suffix_length, 0)
            end = total_length - 1

        if total_length == 0 or start < 0 or end < start or start >= total_length:
            raise ValueError("Range out of bounds")

        end = min(end, total_length - 1)
    except ValueError:
        return responses.Response(
            status_code=416,
            headers={
                **base_headers,
                "Content-Range": f"bytes */{total_length}",
            },
        )

    return responses.StreamingResponse(
        read(start, end + 1),
        status_code=206,
        media_type=media_type,
        headers={
            **base_headers,
            "Content-Length": str(end + 1 - start),
            "Content-Range": f"bytes {start}-{end}/{total_length}",
        },
    )


@router.post("/api/v1/storage/upload", status_code=201)
async def upload_storage_file(
    auth_token: str,
    file: UploadFile = Form(..., description="File to upload"),
    directory: str = Form(
        ..., description="Target directory (uploads, avatars, banners, etc.)"
    ),
    encrypted: bool = Form(
        False,
        description="The app encrypted the file for a direct message: keep it exactly as it is",
    ),
) -> dict:
    """Upload a file to storage. Server Owner only."""
    user_id = await run_in_threadpool(require_privilege, auth_token, "upload_files")

    if directory not in ALLOWED_UPLOAD_DIRECTORIES:
        raise exceptions.HTTPException(
            status_code=400,
            detail=f"Invalid directory. Allowed: {', '.join(sorted(ALLOWED_UPLOAD_DIRECTORIES))}",
        )

    try:
        storage_url, is_duplicate, filename, mime_type, file_size = (
            await api_initializer.storage_manager.upload_file(
                file=file,
                user_id=user_id,
                reference_type="storage_upload",
                force_category=_resolve_upload_category(directory),
                check_duplicates=True,
                sealed=encrypted,
            )
        )

        try:
            api_initializer.database_handler.create_activity(
                {
                    "event_type": "file_upload",
                    "description": f"File '{filename}' uploaded to storage ({directory})",
                    "metadata": {
                        "file_url": storage_url,
                        "directory": directory,
                        "uploader_id": user_id,
                        "is_duplicate": is_duplicate,
                    },
                    "user_id": user_id,
                    "timestamp": datetime.now(UTC).isoformat(),
                }
            )
        except Exception as exc:
            logger.warning(f"Failed to write upload activity log: {exc}")

        return {
            "status_code": 201,
            "message": (
                "File uploaded successfully"
                if not is_duplicate
                else "Duplicate file detected, existing file returned"
            ),
            "url": storage_url,
            "filename": filename,
            "type": mime_type,
            "size": file_size,
            "is_duplicate": is_duplicate,
        }
    except exceptions.HTTPException:
        raise
    except Exception as exc:
        raise exceptions.HTTPException(
            status_code=500, detail=f"Upload failed: {str(exc)}"
        )


# Reference types whose entity is the person the file belongs to.
_OWNED_BY_USER = {"user_avatar", "user_banner", "server_avatar", "server_banner"}


def _file_entry(
    directory: str,
    file_path: Path,
    relative_path: str,
    file_obj: FileObjects | None,
    provenance: dict[str, str],
) -> dict[str, Any]:
    """One file as ``/api/v1/storage/files`` returns it. No ``file_obj``: nothing in the index knows it."""
    file_hash = file_obj.file_hash if file_obj else None
    stat = file_path.stat()
    return {
        "id": file_hash or relative_path,
        "filename": file_obj.filename if file_obj else file_path.name,
        "size": stat.st_size,
        "uploaded_at": datetime.fromtimestamp(stat.st_mtime, tz=UTC).isoformat(),
        "modified": stat.st_mtime,
        "url": (
            _build_public_storage_url(file_hash)
            if file_hash
            else f"/api/v1/storage/file/{relative_path}"
        ),
        "subdirectory": directory,
        "type": file_obj.mime_type if file_obj else "application/octet-stream",
        # `uploader` is the plain name older clients read; the fields after it are the structured form.
        "uploader": provenance.get("uploader_username") or "Unknown",
        "uploader_user_id": provenance.get("uploader_user_id"),
        "uploader_username": provenance.get("uploader_username"),
        "reference_type": provenance.get("reference_type"),
        "message_id": provenance.get("message_id"),
        "channel_id": provenance.get("channel_id"),
        "channel_name": provenance.get("channel_name"),
        "is_orphaned": file_hash is None,
    }


def _describe_files(
    paths: list[str],
) -> tuple[dict[str, FileObjects], dict[str, dict[str, str]]]:
    """The index entries for ``paths`` (by path), and who used each one first (by file hash).

    A constant number of queries however many files there are. Best-effort: a failure is logged and
    the files are still listed, without the details.
    """
    if not paths:
        return {}, {}
    file_objects: dict[str, FileObjects] = {}
    try:
        with api_initializer.database_handler.database_session() as session:
            found = session.scalars(
                select(FileObjects).where(FileObjects.file_path.in_(paths))
            ).all()
            file_objects = {obj.file_path: obj for obj in found}
            hashes = [obj.file_hash for obj in found if obj.file_hash is not None]
            return file_objects, _first_uses(session, hashes)
    except Exception as exc:
        logger.warning(f"Storage list provenance enrichment failed: {exc}")
        return file_objects, {}


def _rows_by_id(session, column, ids: set) -> dict:
    """The rows whose ``column`` is one of ``ids``, keyed by that id as text."""
    if not ids:
        return {}
    rows = session.scalars(select(column.class_).where(column.in_(ids))).all()
    return {str(getattr(row, column.key)): row for row in rows}


def _first_uses(session, hashes: list[str]) -> dict[str, dict[str, str]]:
    """Where each file was first used. A file may be shared by many messages; the first is enough context."""
    if not hashes:
        return {}
    references = session.scalars(
        select(FileReferences)
        .where(FileReferences.file_hash.in_(hashes))
        .order_by(FileReferences.created_at.asc())
    ).all()
    first: dict[str, FileReferences] = {}
    for reference in references:
        first.setdefault(reference.file_hash, reference)

    messages = _rows_by_id(
        session,
        Messages.message_id,
        {
            ref.reference_entity_id
            for ref in first.values()
            if ref.reference_type == "message_attachment"
        },
    )
    user_ids = {
        ref.reference_entity_id
        for ref in first.values()
        if ref.reference_type in _OWNED_BY_USER
    }
    user_ids |= {str(m.sender_id) for m in messages.values() if m.sender_id}
    users = _rows_by_id(session, Users.user_id, user_ids)
    channels = _rows_by_id(
        session,
        Channels.channel_id,
        {m.channel_id for m in messages.values() if m.channel_id},
    )

    uses = {}
    for file_hash, reference in first.items():
        use = {"reference_type": reference.reference_type}
        uploader_id = None
        if reference.reference_type == "message_attachment":
            message = messages.get(reference.reference_entity_id)
            if message is not None:
                use["message_id"] = message.message_id
                if message.channel_id:
                    use["channel_id"] = message.channel_id
                    channel = channels.get(str(message.channel_id))
                    if channel is not None:
                        use["channel_name"] = channel.channel_name
                if message.sender_id is not None:
                    uploader_id = str(message.sender_id)
        elif reference.reference_type in _OWNED_BY_USER:
            uploader_id = reference.reference_entity_id
        if uploader_id is not None:
            use["uploader_user_id"] = uploader_id
            if uploader_id in users:
                use["uploader_username"] = users[uploader_id].username
        uses[file_hash] = use
    return uses


@router.post("/api/v1/storage/files", status_code=200)
def list_storage_files_route(request: StorageFilesRequest) -> dict:
    """List files in storage directories, for the SDK; the client pages through ``/storage/library``.

    Files that are only in a direct message or a private channel the caller cannot see are left out.
    """
    from pufferblow.api.routes.storage_library import (
        get_library,
        sees_private_channels,
    )

    user_id = require_privilege(request.auth_token, "view_files")

    storage_root = _get_storage_root()
    if not storage_root.exists():
        return {
            "status_code": 200,
            "directory": request.directory,
            "files": [],
            "existing_dirs": [],
            "scanned_dirs": [],
        }

    existing_dirs = sorted(
        item.name for item in storage_root.iterdir() if item.is_dir()
    )
    target_dirs = _target_directories(request.directory, existing_dirs)
    scanned_dirs = [d for d in target_dirs if (storage_root / d).exists()]

    all_file_paths = [
        (
            directory,
            file_path,
            str(file_path.relative_to(storage_root)).replace("\\", "/"),
        )
        for directory in scanned_dirs
        for file_path in sorted((storage_root / directory).glob("*"))
        if file_path.is_file()
    ]

    file_objects, provenance = _describe_files([path for _, _, path in all_file_paths])
    withheld = (
        get_library().withheld_hashes(sees_private_channels(user_id))
        if all_file_paths
        else set()
    )
    files = []
    for directory, file_path, relative_path in all_file_paths:
        file_obj = file_objects.get(relative_path)
        file_hash = file_obj.file_hash if file_obj else None
        if file_hash in withheld:
            continue
        files.append(
            _file_entry(
                directory,
                file_path,
                relative_path,
                file_obj,
                provenance.get(file_hash, {}),
            )
        )

    return {
        "status_code": 200,
        "directory": request.directory,
        "files": files,
        "existing_dirs": existing_dirs,
        "scanned_dirs": scanned_dirs,
    }


@router.post("/api/v1/storage/file-info", status_code=200)
def get_storage_file_info_route(request: StorageFileInfoRequest) -> dict:
    """Get metadata for a storage file by hash URL. Server Owner only."""
    require_privilege(request.auth_token, "view_files")

    # Accept hash URL (/storage/{hash}) or bare hash
    file_url = (request.file_url or "").strip()
    storage_base = api_initializer.config.STORAGE_BASE_URL.rstrip("/")
    if file_url.startswith(f"{storage_base}/"):
        candidate = file_url[len(storage_base) + 1 :]
    else:
        candidate = file_url.lstrip("/")

    if not is_sha256_hash(candidate):
        raise exceptions.HTTPException(
            status_code=400,
            detail="file_url must be a hash-based storage URL (/storage/{hash})",
        )

    file_obj = api_initializer.database_handler.get_file_object_by_hash(candidate)
    if not file_obj:
        raise exceptions.HTTPException(status_code=404, detail="File not found")

    storage_path = _get_storage_root() / file_obj.file_path
    if not storage_path.exists() or not storage_path.is_file():
        raise exceptions.HTTPException(status_code=404, detail="File not found on disk")

    stat = storage_path.stat()

    return {
        "status_code": 200,
        "file_info": {
            "url": _build_public_storage_url(candidate),
            "path": file_obj.file_path,
            "filename": file_obj.filename,
            "size": file_obj.file_size,
            "mime_type": file_obj.mime_type,
            "created": file_obj.created_at.isoformat() if file_obj.created_at else None,
            "modified": datetime.fromtimestamp(stat.st_mtime, tz=UTC).isoformat(),
            "file_hash": candidate,
        },
    }


@router.post("/api/v1/storage/delete-file", status_code=200)
async def delete_storage_file_route(request: StorageDeleteFileRequest) -> dict:
    """Delete a storage file. Server Owner only."""
    user_id = await run_in_threadpool(
        require_privilege, request.auth_token, "delete_files"
    )

    if await _is_file_protected(request.file_url):
        raise exceptions.HTTPException(
            status_code=403,
            detail="Cannot delete this file as it is currently used as a user or server avatar/banner.",
        )

    # Resolve hash from URL
    file_url = (request.file_url or "").strip()
    storage_base = api_initializer.config.STORAGE_BASE_URL.rstrip("/")
    if file_url.startswith(f"{storage_base}/"):
        candidate = file_url[len(storage_base) + 1 :]
    else:
        candidate = file_url.lstrip("/")

    file_hash: str | None = candidate if is_sha256_hash(candidate) else None
    file_obj = (
        api_initializer.database_handler.get_file_object_by_hash(file_hash)
        if file_hash
        else None
    )

    if not file_obj:
        raise exceptions.HTTPException(status_code=404, detail="File not found")

    deleted = await api_initializer.storage_manager.delete_file(file_obj.file_path)
    if not deleted:
        raise exceptions.HTTPException(status_code=404, detail="File not found on disk")

    _remove_file_metadata(file_obj.file_hash)
    record(
        api_initializer.database_handler,
        "file_deleted",
        user_id,
        f"File {Path(file_obj.file_path).name} deleted",
        file=file_obj.file_path,
    )

    return {
        "status_code": 200,
        "message": "File deleted successfully",
        "file_url": request.file_url,
    }


@router.post("/api/v1/storage/cleanup-orphaned", status_code=200)
async def cleanup_orphaned_storage_files_route(
    request: CleanupOrphanedRequest,
) -> dict:
    """Remove unreferenced files from storage. Server Owner only.

    Files newer than ``ORPHAN_GRACE_SECONDS`` and derived previews (``lqip``) are left alone; a
    preview is removed together with the file it was made from. Nothing is deleted when the
    database cannot be read.
    """
    user_id = await run_in_threadpool(
        require_privilege, request.auth_token, "manage_storage"
    )

    storage_root = _get_storage_root()
    if not storage_root.exists():
        return {
            "status_code": 200,
            "message": "Storage path does not exist",
            "subdirectory": request.subdirectory,
            "deleted_count": 0,
        }

    existing_dirs = sorted(
        item.name for item in storage_root.iterdir() if item.is_dir()
    )
    requested = request.subdirectory or "all"
    target_dirs = [
        d
        for d in _target_directories(requested, existing_dirs)
        if d in existing_dirs and d not in DERIVED_DIRECTORIES
    ]

    referenced_paths = _load_referenced_paths()
    if referenced_paths is None:
        raise exceptions.HTTPException(
            status_code=503,
            detail="Cannot read the file index, so nothing was deleted.",
        )

    cutoff = time.time() - ORPHAN_GRACE_SECONDS
    deleted_count = 0

    for directory in target_dirs:
        sub_dir = storage_root / directory
        for file_path in sub_dir.glob("*"):
            if not file_path.is_file() or file_path.stat().st_mtime > cutoff:
                continue

            relative_path = str(file_path.relative_to(storage_root)).replace("\\", "/")
            if relative_path in referenced_paths:
                continue

            file_object = _find_file_object(relative_path)
            if file_object and await _is_file_protected(
                _build_public_storage_url(file_object[0])
            ):
                continue

            if not await api_initializer.storage_manager.delete_file(relative_path):
                continue
            deleted_count += 1

            if file_object:
                file_hash, lqip_path = file_object
                if lqip_path:
                    await api_initializer.storage_manager.delete_file(lqip_path)
                _remove_file_metadata(file_hash)

    if deleted_count:
        record(
            api_initializer.database_handler,
            "storage_cleaned",
            user_id,
            f"{deleted_count} unused files deleted",
            count=deleted_count,
        )
    return {
        "status_code": 200,
        "message": "Orphaned files cleanup completed successfully",
        "subdirectory": request.subdirectory,
        "deleted_count": deleted_count,
    }


@router.get(remote_files.ROUTE, status_code=200)
async def serve_remote_file(url: str, sig: str, request: Request) -> responses.Response:
    """A file another server holds, fetched here so that server never sees who is reading it.

    Only addresses this instance signed are fetched (see ``federation/remote_files.py``). ``Range`` is passed
    on, so that video and audio can be played from the middle.
    """
    if not remote_files.is_signed(url, sig, api_initializer.config.JWT_SECRET):
        raise exceptions.HTTPException(status_code=404, detail="File not found")

    storage = api_initializer.storage_manager
    largest_mb = storage.largest_file_mb()
    max_bytes = largest_mb * 1024 * 1024

    connection = remote_files.open_remote(
        url, range_header=request.headers.get("range")
    )
    try:
        remote = await connection.__aenter__()
    except Exception as exc:  # whatever is wrong with their server is one answer here
        logger.info(f"Could not fetch a remote file: {exc}")
        raise exceptions.HTTPException(
            status_code=502, detail="The file could not be fetched from its server."
        ) from exc

    async def close() -> None:
        await connection.__aexit__(None, None, None)

    length = remote.headers.get("content-length", "")
    if length.isdigit() and int(length) > max_bytes:
        await close()
        raise exceptions.HTTPException(
            status_code=502, detail="The file is too large to be fetched."
        )

    async def body() -> AsyncIterator[bytes]:
        received = 0
        try:
            async for chunk in remote.aiter_bytes():
                received += len(chunk)
                if received > max_bytes:
                    # The status has gone out already: breaking off is what tells the reader it is incomplete.
                    raise ValueError("The remote file is larger than allowed.")
                yield chunk
        finally:
            await close()

    media_type = remote.headers.get("content-type", "").split(";")[0].strip().lower()
    inline = media_type in remote_files.INLINE_TYPES
    headers = {
        "Content-Disposition": "inline" if inline else "attachment",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; sandbox",
        "Cache-Control": "private, max-age=86400",
        "Accept-Ranges": "bytes",
    }
    # Their length and range describe the bytes as sent, so they only hold if nothing was compressed.
    if "content-encoding" not in remote.headers:
        for name in ("Content-Length", "Content-Range"):
            if name.lower() in remote.headers:
                headers[name] = remote.headers[name.lower()]
    return responses.StreamingResponse(
        body(),
        status_code=206 if remote.status_code == 206 else 200,
        media_type=media_type if inline else "application/octet-stream",
        headers=headers,
    )


@router.get("/storage/{file_hash}", status_code=200)
async def serve_file_by_hash(file_hash: str, request: Request) -> responses.Response:
    """Serve a file by its SHA-256 content hash with proper caching headers.

    Honors a ``?variant=lqip`` query parameter: when present (and the
    file has a generated low-quality image placeholder), serves that
    tiny WebP derivative instead of the original. Used by the client's
    ProgressiveImage component to paint something on the very first
    render before the full file finishes downloading.
    """
    if not is_sha256_hash(file_hash):
        raise exceptions.HTTPException(status_code=404, detail="File not found")

    file_object = api_initializer.database_handler.get_file_object_by_hash(file_hash)
    if not file_object:
        raise exceptions.HTTPException(status_code=404, detail="File not found")

    # LQIP branch: serve the small placeholder when the caller asked
    # for it and one exists for this hash. The placeholder gets a
    # DIFFERENT ETag (suffix `-lqip`) so an intermediate cache can't
    # confuse a full response for a placeholder of the same URL.
    variant = request.query_params.get("variant", "").lower()
    serving_lqip = variant == "lqip" and bool(getattr(file_object, "lqip_path", None))

    etag = f'"{file_hash}-lqip"' if serving_lqip else f'"{file_hash}"'

    # Conditional request — return 304 if client already has this version
    if_none_match = request.headers.get("if-none-match", "").strip()
    if if_none_match == etag or if_none_match == file_hash:
        return responses.Response(
            status_code=304,
            headers={
                "ETag": etag,
                "Cache-Control": "public, max-age=31536000, immutable",
            },
        )

    target_relative = file_object.lqip_path if serving_lqip else file_object.file_path
    try:
        normalized_path = normalize_storage_relative_path(target_relative)
    except ValueError:
        raise exceptions.HTTPException(status_code=404, detail="File not found")

    storage = api_initializer.storage_manager
    try:
        if serving_lqip:
            # Placeholders are stored unencrypted (see the generator in storage_manager).
            size = await storage.backend.size(normalized_path)
            read = partial(storage.backend.iter_range, normalized_path)
        else:
            size, read = await storage.open_file(normalized_path, file_object.encrypted)
    except exceptions.HTTPException:
        raise
    except Exception as exc:
        logger.error(f"Failed to read hash-addressed file {file_hash}: {exc}")
        raise exceptions.HTTPException(status_code=404, detail="File not found")

    # Use magic-detected MIME type stored at upload time for the
    # original; LQIPs are always WebP regardless of the source type.
    content_type = (
        "image/webp"
        if serving_lqip
        else (file_object.mime_type or "application/octet-stream")
    )
    filename = Path(normalized_path).name

    cache_headers: dict[str, str] = {
        "Cache-Control": "public, max-age=31536000, immutable",
    }
    last_modified = http_last_modified(file_object.created_at)
    if last_modified is not None:
        cache_headers["Last-Modified"] = last_modified

    return _build_storage_response(
        size=size,
        read=read,
        media_type=content_type,
        filename=filename,
        range_header=request.headers.get("range"),
        etag=etag,
        extra_headers=cache_headers,
    )
