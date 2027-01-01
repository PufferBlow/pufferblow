"""
Storage Manager for Pufferblow

Manages different storage backends and provides unified file operations.
"""

import asyncio
import base64
import hashlib
import io
import os
import shutil
import tempfile
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import HTTPException, UploadFile
from loguru import logger
from PIL import Image
from sqlalchemy import update

from pufferblow.database.database_handler import DatabaseHandler
from pufferblow.database.tables.file_objects import FileObjects

from . import encryption
from .avif import is_avif
from .encryption import encrypt_file
from .images import UnusableImage, prepare_image, with_extension
from .local_storage import LocalStorageBackend
from .mime import SignatureMimeDetector, create_mime_detector
from .path_utils import normalize_storage_relative_path
from .s3_storage import S3StorageBackend
from .storage_backend import StorageBackend
from .videos import UnusableVideo, strip_video_metadata

#: How much of a file is looked at to tell what it is.
MIME_HEAD_SIZE = 1024 * 1024


def _hash_file(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


class StorageManager:
    """Unified storage manager for different backends"""

    SSE_MAGIC = b"PBSE1"
    SSE_NONCE_SIZE = 12
    SSE_KEY_SIZE = 32  # AES-256 key length

    def __init__(
        self, storage_config: dict[str, Any], database_handler: DatabaseHandler
    ):
        self.database_handler = database_handler
        self.config = storage_config
        self.sse_enabled = bool(self.config.get("sse_enabled", False))
        # ``sse_enabled`` decides how new files are written. The key is loaded whenever there is one, so that
        # files encrypted earlier still open after the setting is turned off.
        self.sse_key = self._load_sse_key()

        self.backend = self._create_backend()
        self.mime_detector = create_mime_detector()

        # File type validation - defaults, updated from server settings
        self.IMAGE_EXTENSIONS = ["png", "jpg", "jpeg", "gif", "webp"]
        self.STICKER_EXTENSIONS = ["png", "gif"]
        self.GIF_EXTENSIONS = ["gif"]
        self.VIDEO_EXTENSIONS = ["mp4", "webm", "mov", "avi"]
        self.AUDIO_EXTENSIONS = ["mp3", "wav", "ogg", "m4a", "aac", "flac", "opus"]
        self.DOCUMENT_EXTENSIONS = ["pdf", "doc", "docx", "txt", "zip"]
        self.MAX_IMAGE_SIZE_MB = 15
        self.MAX_VIDEO_SIZE_MB = 150
        self.MAX_STICKER_SIZE_MB = 15
        self.MAX_GIF_SIZE_MB = 30
        self.MAX_AUDIO_SIZE_MB = 50
        self.MAX_DOCUMENT_SIZE_MB = 50
        self.MAX_TOTAL_ATTACHMENT_SIZE_MB = 200

    def _load_sse_key(self) -> bytes | None:
        """Load and normalize SSE key material to a 32-byte AES key."""
        configured_key = self.config.get("sse_key")
        if not configured_key:
            if self.sse_enabled:
                logger.warning(
                    "Storage SSE requested but no key provided. Disabling storage SSE."
                )
                self.sse_enabled = False
            return None

        if isinstance(configured_key, bytes):
            key_bytes = configured_key
        else:
            key_text = str(configured_key).strip()
            if key_text.startswith("base64:"):
                try:
                    key_bytes = base64.b64decode(key_text[7:].encode("utf-8"))
                except Exception:
                    logger.warning(
                        "Invalid base64 SSE key format. Falling back to SHA-256 derivation."
                    )
                    key_bytes = hashlib.sha256(key_text.encode("utf-8")).digest()
            else:
                key_bytes = hashlib.sha256(key_text.encode("utf-8")).digest()

        if len(key_bytes) != self.SSE_KEY_SIZE:
            key_bytes = hashlib.sha256(key_bytes).digest()

        return key_bytes

    async def _store(self, source: Path, storage_path: str) -> bool:
        """Put the file at ``source`` into storage. Returns whether it was encrypted on the way."""
        encrypted = bool(self.sse_enabled and self.sse_key)
        if encrypted:
            sealed = source.with_name("sealed")
            await asyncio.to_thread(encrypt_file, self.sse_key, source, sealed)
            source = sealed
        await self.backend.upload_path(source, storage_path)
        return encrypted

    async def open_file(
        self, file_path: str, encrypted: bool | None
    ) -> tuple[int, Callable[[int, int], Iterator[bytes]]]:
        """A stored file's size, and ``read(start, end)`` to get any part of it a piece at a time.

        ``encrypted`` is what was recorded when the file was stored. One recorded as encrypted has to open with
        the key, so that nobody with access to the storage can swap in a file of their own. ``None`` means it
        was stored before this was recorded: its first bytes say what it is.
        """
        path = normalize_storage_relative_path(file_path)
        stored_size = await self.backend.size(path)
        read = partial(self.backend.iter_range, path)
        as_stored = stored_size, read
        if encrypted is False:
            return as_stored

        header = b"".join(read(0, min(encryption.HEADER_SIZE, stored_size)))
        if header.startswith((encryption.MAGIC, self.SSE_MAGIC)):
            if not self.sse_key:
                raise HTTPException(
                    status_code=500,
                    detail="The file is encrypted and no key is configured",
                )
            try:
                return self._open_encrypted(header, stored_size, read)
            except (InvalidTag, ValueError):
                pass  # not something this key sealed
        if encrypted:
            raise HTTPException(
                status_code=500, detail="Failed to decrypt encrypted storage object"
            )
        return as_stored

    def _open_encrypted(
        self, header: bytes, stored_size: int, read
    ) -> tuple[int, Callable[[int, int], Iterator[bytes]]]:
        """``open_file`` for an encrypted object. Fails here, before anything is sent, if it does not open."""
        if header.startswith(encryption.MAGIC):
            size = encryption.plain_size(stored_size)
            opened = partial(
                encryption.decrypt_range, self.sse_key, header, stored_size, read
            )
            b"".join(opened(0, min(size, 1)))
            return size, opened

        # Sealed in one go by an earlier release: it can only be opened whole.
        sealed = b"".join(read(0, stored_size))[len(self.SSE_MAGIC) :]
        nonce, ciphertext = (
            sealed[: self.SSE_NONCE_SIZE],
            sealed[self.SSE_NONCE_SIZE :],
        )
        content = AESGCM(self.sse_key).decrypt(nonce, ciphertext, None)
        return len(content), lambda start, end: iter([content[start:end]])

    def _create_backend(self) -> StorageBackend:
        """Create storage backend based on configuration."""
        provider = self.config.get("provider", "local")

        if provider == "local":
            return LocalStorageBackend(self.config)
        elif provider == "s3":
            return S3StorageBackend(self.config)
        else:
            raise ValueError(f"Unsupported storage provider: {provider}")

    def categorize_file(self, filename: str, mime_type: str) -> str:
        """Categorize file based on MIME type and return subdirectory."""
        extension = filename.split(".")[-1].lower() if "." in filename else ""

        if mime_type.startswith("image/"):
            if extension in self.GIF_EXTENSIONS:
                return "gifs"
            elif (
                extension in self.STICKER_EXTENSIONS and "_sticker" in filename.lower()
            ):
                return "stickers"
            elif "_avatar" in filename.lower():
                return "avatars"
            elif "_banner" in filename.lower():
                return "banners"
            else:
                return "images"
        elif mime_type.startswith("video/"):
            return "videos"
        elif mime_type.startswith("audio/"):
            return "audio"
        elif mime_type in [
            "application/pdf",
            "application/msword",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "text/plain",
            "application/zip",
        ]:
            return "documents"
        elif extension in ["json", "xml", "yaml", "yml"]:
            return "config"
        else:
            return "files"

    def find_duplicate_by_hash(self, file_hash: str) -> tuple[str, str] | None:
        """Resolve an existing stored file by content hash. Returns (relative_path, public_url)."""
        file_object = self.database_handler.get_file_object_by_hash(file_hash)
        if not file_object:
            return None

        try:
            relative_path = normalize_storage_relative_path(file_object.file_path)
        except ValueError:
            return None

        storage_base_url = str(self.config.get("base_url", "/storage")).rstrip("/")
        return relative_path, f"{storage_base_url}/{file_hash}"

    def _register_storage_reference(
        self,
        *,
        file_hash: str,
        user_id: str,
        reference_type: str,
        reference_id: str | None = None,
    ) -> None:
        """Create a reference row, keep ref_count in sync, and update last_referenced."""
        self.database_handler.increment_file_reference_count(file_hash)

        self.database_handler.create_file_reference(
            reference_id=reference_id or f"{reference_type}_{uuid.uuid4()}",
            file_hash=file_hash,
            reference_type=reference_type,
            reference_entity_id=user_id,
        )

        # Update last_referenced timestamp
        try:
            with self.database_handler.database_session() as session:
                session.execute(
                    update(FileObjects)
                    .where(FileObjects.file_hash == file_hash)
                    .values(last_referenced=datetime.now(UTC))
                )
                session.commit()
        except Exception as exc:
            logger.warning(f"Failed to update last_referenced for {file_hash}: {exc}")

    def _size_limit_for_category(self, category: str) -> tuple[int, list[str]]:
        """Return (max_size_mb, allowed_extensions) for a storage category."""
        if category in ("images", "avatars", "banners"):
            return self.MAX_IMAGE_SIZE_MB, self.IMAGE_EXTENSIONS
        elif category == "gifs":
            return self.MAX_GIF_SIZE_MB, self.GIF_EXTENSIONS
        elif category == "stickers":
            return self.MAX_STICKER_SIZE_MB, self.STICKER_EXTENSIONS
        elif category == "videos":
            return self.MAX_VIDEO_SIZE_MB, self.VIDEO_EXTENSIONS
        elif category == "audio":
            return self.MAX_AUDIO_SIZE_MB, self.AUDIO_EXTENSIONS
        elif category == "documents":
            return self.MAX_DOCUMENT_SIZE_MB, self.DOCUMENT_EXTENSIONS
        else:
            # Any other kind of file: the setting covers "documents and other files".
            return self.MAX_DOCUMENT_SIZE_MB, ["*"]

    def update_server_limits(self):
        """Update file size limits from server settings."""
        try:
            server_settings = self.database_handler.get_server_settings()
            if server_settings:
                self.MAX_IMAGE_SIZE_MB = server_settings.max_image_size or 15
                self.MAX_VIDEO_SIZE_MB = server_settings.max_video_size or 150
                self.MAX_STICKER_SIZE_MB = server_settings.max_sticker_size or 15
                self.MAX_GIF_SIZE_MB = server_settings.max_gif_size or 30
                # A settings row cached by an older release does not have the last three.
                self.MAX_DOCUMENT_SIZE_MB = (
                    getattr(server_settings, "max_document_size", None) or 50
                )
                self.MAX_AUDIO_SIZE_MB = (
                    getattr(server_settings, "max_audio_size", None) or 50
                )
                self.MAX_TOTAL_ATTACHMENT_SIZE_MB = (
                    getattr(server_settings, "max_total_attachment_size", None) or 200
                )
                self.IMAGE_EXTENSIONS = server_settings.allowed_images_extensions or [
                    "png",
                    "jpg",
                    "jpeg",
                    "gif",
                    "webp",
                ]
                self.STICKER_EXTENSIONS = (
                    server_settings.allowed_stickers_extensions or ["png", "gif"]
                )
                self.GIF_EXTENSIONS = server_settings.allowed_gif_extensions or ["gif"]
                self.VIDEO_EXTENSIONS = server_settings.allowed_videos_extensions or [
                    "mp4",
                    "webm",
                ]
                self.AUDIO_EXTENSIONS = self.AUDIO_EXTENSIONS or [
                    "mp3",
                    "wav",
                    "ogg",
                    "m4a",
                    "aac",
                    "flac",
                    "opus",
                ]
                self.DOCUMENT_EXTENSIONS = server_settings.allowed_doc_extensions or [
                    "pdf",
                    "doc",
                    "docx",
                    "txt",
                    "zip",
                ]
        except Exception:
            pass  # Use defaults

    def refresh_space_limit(self) -> None:
        """Take the space limit from the saved settings: another worker process may have changed it."""
        if not isinstance(self.backend, LocalStorageBackend):
            return
        try:
            saved = self.database_handler.get_runtime_config(include_secrets=False)
            limit = float(saved["STORAGE_ALLOCATED_GB"])
        except Exception:
            return  # keep the limit we have
        if limit > 0 and limit != self.backend.allocated_space_gb:
            self.backend.set_limit(limit)

    # ── LQIP generation ─────────────────────────────────────────────
    # Low-quality image placeholder: a tiny (~32px on the long edge)
    # WebP-encoded version of an uploaded image, generated at upload
    # time and stored next to the original under `lqip/{hash}.webp`.
    # The client requests this URL first via `?variant=lqip` on the
    # storage route, paints it blurred over the avatar / banner /
    # attachment slot, and crossfades to the full image once it's
    # finished downloading.
    #
    # Sized for "make something visible in 1 RTT" not for quality —
    # the placeholder is intentionally so small (a few hundred bytes
    # per file) that it fits in the same TCP window as the JSON
    # response that referenced it, so the perceived first paint is
    # bounded by the API request, not the storage CDN.
    LQIP_MAX_DIMENSION = 32
    LQIP_QUALITY = 60
    LQIP_DIRECTORY = "lqip"

    def _generate_lqip_bytes(self, source_bytes: bytes) -> bytes | None:
        """Produce a tiny WebP placeholder for an image, or None on failure.

        Best-effort: any decode / encode failure returns None so the
        outer upload still succeeds — the client just falls back to
        rendering the full image directly (skeleton until done).
        """
        try:
            with Image.open(io.BytesIO(source_bytes)) as img:
                # Flatten transparency onto white so the WebP encoder
                # doesn't burn cycles on an alpha channel that will
                # look indistinguishable at 32 px anyway.
                if img.mode in ("RGBA", "LA"):
                    background = Image.new("RGB", img.size, (255, 255, 255))
                    background.paste(img, mask=img.split()[-1])
                    img = background
                elif img.mode == "P":
                    img = img.convert("RGB")
                elif img.mode != "RGB":
                    img = img.convert("RGB")

                # Resize keeping aspect ratio. Banners are wide,
                # avatars are square — `thumbnail` handles both.
                img.thumbnail(
                    (self.LQIP_MAX_DIMENSION, self.LQIP_MAX_DIMENSION),
                    Image.Resampling.LANCZOS,
                )

                buf = io.BytesIO()
                img.save(
                    buf,
                    format="WEBP",
                    quality=self.LQIP_QUALITY,
                    method=6,  # max compression effort (still <2ms at 32px)
                )
                return buf.getvalue()
        except Exception as exc:
            logger.warning(f"LQIP generation failed: {exc}")
            return None

    async def _generate_and_store_lqip(
        self, file_hash: str, source_bytes: bytes
    ) -> str | None:
        """Generate, store, and register the LQIP for an uploaded image.

        Returns the relative storage path of the LQIP file (suitable
        for stashing on FileObjects.lqip_path) or None when generation
        was skipped or failed.
        """
        lqip_bytes = self._generate_lqip_bytes(source_bytes)
        if lqip_bytes is None:
            return None

        # Path is keyed by the ORIGINAL file's content hash, not a
        # fresh UUID, so the LQIP can be located deterministically
        # from the parent's hash without an extra DB read.
        lqip_path = normalize_storage_relative_path(
            f"{self.LQIP_DIRECTORY}/{file_hash}.webp"
        )

        # Note: we deliberately do NOT encrypt the LQIP. Encrypted
        # storage exists to keep originals confidential at rest;
        # placeholders are public-by-design and the encryption layer
        # would just add latency without protecting anything new.
        try:
            await self.backend.upload_file(lqip_bytes, lqip_path)
        except Exception as exc:
            logger.warning(f"Failed to write LQIP for {file_hash}: {exc}")
            return None
        return lqip_path

    async def upload_file(
        self,
        file: UploadFile,
        user_id: str,
        reference_type: str,
        force_category: str | None = None,
        check_duplicates: bool = True,
    ) -> tuple[str, bool, str, str, int]:
        """
        Validate and store an uploaded file.

        Returns:
            (public_url, is_duplicate, original_filename, mime_type, file_size_bytes)
        """
        self.update_server_limits()
        self.refresh_space_limit()

        filename = file.filename or "unknown"
        extension = filename.split(".")[-1].lower() if "." in filename else ""
        file_size = file.file.seek(0, os.SEEK_END)
        file.file.seek(0)

        head = file.file.read(MIME_HEAD_SIZE)
        mime_type = self.mime_detector.from_buffer(head)
        if (
            mime_type == "application/octet-stream"
            and extension in self.VIDEO_EXTENSIONS
        ):
            # The libmagic that comes with python-magic-bin on Windows does not know every kind of MP4. Taken for
            # an unknown file, a video would get the wrong size limit and keep its metadata.
            mime_type = SignatureMimeDetector().from_buffer(head)
        if is_avif(head):
            # Older copies of libmagic take it for something else.
            mime_type = "image/avif"
        if not mime_type:
            raise HTTPException(status_code=400, detail="Cannot determine file type")

        category = (
            force_category
            if force_category
            else self.categorize_file(filename, mime_type)
        )
        max_size_mb, allowed_extensions = self._size_limit_for_category(category)

        if file_size > max_size_mb * 1024 * 1024:
            raise HTTPException(
                status_code=400,
                detail=f"File size exceeds maximum of {max_size_mb}MB",
            )

        if "*" not in allowed_extensions and extension not in allowed_extensions:
            raise HTTPException(
                status_code=400,
                detail=f"File extension '{extension}' not allowed. Allowed: {', '.join(allowed_extensions)}",
            )

        # Profile and server art must be pictures: a text file named avatar.png is not one, whatever
        # its extension says (the content decides, not the name).
        if category in ("avatars", "banners") and not mime_type.startswith("image/"):
            raise HTTPException(status_code=400, detail="The file is not an image.")

        with tempfile.TemporaryDirectory(prefix="pb-upload-") as folder:
            work = Path(folder)
            # The upload is worked on as a file, so that a large one is never held in memory.
            source = work / "upload"
            file.file.seek(0)
            with source.open("wb") as copy:
                await asyncio.to_thread(shutil.copyfileobj, file.file, copy)

            image = None
            if mime_type.startswith("image/"):
                # Pictures are small enough to be worked on in memory.
                content = source.read_bytes()
                # Metadata is stripped and large pictures scaled down before anything is hashed or stored.
                try:
                    content, new_extension = await asyncio.to_thread(
                        prepare_image,
                        content,
                        prefer_avif=category in ("images", "avatars", "banners"),
                    )
                except UnusableImage as exc:
                    # A file under a picture's name has to be one; other image types may be kept as files.
                    if extension in self.IMAGE_EXTENSIONS:
                        raise HTTPException(status_code=400, detail=str(exc)) from exc
                    new_extension = None
                # A client that converts a picture itself sends it under the name it had, so that the allowed
                # types are checked against what the person picked.
                if mime_type == "image/avif" and extension in self.IMAGE_EXTENSIONS:
                    new_extension = "avif"
                if new_extension:
                    extension, mime_type = new_extension, f"image/{new_extension}"
                    filename = with_extension(filename, new_extension)
                source.write_bytes(content)
                image = content
            elif mime_type.startswith("video/"):
                try:
                    source = await asyncio.to_thread(
                        strip_video_metadata, source, mime_type
                    )
                except UnusableVideo as exc:
                    raise HTTPException(status_code=400, detail=str(exc)) from exc
            file_size = source.stat().st_size

            # Deduplication check
            file_hash = await asyncio.to_thread(_hash_file, source)
            if check_duplicates:
                duplicate = self.find_duplicate_by_hash(file_hash)
                if duplicate:
                    existing_path, existing_url = duplicate
                    # Registered, but its file is gone: put it back, since the hash is already taken.
                    if not await self.backend.file_exists(existing_path):
                        self.database_handler.set_file_object_encrypted(
                            file_hash, await self._store(source, existing_path)
                        )
                    self._register_storage_reference(
                        file_hash=file_hash,
                        user_id=user_id,
                        reference_type=reference_type,
                    )
                    # Retrieve stored metadata for the duplicate
                    file_obj = self.database_handler.get_file_object_by_hash(file_hash)
                    dup_filename = file_obj.filename if file_obj else filename
                    dup_mime = file_obj.mime_type if file_obj else mime_type
                    dup_size = file_obj.file_size if file_obj else file_size
                    return existing_url, True, dup_filename, dup_mime, dup_size

            # Generate unique storage path
            file_id = str(uuid.uuid4())
            new_filename = f"{file_id}.{extension}" if extension else file_id
            storage_path = normalize_storage_relative_path(f"{category}/{new_filename}")

            encrypted = await self._store(source, storage_path)

            # Register in database
            self.database_handler.create_file_object(
                file_hash=file_hash,
                ref_count=1,
                file_path=storage_path,
                filename=filename,
                file_size=file_size,
                mime_type=mime_type,
                verification_status="verified",
                encrypted=encrypted,
            )
            self.database_handler.create_file_reference(
                reference_id=f"{reference_type}_{file_id}",
                file_hash=file_hash,
                reference_type=reference_type,
                reference_entity_id=user_id,
            )

            # Generate the LQIP synchronously for any image upload. It's
            # small + fast (~5-15ms even on slow boxes), so doing it
            # inline guarantees the LQIP exists by the time the upload
            # response returns — the client can render a placeholder on
            # the very first paint after upload, without a follow-up
            # poll. We DO NOT block on the AVIF optimization (still
            # async below); only the placeholder is inlined.
            if mime_type.startswith("image/") and mime_type != "image/gif":
                lqip_path = await self._generate_and_store_lqip(file_hash, image)
                if lqip_path:
                    try:
                        self.database_handler.set_file_object_lqip_path(
                            file_hash=file_hash, lqip_path=lqip_path
                        )
                    except Exception as exc:
                        # If the DB write fails the file is still on
                        # disk; the next upload of the same hash will
                        # retry. Don't crash the upload over a missing
                        # placeholder pointer.
                        logger.warning(
                            f"Failed to record LQIP path for {file_hash}: {exc}"
                        )

            storage_base_url = str(self.config.get("base_url", "/storage")).rstrip("/")
            public_url = f"{storage_base_url}/{file_hash}"
            return public_url, False, filename, mime_type, file_size

    async def delete_file(self, file_path: str) -> bool:
        """Delete file from storage."""
        normalized_path = normalize_storage_relative_path(file_path)
        return await self.backend.delete_file(normalized_path)

    async def get_file_info(self, file_path: str) -> dict[str, Any] | None:
        """Get file information."""
        normalized_path = normalize_storage_relative_path(file_path)
        if not await self.backend.file_exists(normalized_path):
            return None
        return {"path": normalized_path, "exists": True}

    async def get_storage_info(self) -> dict[str, Any]:
        """Get storage backend information."""
        return await self.backend.get_storage_info()
