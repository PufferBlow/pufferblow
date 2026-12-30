"""Move uploaded files between storage backends (local <-> S3), driven by the ``file_objects`` index.

Used by ``pufferblow storage migrate`` and by ``scripts/storage/migrate_storage.py``.
"""

from __future__ import annotations

from typing import Any

from loguru import logger
from sqlalchemy import select

from pufferblow.api.database.tables.file_objects import FileObjects
from pufferblow.api.storage.local_storage import LocalStorageBackend
from pufferblow.api.storage.path_utils import normalize_storage_relative_path
from pufferblow.api.storage.s3_storage import S3StorageBackend
from pufferblow.api.storage.storage_backend import StorageBackend


class StorageMigrator:
    """Handles migration between storage backends."""

    def __init__(
        self,
        source_config: dict[str, Any],
        target_config: dict[str, Any],
        database_handler,
    ):
        self.source_config = source_config
        self.target_config = target_config
        self.database_handler = database_handler

        self.source_backend = self._create_backend(source_config)
        self.target_backend = self._create_backend(target_config)

        self.stats = {
            "total_files": 0,
            "migrated_files": 0,
            "failed_files": 0,
            "skipped_files": 0,
            "total_size": 0,
            "migrated_size": 0,
        }

    def _create_backend(self, config: dict[str, Any]) -> StorageBackend:
        """Create storage backend from config."""
        provider = config.get("provider", "local")
        if provider == "local":
            return LocalStorageBackend(config)
        if provider == "s3":
            return S3StorageBackend(config)
        raise ValueError(f"Unsupported storage provider: {provider}")

    async def migrate_all_files(
        self, batch_size: int = 10, dry_run: bool = False
    ) -> dict[str, Any]:
        """Migrate all files recorded in file_objects."""
        logger.info("Starting storage migration...")
        logger.info(f"Source: {self.source_config.get('provider', 'unknown')}")
        logger.info(f"Target: {self.target_config.get('provider', 'unknown')}")
        logger.info(f"Dry run: {dry_run}")

        all_files = await self._get_all_files_from_database()
        self.stats["total_files"] = len(all_files)
        logger.info(f"Found {len(all_files)} files to migrate")

        if dry_run:
            await self._analyze_files(all_files)
            logger.info("Dry run completed - no files migrated")
            return self.stats

        for index in range(0, len(all_files), batch_size):
            batch = all_files[index : index + batch_size]
            await self._migrate_batch(batch)
            progress = min(index + batch_size, len(all_files))
            logger.info(f"Migrated {progress}/{len(all_files)} files")

        logger.info(f"Migration completed successfully with stats: {self.stats}")
        return self.stats

    async def _get_all_files_from_database(self) -> list[dict[str, Any]]:
        """Get tracked file records from file_objects."""
        try:
            with self.database_handler.database_session() as session:
                files = session.execute(select(FileObjects)).scalars().all()
            return [
                {
                    "file_hash": file_obj.file_hash,
                    "file_path": file_obj.file_path,
                    "file_size": file_obj.file_size,
                    "mime_type": file_obj.mime_type,
                }
                for file_obj in files
            ]
        except Exception as exc:
            # Not "no files": reporting a clean zero-file migration when the file index cannot be read
            # would tell the operator the move succeeded while nothing was copied.
            logger.error(f"Failed to get files from database: {exc}")
            raise

    async def _analyze_files(self, files: list[dict[str, Any]]) -> None:
        """Analyze size impact for a dry run."""
        for file_info in files:
            self.stats["total_size"] += file_info.get("file_size", 0)

        logger.info(f"Total files: {len(files)}")
        logger.info(f"Total size: {self.stats['total_size'] / (1024**3):.2f} GB")

    async def _migrate_batch(self, batch: list[dict[str, Any]]) -> None:
        """Migrate a batch of indexed storage files."""
        for file_info in batch:
            try:
                file_path = normalize_storage_relative_path(file_info["file_path"])
                file_size = file_info.get("file_size", 0)

                if not await self.source_backend.file_exists(file_path):
                    logger.warning(f"Source file not found: {file_path}")
                    self.stats["skipped_files"] += 1
                    continue

                content = await self.source_backend.download_file(file_path)
                if len(content) != file_size:
                    logger.warning(
                        f"Size mismatch for {file_path}: expected {file_size}, got {len(content)}"
                    )

                await self.target_backend.upload_file(content, file_path)
                self.stats["migrated_files"] += 1
                self.stats["migrated_size"] += len(content)
            except Exception as exc:
                logger.error(
                    f"Failed to migrate {file_info.get('file_path', 'unknown')}: {exc}"
                )
                self.stats["failed_files"] += 1
