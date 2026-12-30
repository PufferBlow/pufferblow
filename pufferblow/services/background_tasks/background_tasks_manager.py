import asyncio
import io
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from loguru import logger
from PIL import Image
from sqlalchemy import select
from sqlalchemy.engine import URL

from pufferblow.database.database_handler import DatabaseHandler
from pufferblow.services.background_tasks.analytics_mixin import (
    BackgroundTaskAnalyticsMixin,
)
from pufferblow.services.background_tasks.scheduler_mixin import (
    BackgroundTaskSchedulerMixin,
)

try:
    from pufferblow.storage.storage_manager import StorageManager
except ImportError:
    StorageManager = None
from pufferblow.core.config.config_model import Config
from pufferblow.database.tables.file_objects import FileObjects
from pufferblow.storage.path_utils import (
    DERIVED_DIRECTORIES,
    ORPHAN_GRACE_SECONDS,
)


class BackgroundTasksManager(
    BackgroundTaskSchedulerMixin, BackgroundTaskAnalyticsMixin
):
    """Background task coordinator for scheduled maintenance and analytics."""

    def __init__(
        self,
        database_handler: DatabaseHandler,
        storage_manager: StorageManager,
        config: Config,
    ):
        """Initialize the instance."""
        self.database_handler = database_handler
        self.storage_manager = storage_manager
        self.config = config
        self.tasks: dict[str, dict[str, Any]] = {}
        self.executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="bg-task")
        self.running_tasks: dict[str, asyncio.Task] = {}
        self.task_stats: dict[str, dict[str, Any]] = {}
        self.chart_data: dict[str, dict[str, Any]] = {}
        self.logger = logging.getLogger(__name__)
        self._initialize_chart_data()

    async def sweep_expired_dms(self):
        """Delete DM messages whose ``expires_at`` has passed.

        Powers the disappearing-DMs feature. Runs every 5 minutes;
        skipped silently when the database handler isn't ready
        (test boot path). Deletes the encryption-key rows alongside
        so we don't leak keys for messages that no longer exist.
        """
        try:
            count = self.database_handler.delete_expired_dm_messages()
            if count > 0:
                logger.info(f"Disappearing-DM sweep deleted {count} expired messages")
        except Exception as exc:
            logger.warning(f"Disappearing-DM sweep failed: {exc}")

    async def purge_command_idempotency_keys(self):
        """Forget remembered command results older than 24 hours (the retry window)."""
        try:
            count = self.database_handler.purge_idempotency_keys()
            if count > 0:
                logger.info(
                    f"Idempotency purge removed {count} expired command records"
                )
        except Exception as exc:
            logger.warning(f"Idempotency purge failed: {exc}")

    #: A file younger than this is never removed: an upload writes the file before its database row.
    ORPHAN_GRACE_SECONDS = ORPHAN_GRACE_SECONDS

    #: Folders whose files are derived from a registered file, not registered themselves.
    DERIVED_DIRECTORIES = DERIVED_DIRECTORIES

    async def cleanup_storage_orphaned_files(self):
        """Delete files on disk that no database row knows about.

        Only a file with no ``file_objects`` row, older than ``ORPHAN_GRACE_SECONDS`` and outside
        the derived folders (``lqip``) is removed. Registered files are never touched here, however
        few references they have: removing those is the owner's call (``/api/v1/storage/cleanup-orphaned``).
        """
        logger.info("Starting storage cleanup task")

        try:
            if not self.storage_manager:
                logger.info("Storage manager not available, skipping cleanup task")
                return

            registered = self._get_registered_file_paths()
            if registered is None:
                logger.warning(
                    "Storage cleanup skipped: the file index could not be read"
                )
                return

            all_categories = [
                "files",
                "images",
                "avatars",
                "banners",
                "gifs",
                "stickers",
                "videos",
                "audio",
                "documents",
                "config",
            ]

            cutoff = time.time() - self.ORPHAN_GRACE_SECONDS
            total_deleted = 0
            for category in all_categories:
                if category in self.DERIVED_DIRECTORIES:
                    continue
                for relative_path, modified_at in self._get_directory_files(category):
                    if relative_path in registered or modified_at > cutoff:
                        continue
                    if await self.storage_manager.delete_file(relative_path):
                        total_deleted += 1

            logger.info(
                f"Storage cleanup completed. Deleted {total_deleted} orphaned files from {len(all_categories)} categories"
            )
        except Exception as exc:
            logger.error(f"Storage cleanup failed: {str(exc)}")
            raise

    def _get_registered_file_paths(self) -> set[str] | None:
        """Relative paths of every registered file, or None when the index cannot be read."""
        try:
            with self.database_handler.database_session() as session:
                rows = session.execute(select(FileObjects.file_path)).all()
            return {str(row[0]).replace("\\", "/") for row in rows if row[0]}
        except Exception as exc:
            logger.error(f"Failed to read the file index: {str(exc)}")
            return None

    def _get_directory_files(self, subdirectory: str) -> list[tuple[str, float]]:
        """Every file in a storage subdirectory as ``(relative path, modified time)``."""
        try:
            sub_dir = Path(self.config.STORAGE_PATH) / subdirectory
            if not sub_dir.exists():
                return []

            return [
                (f"{subdirectory}/{file_path.name}", file_path.stat().st_mtime)
                for file_path in sub_dir.glob("*")
                if file_path.is_file()
            ]
        except Exception as exc:
            logger.error(
                f"Failed to get directory files for {subdirectory}: {str(exc)}"
            )
            return []

    def cleanup_expired_auth_tokens(self):
        """Clean up expired authentication tokens."""
        logger.info("Starting auth token cleanup task")
        try:
            count = self.database_handler.delete_expired_auth_tokens()
            logger.info(f"Auth token cleanup completed | removed={count}")
        except Exception as exc:
            logger.error(f"Auth token cleanup failed: {str(exc)}")
            raise

    def expire_stale_pings(self) -> None:
        """Transition pings that are past their expiry time to 'timeout' status."""
        logger.info("Running stale ping expiry task")
        try:
            count = self.database_handler.expire_stale_pings()
            logger.info(f"Stale ping expiry complete | transitioned={count}")
        except Exception as exc:
            logger.error(f"Stale ping expiry task failed: {str(exc)}")
            raise

    def optimize_image(
        self, file_path: str, file_hash: str, mime_type: str, category: str
    ):
        """Optimize uploaded images by converting them to AVIF format."""
        try:
            logger.info(
                f"Starting image optimization for {file_path} (category: {category})"
            )

            if mime_type in [
                "image/gif",
                "video/mp4",
                "video/webm",
                "video/mov",
                "video/avi",
            ]:
                logger.info(f"Skipping optimization for {mime_type} file: {file_path}")
                return

            supported_formats = ["image/png", "image/jpeg", "image/jpg", "image/webp"]
            if mime_type not in supported_formats:
                logger.info(
                    f"Skipping optimization for unsupported format {mime_type}: {file_path}"
                )
                return

            if not self.storage_manager:
                logger.error("Storage manager not available for image optimization")
                return

            if hasattr(self.storage_manager.backend, "storage_path"):
                full_file_path = (
                    Path(self.storage_manager.backend.storage_path) / file_path
                )
            else:
                logger.error("Cannot determine file path for optimization")
                return

            if not full_file_path.exists():
                logger.error(f"File does not exist for optimization: {full_file_path}")
                return

            with open(full_file_path, "rb") as file_obj:
                original_data = file_obj.read()

            original_size = len(original_data)
            logger.info(f"Original file size: {original_size} bytes")

            try:
                with Image.open(full_file_path) as img:
                    # AVIF here is a single still frame: converting an animated WebP/PNG would freeze it.
                    if getattr(img, "is_animated", False):
                        logger.info(
                            f"Skipping optimization for animated image: {file_path}"
                        )
                        return
                    if img.mode in ("RGBA", "LA", "P"):
                        background = Image.new("RGB", img.size, (255, 255, 255))
                        if img.mode == "P":
                            img = img.convert("RGBA")
                        background.paste(
                            img, mask=img.split()[-1] if img.mode == "RGBA" else None
                        )
                        img = background
                    elif img.mode != "RGB":
                        img = img.convert("RGB")

                    avif_buffer = io.BytesIO()
                    img.save(
                        avif_buffer,
                        format="AVIF",
                        quality=85,
                        optimize=True,
                        subsampling="4:4:4",
                    )

                    optimized_data = avif_buffer.getvalue()
                    optimized_size = len(optimized_data)
                    compression_ratio = (
                        (original_size - optimized_size) / original_size * 100
                    )
                    logger.info(
                        f"Optimized file size: {optimized_size} bytes ({compression_ratio:.1f}% reduction)"
                    )

                    if compression_ratio > 5:
                        original_name = full_file_path.stem
                        new_filename = f"{original_name}.avif"
                        new_file_path = full_file_path.parent / new_filename

                        with open(new_file_path, "wb") as file_obj:
                            file_obj.write(optimized_data)

                        full_file_path.unlink()
                        new_file_hash = self.storage_manager.compute_file_hash(
                            optimized_data
                        )
                        new_mime_type = "image/avif"
                        new_relative_path = (
                            f"{full_file_path.parent.name}/{new_filename}"
                        )

                        try:
                            self.database_handler.update_file_object(
                                old_file_hash=file_hash,
                                new_file_hash=new_file_hash,
                                new_file_path=new_relative_path,
                                new_file_size=optimized_size,
                                new_mime_type=new_mime_type,
                            )
                            self.database_handler.update_file_references(
                                old_file_hash=file_hash,
                                new_file_hash=new_file_hash,
                            )
                            # Re-key the LQIP to the new hash. The
                            # LQIP file's name on disk is
                            # `lqip/{hash}.webp`, so an AVIF pass
                            # that rewrites the hash would orphan
                            # the placeholder otherwise. We rename
                            # the disk file and update the DB row
                            # to keep `?variant=lqip` working under
                            # the new hash. Best-effort — if
                            # anything here fails we just clear
                            # lqip_path so the client falls back to
                            # skeleton without a placeholder for
                            # this one file.
                            try:
                                old_lqip_relative = f"{self.storage_manager.LQIP_DIRECTORY}/{file_hash}.webp"
                                new_lqip_relative = f"{self.storage_manager.LQIP_DIRECTORY}/{new_file_hash}.webp"
                                old_lqip_full = (
                                    Path(self.storage_manager.backend.storage_path)
                                    / old_lqip_relative
                                )
                                new_lqip_full = (
                                    Path(self.storage_manager.backend.storage_path)
                                    / new_lqip_relative
                                )
                                if old_lqip_full.exists():
                                    new_lqip_full.parent.mkdir(
                                        parents=True, exist_ok=True
                                    )
                                    old_lqip_full.rename(new_lqip_full)
                                    self.database_handler.set_file_object_lqip_path(
                                        file_hash=new_file_hash,
                                        lqip_path=new_lqip_relative,
                                    )
                            except Exception as lqip_exc:
                                logger.warning(
                                    f"Failed to re-key LQIP for {new_file_hash}: {lqip_exc}"
                                )
                                try:
                                    self.database_handler.set_file_object_lqip_path(
                                        file_hash=new_file_hash, lqip_path=None
                                    )
                                except Exception:
                                    pass
                            logger.info(
                                f"Successfully optimized image: {file_path} -> {new_relative_path}"
                            )
                            logger.info(
                                f"Compression achieved: {compression_ratio:.1f}% ({original_size} -> {optimized_size} bytes)"
                            )
                        except Exception as db_error:
                            logger.error(
                                f"Failed to update database after optimization: {str(db_error)}"
                            )
                            new_file_path.unlink()
                            with open(full_file_path, "wb") as file_obj:
                                file_obj.write(original_data)
                            raise
                    else:
                        logger.info(
                            f"Optimization not beneficial (only {compression_ratio:.1f}% reduction), keeping original file"
                        )
            except Exception as img_error:
                logger.error(
                    f"Image processing failed for {file_path}: {str(img_error)}"
                )
                raise
        except Exception as exc:
            logger.error(f"Image optimization failed for {file_path}: {str(exc)}")
            raise

    def _database_for_pg_tools(self) -> tuple[str, dict[str, str]]:
        """Where ``pg_dump`` finds this server's database, and the environment that carries its password.

        Taken from the connection the server is using, however it was configured (``config.toml`` or
        ``PUFFERBLOW_DATABASE_URI``). The password never goes on the command line, where other users could read it.
        """
        import os

        url = self.database_handler.database_engine.url
        if url.get_backend_name() != "postgresql":
            raise ValueError("Backups need a PostgreSQL database")

        env = os.environ.copy()
        password = url.password or url.query.get("password")
        if password:
            env["PGPASSWORD"] = str(password)

        address = URL.create(
            "postgresql",
            username=url.username,
            host=url.host,
            port=url.port,
            database=url.database,
            query={k: v for k, v in url.query.items() if k != "password"},
        )
        return address.render_as_string(hide_password=False), env

    async def create_database_backup(self) -> None:
        """Create a database backup file using pg_dump."""
        from datetime import datetime
        from pathlib import Path

        backup_path = Path(
            getattr(self.config, "BACKUP_PATH", "~/.pufferblow/backups")
        ).expanduser()
        backup_path.mkdir(parents=True, exist_ok=True)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"pufferblow_backup_{timestamp}.dump"
        filepath = backup_path / filename

        database, env = self._database_for_pg_tools()
        cmd = ["pg_dump", "-Fc", "-f", str(filepath), "-d", database]

        loop = asyncio.get_event_loop()
        result = await loop.run_in_executor(
            self.executor,
            lambda: __import__("subprocess").run(
                cmd, env=env, capture_output=True, text=True
            ),
        )

        if result.returncode != 0:
            raise RuntimeError(f"pg_dump failed: {result.stderr.strip()}")

        max_files = int(getattr(self.config, "BACKUP_MAX_FILES", 7))
        backups = sorted(backup_path.glob("pufferblow_backup_*.dump"))
        while len(backups) > max_files:
            backups.pop(0).unlink(missing_ok=True)

        logger.info(f"Database backup created: {filepath}")

    async def mirror_database(self) -> None:
        """Mirror the database to a secondary PostgreSQL instance via pg_dump | psql."""
        mirror_dsn = getattr(self.config, "BACKUP_MIRROR_DSN", None)
        if not mirror_dsn:
            raise ValueError("BACKUP_MIRROR_DSN is not configured")

        database, env = self._database_for_pg_tools()
        dump_cmd = ["pg_dump", "-d", database]
        restore_cmd = ["psql", mirror_dsn]

        loop = asyncio.get_event_loop()

        def _run_mirror():
            import subprocess

            dump_proc = subprocess.Popen(dump_cmd, stdout=subprocess.PIPE, env=env)
            restore_proc = subprocess.Popen(
                restore_cmd,
                stdin=dump_proc.stdout,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            if dump_proc.stdout:
                dump_proc.stdout.close()
            _, stderr = restore_proc.communicate()
            # A dump that failed gives psql nothing to do, which psql calls success.
            if dump_proc.wait() != 0:
                raise RuntimeError("Database mirror failed: pg_dump did not finish")
            if restore_proc.returncode != 0:
                raise RuntimeError(f"Database mirror failed: {stderr.decode().strip()}")

        await loop.run_in_executor(self.executor, _run_mirror)
        logger.info("Database mirrored successfully")


@asynccontextmanager
async def lifespan_background_tasks():
    """Lifespan function to start background tasks."""
    from pufferblow.core.bootstrap import api_initializer

    if api_initializer.is_ready("background_tasks_manager"):
        scheduler_task = asyncio.create_task(
            api_initializer.background_tasks_manager.start_scheduler()
        )
        api_initializer._scheduler_task = scheduler_task

        yield

        if hasattr(api_initializer, "_scheduler_task"):
            api_initializer._scheduler_task.cancel()
            try:
                await api_initializer._scheduler_task
            except asyncio.CancelledError:
                pass
    else:
        yield
