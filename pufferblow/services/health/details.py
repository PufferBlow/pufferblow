"""The parts of the status page that are not a yes or no: how full storage is, the scheduled jobs, the backups
and what is waiting to go out to other instances.

Each one answers on its own. A part that cannot be read is left out, so one broken piece never hides the rest of
the page, which matters most when something is broken.
"""

from __future__ import annotations

import os
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from loguru import logger
from sqlalchemy import func, select
from sqlalchemy.exc import OperationalError, ProgrammingError

from pufferblow.database.tables.file_objects import FileObjects

#: From this share of the limit (or of the disk) on, the page asks for attention before uploads start to fail.
NEARLY_FULL = 0.9
STORAGE_PROBE_SECONDS = 30

_probe: tuple[float, int, str | None] | None = None


def storage_error(storage_manager: Any) -> str | None:
    """What stops files being saved, or None. Remembered briefly: anyone can ask for ``/healthz``, and a bucket
    is a request away."""
    global _probe
    if storage_manager is None:
        return None  # an instance without storage is set up that way, not broken
    now = time.monotonic()
    if (
        _probe is None
        or _probe[1] != id(storage_manager)
        or now - _probe[0] > STORAGE_PROBE_SECONDS
    ):
        try:
            error = storage_manager.backend.check_ready()
        except Exception as exc:
            logger.warning(f"Storage check failed: {exc}")
            error = "The storage check failed"
        _probe = (now, id(storage_manager), error)
    return _probe[2]


def storage_use(database: Any, storage_manager: Any) -> dict | None:
    """Bytes stored and the limit. Added up from the file index: walking the disk is too much for a page that
    refreshes itself."""
    if storage_manager is None:
        return None
    with database.database_session() as session:
        used = session.execute(
            select(func.coalesce(func.sum(FileObjects.file_size), 0))
        ).scalar_one()
    # Another worker may have been the one to change the limit.
    refresh = getattr(storage_manager, "refresh_space_limit", None)
    if refresh:
        refresh()
    limit = getattr(storage_manager.backend, "allocated_bytes", None)
    return {
        "used_bytes": int(used),
        "limit_bytes": int(limit) if limit else None,
        "nearly_full": bool(limit) and used >= limit * NEARLY_FULL,
    }


def resources(storage_path: str | None) -> dict | None:
    """CPU, memory and disk, in percent and in bytes, or None where psutil cannot tell."""
    try:
        import psutil

        memory = psutil.virtual_memory()
        # The disk the uploads are on, which is the one that fills up.
        root = (
            storage_path
            if storage_path and os.path.isdir(storage_path)
            else os.path.abspath(os.sep)
        )
        disk = psutil.disk_usage(root)
        return {
            "cpu": round(psutil.cpu_percent(interval=0.1), 1),
            "cpu_count": psutil.cpu_count(),
            "memory": round(memory.percent, 1),
            "memory_used_bytes": memory.total - memory.available,
            "memory_total_bytes": memory.total,
            "disk": round(disk.percent, 1),
            "disk_used_bytes": disk.used,
            "disk_total_bytes": disk.total,
        }
    except Exception:
        return None


def _iso(value: datetime | None) -> str | None:
    """The scheduler keeps local times without a zone; give them one."""
    return value.astimezone().isoformat() if value else None


def jobs(manager: Any) -> list[dict]:
    """The scheduled jobs: when each ran, when it runs next, and whether the last try failed.

    The error itself is not included: it can carry paths and addresses, and has its own privilege.
    """
    if manager is None:
        return []
    out = []
    for task_id, task in manager.tasks.items():
        stats = manager.task_stats.get(task_id, {})
        ran, failed = stats.get("last_run"), stats.get("last_failed_at")
        minutes = (task.get("interval_hours") or 0) * 60 + (
            task.get("interval_minutes") or 0
        )
        out.append(
            {
                "id": task_id,
                "enabled": bool(task.get("enabled")),
                "running": task_id in manager.running_tasks,
                "every_minutes": minutes or None,
                "last_run": _iso(ran),
                "next_run": _iso(task.get("next_run")) if task.get("enabled") else None,
                "failing": failed is not None and (ran is None or failed > ran),
                "failed_at": _iso(failed),
            }
        )
    return out


def backup(config: Any, jobs: list[dict]) -> dict:
    """Whether the database is copied somewhere, and when it last was."""
    enabled = bool(getattr(config, "BACKUP_ENABLED", False))
    mode = str(getattr(config, "BACKUP_MODE", "file"))
    last = next(
        (job["last_run"] for job in jobs if job["id"] == "database_backup"), None
    )
    if last is None and mode == "file":
        # The scheduler forgets on a restart; the files do not.
        folder = Path(
            getattr(config, "BACKUP_PATH", "~/.pufferblow/backups")
        ).expanduser()
        try:
            newest = max(
                (f.stat().st_mtime for f in folder.glob("pufferblow_backup_*.dump")),
                default=None,
            )
        except OSError:
            newest = None
        if newest:
            last = datetime.fromtimestamp(newest, UTC).isoformat()
    return {
        "enabled": enabled,
        "mode": mode,
        "last_at": last,
        "every_hours": int(getattr(config, "BACKUP_SCHEDULE_HOURS", 24)),
    }


def deliveries(database: Any) -> dict:
    """Activities on their way to other instances, and the ones given up on."""
    try:
        counts = database.count_deliveries()
    except (OperationalError, ProgrammingError):
        counts = {}  # federation has never been used here, so its tables do not exist
    return {"waiting": counts.get("pending", 0), "failed": counts.get("failed", 0)}


def distinct_incidents(incidents: list[dict]) -> list[dict]:
    """Newest first, with the copies dropped: workers that notice the same trouble at once each write it down."""
    kept: list[dict] = []
    for incident in incidents:
        started = datetime.fromisoformat(incident["started_at"])
        if not any(
            other["title"] == incident["title"]
            and abs(datetime.fromisoformat(other["started_at"]) - started)
            < timedelta(seconds=90)
            for other in kept
        ):
            kept.append(incident)
    return kept


def part(name: str, read: Any, fallback: Any = None) -> Any:
    """``read()``, or the fallback when it fails."""
    try:
        return read()
    except Exception as exc:
        logger.warning(f"Health details: could not read {name}: {exc}")
        return fallback
