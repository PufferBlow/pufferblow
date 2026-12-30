"""Sharing what each worker process has seen, so the status page describes the instance and not one worker.

``pufferblow serve`` runs several workers, and each times its own requests, holds its own sockets and runs its own
scheduler. Once a minute a worker leaves its part in a folder the others can read; whichever worker answers the
page adds the parts up. Workers of one server have the same parent process, which names the folder, together with
``instance`` (the port, in case two servers share a parent), so a restart starts clean. Without a folder to write
to, the page falls back to the one worker, as it always did.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from loguru import logger

#: A part this old belongs to a worker that is gone.
STALE_SECONDS = 180


def _folder(instance: str) -> Path | None:
    """The shared folder, or None when it cannot be trusted or made."""
    if not hasattr(os, "getuid"):
        return None  # Windows runs a single worker
    folder = (
        Path(tempfile.gettempdir())
        / f"pufferblow-health-{os.getuid()}-{os.getppid()}-{instance}"
    )
    try:
        folder.mkdir(mode=0o700, exist_ok=True)
        found = folder.lstat()
    except OSError:
        return None
    # The name can be guessed, so someone else on the machine may have made it first.
    if folder.is_symlink() or found.st_uid != os.getuid():
        return None
    return folder


def publish(instance: str, part: dict[str, Any]) -> None:
    """Leave this worker's part for the others."""
    folder = _folder(instance)
    if folder is None:
        return
    target = folder / f"{os.getpid()}.json"
    draft = target.with_suffix(".tmp")
    try:
        draft.write_text(json.dumps(part), encoding="utf-8")
        draft.replace(target)
    except OSError as exc:
        logger.debug(f"Could not share this worker's health: {exc}")


def others(instance: str) -> list[dict[str, Any]]:
    """The parts the other workers left lately."""
    folder = _folder(instance)
    if folder is None:
        return []
    parts = []
    for path in folder.glob("*.json"):
        if path.stem == str(os.getpid()):
            continue
        try:
            if time.time() - path.stat().st_mtime > STALE_SECONDS:
                path.unlink(missing_ok=True)
                continue
            parts.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            continue
    return parts


def _later(a: str | None, b: str | None) -> str | None:
    known = [value for value in (a, b) if value]
    return max(known, key=datetime.fromisoformat) if known else None


def merge_jobs(lists: list[list[dict]]) -> list[dict]:
    """One entry per job: its newest run and newest failure, whichever worker had them."""
    merged: dict[str, dict] = {}
    for jobs in lists:
        for job in jobs:
            held = merged.get(job["id"])
            if held is None:
                merged[job["id"]] = dict(job)
                continue
            held["running"] = held["running"] or job["running"]
            held["last_run"] = _later(held["last_run"], job["last_run"])
            held["failed_at"] = _later(held["failed_at"], job["failed_at"])
            upcoming = [t for t in (held["next_run"], job["next_run"]) if t]
            held["next_run"] = (
                min(upcoming, key=datetime.fromisoformat) if upcoming else None
            )
    for job in merged.values():
        job["failing"] = (
            job["failed_at"] is not None
            and _later(job["last_run"], job["failed_at"]) == job["failed_at"]
        )
    return list(merged.values())
