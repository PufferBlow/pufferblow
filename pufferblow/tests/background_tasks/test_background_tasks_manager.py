"""BackgroundTasksManager: the storage and token sweeps, image optimisation, backups and the lifespan hook."""

from __future__ import annotations

import asyncio
import os
import subprocess
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from PIL import Image
from sqlalchemy.engine import make_url

from pufferblow.core.bootstrap import api_initializer
from pufferblow.database.tables.auth_tokens import AuthTokens
from pufferblow.database.tables.file_objects import FileObjects
from pufferblow.services.background_tasks.background_tasks_manager import (
    BackgroundTasksManager,
    lifespan_background_tasks,
)


class FakeStorage:
    """Stands in for the storage manager: records deletions, keeps files on the real disk."""

    LQIP_DIRECTORY = "lqip"

    def __init__(self, root: Path) -> None:
        self.backend = SimpleNamespace(storage_path=str(root))
        self.deleted: list[str] = []
        self.root = root

    async def delete_file(self, relative_path: str) -> bool:
        self.deleted.append(relative_path)
        (self.root / relative_path).unlink()
        return True

    @staticmethod
    def compute_file_hash(data: bytes) -> str:
        import hashlib

        return hashlib.sha256(data).hexdigest()


@pytest.fixture
def env(client, tmp_path):
    """A manager over the test database with a throwaway storage folder."""
    config = SimpleNamespace(
        STORAGE_PATH=str(tmp_path / "storage"),
        STORAGE_BASE_URL="/storage",
        BACKUP_PATH=str(tmp_path / "backups"),
        BACKUP_MAX_FILES=2,
        BACKUP_MIRROR_DSN=None,
    )
    (tmp_path / "storage").mkdir()
    storage = FakeStorage(tmp_path / "storage")
    manager = BackgroundTasksManager(api_initializer.database_handler, storage, config)
    return manager, storage, config, tmp_path / "storage"


def put(
    root: Path, relative: str, *, age_hours: float = 48, data: bytes = b"x"
) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    old = time.time() - age_hours * 3600
    os.utime(path, (old, old))
    return path


def register(handler, relative: str) -> None:
    with handler.database_session() as session:
        session.add(
            FileObjects(
                file_hash=uuid.uuid4().hex + uuid.uuid4().hex,
                file_path=relative,
                filename=Path(relative).name,
                file_size=1,
                mime_type="image/png",
                ref_count=0,
            )
        )
        session.commit()


# ── storage cleanup ───────────────────────────────────────────────


def test_only_old_unregistered_files_are_removed(env):
    manager, storage, _, root = env
    put(root, "files/orphan.bin")
    put(root, "files/registered.bin")
    put(root, "files/fresh.bin", age_hours=1)
    put(root, "lqip/derived.webp")  # a placeholder of some registered file
    put(root, "unknown_dir/other.bin")  # not a managed folder
    register(manager.database_handler, "files/registered.bin")

    asyncio.run(manager.cleanup_storage_orphaned_files())

    assert storage.deleted == ["files/orphan.bin"]
    assert (root / "files/registered.bin").exists() and (
        root / "files/fresh.bin"
    ).exists()
    assert (root / "lqip/derived.webp").exists() and (
        root / "unknown_dir/other.bin"
    ).exists()


def test_a_file_with_no_references_but_a_row_is_left_for_the_owner(env):
    manager, storage, _, root = env
    put(root, "avatars/in_use.png")
    register(manager.database_handler, "avatars/in_use.png")

    asyncio.run(manager.cleanup_storage_orphaned_files())

    assert storage.deleted == []


def test_cleanup_without_storage_or_with_an_unreadable_index_deletes_nothing(
    env, monkeypatch
):
    manager, storage, _, root = env
    put(root, "files/orphan.bin")

    manager.database_handler.database_session = lambda: (_ for _ in ()).throw(
        RuntimeError("db down")
    )
    asyncio.run(manager.cleanup_storage_orphaned_files())
    assert storage.deleted == []

    manager.storage_manager = None
    asyncio.run(manager.cleanup_storage_orphaned_files())  # skipped quietly


def test_a_failing_delete_surfaces(env):
    manager, storage, _, root = env
    put(root, "files/orphan.bin")

    async def boom(path):
        raise OSError("disk gone")

    storage.delete_file = boom
    with pytest.raises(OSError):
        asyncio.run(manager.cleanup_storage_orphaned_files())


def test_directory_listing_skips_missing_folders_and_subfolders(env):
    manager, _, _, root = env
    put(root, "files/a.bin")
    (root / "files" / "nested").mkdir()

    assert [name for name, _ in manager._get_directory_files("files")] == [
        "files/a.bin"
    ]
    assert manager._get_directory_files("videos") == []


# ── auth tokens, pings, DMs, idempotency ──────────────────────────


def _token_row(handler, *, expires: datetime, user_id) -> None:
    with handler.database_session() as session:
        session.add(
            AuthTokens(
                auth_token=f"t-{uuid.uuid4().hex}",
                auth_token_expire_time=expires,
                user_id=user_id,
                updated_at=expires,
            )
        )
        session.commit()


def test_expired_auth_tokens_are_swept_after_a_grace_period(env):
    manager, *_ = env
    handler = manager.database_handler
    user = api_initializer.user_manager.sign_up(username="sweeper", password="12345678")
    now = datetime.now(UTC)
    _token_row(
        handler, expires=now - timedelta(days=3), user_id=user.user_id
    )  # long gone
    _token_row(
        handler, expires=now - timedelta(hours=2), user_id=user.user_id
    )  # inside the grace period
    _token_row(
        handler, expires=now + timedelta(days=1), user_id=user.user_id
    )  # still valid

    with handler.database_session() as session:
        before = session.query(AuthTokens).count()
    manager.cleanup_expired_auth_tokens()
    with handler.database_session() as session:
        after = session.query(AuthTokens).count()

    assert before - after == 1


def test_the_sweeps_report_database_failures(env, monkeypatch):
    manager, *_ = env

    def boom(*args, **kwargs):
        raise RuntimeError("db down")

    monkeypatch.setattr(manager.database_handler, "delete_expired_auth_tokens", boom)
    monkeypatch.setattr(manager.database_handler, "expire_stale_pings", boom)
    with pytest.raises(RuntimeError):
        manager.cleanup_expired_auth_tokens()
    with pytest.raises(RuntimeError):
        manager.expire_stale_pings()

    # The two async sweeps log and carry on instead of stopping the scheduler.
    monkeypatch.setattr(manager.database_handler, "delete_expired_dm_messages", boom)
    monkeypatch.setattr(manager.database_handler, "purge_idempotency_keys", boom)
    asyncio.run(manager.sweep_expired_dms())
    asyncio.run(manager.purge_command_idempotency_keys())


def test_the_sweeps_run_against_the_real_database(env):
    manager, *_ = env
    manager.expire_stale_pings()
    asyncio.run(manager.sweep_expired_dms())
    asyncio.run(manager.purge_command_idempotency_keys())


# ── image optimisation ────────────────────────────────────────────


class RecordingDB:
    def __init__(self, fail: bool = False) -> None:
        self.calls: list[tuple] = []
        self.fail = fail

    def update_file_object(self, **kwargs):
        if self.fail:
            raise RuntimeError("db write failed")
        self.calls.append(("object", kwargs))

    def update_file_references(self, **kwargs):
        self.calls.append(("references", kwargs))

    def set_file_object_lqip_path(self, **kwargs):
        self.calls.append(("lqip", kwargs))


def image(path: Path, *, mode: str = "RGB", size=(256, 256), fmt: str = "PNG") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    Image.new(mode, size, (200, 30, 30) if mode == "RGB" else (200, 30, 30, 255)).save(
        path, format=fmt
    )


def test_unsupported_and_animated_inputs_are_left_alone(env):
    manager, storage, _, root = env
    manager.database_handler = RecordingDB()

    manager.optimize_image("files/a.gif", "h", "image/gif", "files")
    manager.optimize_image("files/a.pdf", "h", "application/pdf", "files")
    manager.optimize_image("files/missing.png", "h", "image/png", "files")
    manager.storage_manager = None
    manager.optimize_image("files/a.png", "h", "image/png", "files")

    anim = root / "files" / "anim.webp"
    anim.parent.mkdir(parents=True, exist_ok=True)
    frames = [Image.new("RGB", (64, 64), c) for c in ((255, 0, 0), (0, 255, 0))]
    frames[0].save(
        anim, format="WEBP", save_all=True, append_images=frames[1:], duration=50
    )
    manager.storage_manager = storage
    manager.optimize_image("files/anim.webp", "h", "image/webp", "files")

    assert anim.exists() and manager.database_handler.calls == []


def test_a_storage_backend_without_a_local_path_is_skipped(env):
    manager, *_ = env
    manager.storage_manager = SimpleNamespace(backend=SimpleNamespace())
    manager.optimize_image("files/a.png", "h", "image/png", "files")  # must not raise


@pytest.mark.parametrize("mode", ["RGB", "RGBA"])
def test_a_png_becomes_avif_and_the_database_follows(env, mode):
    manager, storage, _, root = env
    recorder = manager.database_handler = RecordingDB()
    image(root / "files" / "pic.png", mode=mode, size=(512, 512))
    old_lqip = put(root, "lqip/oldhash.webp", data=b"lqip")

    manager.optimize_image("files/pic.png", "oldhash", "image/png", "files")

    assert not (root / "files/pic.png").exists() and (root / "files/pic.avif").exists()
    kinds = [kind for kind, _ in recorder.calls]
    assert kinds[:2] == ["object", "references"] and "lqip" in kinds
    object_call = recorder.calls[0][1]
    assert (
        object_call["new_mime_type"] == "image/avif"
        and object_call["new_file_path"] == "files/pic.avif"
    )
    assert not old_lqip.exists()  # the placeholder moved to the new hash
    assert (root / "lqip" / f"{object_call['new_file_hash']}.webp").exists()


def test_a_palette_image_is_flattened_before_conversion(env):
    manager, _, _, root = env
    manager.database_handler = RecordingDB()
    path = root / "files" / "pal.png"
    path.parent.mkdir(parents=True, exist_ok=True)
    noise = Image.effect_noise((512, 512), 60).convert("RGB")
    noise.quantize(64).save(
        path, format="PNG"
    )  # a palette image big enough that AVIF is clearly smaller

    manager.optimize_image("files/pal.png", "h", "image/png", "files")

    assert (root / "files/pal.avif").exists() and not path.exists()


def test_a_failed_database_update_restores_the_original(env):
    manager, _, _, root = env
    manager.database_handler = RecordingDB(fail=True)
    path = root / "files" / "pic.png"
    image(path, size=(512, 512))
    original = path.read_bytes()

    with pytest.raises(RuntimeError, match="db write failed"):
        manager.optimize_image("files/pic.png", "oldhash", "image/png", "files")

    assert path.read_bytes() == original and not (root / "files/pic.avif").exists()


def test_a_corrupt_image_is_reported(env):
    manager, _, _, root = env
    manager.database_handler = RecordingDB()
    put(root, "files/bad.png", data=b"not an image")

    with pytest.raises(Exception):
        manager.optimize_image("files/bad.png", "h", "image/png", "files")


# ── backups ───────────────────────────────────────────────────────


def use_database(manager, address: str) -> None:
    """The connection the server is using, which is what a backup must dump."""
    manager.database_handler = SimpleNamespace(
        database_engine=SimpleNamespace(url=make_url(address))
    )


POSTGRES = "postgresql+psycopg://pb:s%40cret@db.example:6543/community?sslmode=require"


def fake_run(calls, *, returncode=0, stderr=""):
    def run(cmd, env=None, capture_output=None, text=None):
        calls.append({"cmd": cmd, "env": env})
        if returncode == 0:
            Path(cmd[cmd.index("-f") + 1]).write_text("dump")
        return SimpleNamespace(returncode=returncode, stderr=stderr)

    return run


def test_a_backup_runs_pg_dump_with_the_password_in_the_environment_only(
    env, monkeypatch
):
    manager, _, config, _ = env
    use_database(manager, POSTGRES)
    calls: list[dict] = []
    monkeypatch.setattr(subprocess, "run", fake_run(calls))

    asyncio.run(manager.create_database_backup())

    cmd = calls[0]["cmd"]
    assert cmd[0] == "pg_dump" and "cret" not in " ".join(cmd)
    assert cmd[-1] == "postgresql://pb@db.example:6543/community?sslmode=require"
    assert calls[0]["env"]["PGPASSWORD"] == "s@cret"
    assert len(list(Path(config.BACKUP_PATH).glob("pufferblow_backup_*.dump"))) == 1


def test_old_backups_are_pruned_to_the_configured_count(env, monkeypatch):
    manager, _, config, _ = env
    backups = Path(config.BACKUP_PATH)
    backups.mkdir()
    for stamp in ("20200101_000000", "20200102_000000", "20200103_000000"):
        (backups / f"pufferblow_backup_{stamp}.dump").write_text("old")
    use_database(manager, POSTGRES)
    monkeypatch.setattr(subprocess, "run", fake_run([]))

    asyncio.run(manager.create_database_backup())

    names = sorted(p.name for p in backups.glob("pufferblow_backup_*.dump"))
    assert len(names) == 2 and "pufferblow_backup_20200101_000000.dump" not in names


def test_a_failed_dump_raises_with_the_error(env, monkeypatch):
    manager, *_ = env
    use_database(manager, POSTGRES)
    monkeypatch.setattr(
        subprocess, "run", fake_run([], returncode=1, stderr="connection refused")
    )

    with pytest.raises(RuntimeError, match="connection refused"):
        asyncio.run(manager.create_database_backup())


def test_mirroring_needs_a_target(env):
    manager, *_ = env
    with pytest.raises(ValueError, match="BACKUP_MIRROR_DSN"):
        asyncio.run(manager.mirror_database())


class FakeProc:
    def __init__(self, returncode=0, stderr=b""):
        self.stdout = SimpleNamespace(close=lambda: None)
        self.returncode, self._stderr = returncode, stderr

    def communicate(self):
        return b"", self._stderr

    def wait(self):
        return self.returncode


@pytest.mark.parametrize("returncode,ok", [(0, True), (2, False)])
def test_mirroring_pipes_the_dump_into_psql(env, monkeypatch, returncode, ok):
    manager, _, config, _ = env
    use_database(manager, POSTGRES)
    config.BACKUP_MIRROR_DSN = "postgresql://mirror.example/pb"
    started: list[list[str]] = []

    def popen(cmd, **kwargs):
        started.append(cmd)
        return (
            FakeProc() if cmd[0] == "pg_dump" else FakeProc(returncode, b"role missing")
        )

    monkeypatch.setattr(subprocess, "Popen", popen)

    if ok:
        asyncio.run(manager.mirror_database())
    else:
        with pytest.raises(RuntimeError, match="role missing"):
            asyncio.run(manager.mirror_database())
    assert [c[0] for c in started] == ["pg_dump", "psql"] and started[1][
        1
    ] == config.BACKUP_MIRROR_DSN


# ── lifespan ──────────────────────────────────────────────────────


def test_the_lifespan_starts_and_cancels_the_scheduler(monkeypatch):
    state = {"started": False}

    class FakeManager:
        async def start_scheduler(self):
            state["started"] = True
            await asyncio.sleep(3600)

    monkeypatch.setattr(api_initializer, "is_ready", lambda name: True)
    monkeypatch.setattr(
        api_initializer, "background_tasks_manager", FakeManager(), raising=False
    )

    async def run():
        async with lifespan_background_tasks():
            await asyncio.sleep(0.05)
            assert state["started"] is True
            task = api_initializer._scheduler_task
        assert task.cancelled()

    asyncio.run(run())


def test_the_lifespan_is_a_no_op_when_the_manager_is_not_ready(monkeypatch):
    monkeypatch.setattr(api_initializer, "is_ready", lambda name: False)

    async def run():
        async with lifespan_background_tasks():
            pass

    asyncio.run(run())


def test_a_dump_that_fails_is_not_a_successful_mirror(env, monkeypatch):
    manager, _, config, _ = env
    use_database(manager, POSTGRES)
    config.BACKUP_MIRROR_DSN = "postgresql://mirror.example/pb"
    monkeypatch.setattr(
        subprocess,
        "Popen",
        lambda cmd, **kwargs: FakeProc(1 if cmd[0] == "pg_dump" else 0),
    )

    with pytest.raises(RuntimeError, match="pg_dump"):
        asyncio.run(manager.mirror_database())
