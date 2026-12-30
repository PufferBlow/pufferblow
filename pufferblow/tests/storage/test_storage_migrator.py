"""The storage migrator behind ``pufferblow storage migrate``: it copies what ``file_objects`` indexes."""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from pufferblow.api.storage.migrator import StorageMigrator


class FakeBackend:
    def __init__(
        self, files: dict[str, bytes] | None = None, fail_on: set[str] | None = None
    ) -> None:
        self.files = dict(files or {})
        self.fail_on = fail_on or set()

    async def file_exists(self, path: str) -> bool:
        return path in self.files

    async def download_file(self, path: str) -> bytes:
        return self.files[path]

    async def upload_file(self, content: bytes, path: str) -> None:
        if path in self.fail_on:
            raise OSError("disk full")
        self.files[path] = content


def _row(path: str, size: int):
    return SimpleNamespace(
        file_hash=f"h-{path}", file_path=path, file_size=size, mime_type="text/plain"
    )


class FakeDatabase:
    def __init__(self, rows=None, broken: bool = False) -> None:
        self.rows, self.broken = rows or [], broken

    @contextmanager
    def database_session(self):
        if self.broken:
            raise RuntimeError("database is down")
        rows = self.rows
        yield SimpleNamespace(
            execute=lambda _stmt: SimpleNamespace(
                scalars=lambda: SimpleNamespace(all=lambda: rows)
            )
        )


def _migrator(
    monkeypatch, source: FakeBackend, target: FakeBackend, database: FakeDatabase
) -> StorageMigrator:
    backends = {"src": source, "dst": target}
    monkeypatch.setattr(
        StorageMigrator,
        "_create_backend",
        lambda self, config: backends[config["provider"]],
    )
    return StorageMigrator({"provider": "src"}, {"provider": "dst"}, database)


def test_every_indexed_file_is_copied(monkeypatch):
    source = FakeBackend({"a/one.txt": b"11", "b/two.txt": b"2222"})
    target = FakeBackend()
    database = FakeDatabase([_row("a/one.txt", 2), _row("b/two.txt", 4)])

    stats = asyncio.run(
        _migrator(monkeypatch, source, target, database).migrate_all_files(batch_size=1)
    )

    assert target.files == source.files
    assert (
        stats["total_files"],
        stats["migrated_files"],
        stats["failed_files"],
        stats["skipped_files"],
    ) == (2, 2, 0, 0)
    assert stats["migrated_size"] == 6


def test_a_dry_run_measures_but_copies_nothing(monkeypatch):
    source = FakeBackend({"a.txt": b"abc"})
    target = FakeBackend()

    stats = asyncio.run(
        _migrator(
            monkeypatch, source, target, FakeDatabase([_row("a.txt", 3)])
        ).migrate_all_files(dry_run=True)
    )

    assert (
        target.files == {} and stats["total_size"] == 3 and stats["migrated_files"] == 0
    )


def test_a_file_missing_from_the_source_is_skipped_not_fatal(monkeypatch):
    source = FakeBackend({"here.txt": b"x"})
    target = FakeBackend()
    database = FakeDatabase([_row("gone.txt", 1), _row("here.txt", 1)])

    stats = asyncio.run(
        _migrator(monkeypatch, source, target, database).migrate_all_files()
    )

    assert (
        stats["skipped_files"] == 1
        and stats["migrated_files"] == 1
        and "here.txt" in target.files
    )


def test_one_failing_upload_is_counted_and_the_rest_still_move(monkeypatch):
    source = FakeBackend({"bad.txt": b"x", "ok.txt": b"y"})
    target = FakeBackend(fail_on={"bad.txt"})
    database = FakeDatabase([_row("bad.txt", 1), _row("ok.txt", 1)])

    stats = asyncio.run(
        _migrator(monkeypatch, source, target, database).migrate_all_files()
    )

    assert (
        stats["failed_files"] == 1
        and stats["migrated_files"] == 1
        and list(target.files) == ["ok.txt"]
    )


def test_an_unreadable_file_index_is_an_error_not_an_empty_migration(monkeypatch):
    migrator = _migrator(
        monkeypatch, FakeBackend(), FakeBackend(), FakeDatabase(broken=True)
    )

    with pytest.raises(RuntimeError, match="database is down"):
        asyncio.run(migrator.migrate_all_files())


def test_an_unknown_provider_is_refused():
    with pytest.raises(ValueError, match="Unsupported storage provider"):
        StorageMigrator.__new__(StorageMigrator)._create_backend({"provider": "ftp"})
