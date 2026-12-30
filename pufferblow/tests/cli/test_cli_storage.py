"""``pufferblow storage``: the prompts, the backend smoke test and the migrate guard rails."""

from __future__ import annotations

import asyncio
import types

import pytest

import pufferblow.cli.commands.storage as storage_cmd


def _answers(monkeypatch, *values: str) -> None:
    queue = list(values)
    monkeypatch.setattr(storage_cmd.Prompt, "ask", lambda *a, **k: queue.pop(0))


def test_local_prompt_makes_the_path_absolute(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    _answers(monkeypatch, "files", "25")

    config = storage_cmd._prompt_local_config()

    assert config["provider"] == "local" and config["storage_path"] == str(
        (tmp_path / "files").resolve()
    )
    assert config["allocated_space_gb"] == 25.0


@pytest.mark.parametrize("bad", ["0", "-3", "lots"])
def test_local_prompt_rejects_a_bad_allocation(monkeypatch, tmp_path, bad):
    _answers(monkeypatch, str(tmp_path), bad)

    with pytest.raises(SystemExit) as stop:
        storage_cmd._prompt_local_config()

    assert stop.value.code == 1


def test_aws_prompt_derives_the_bucket_url(monkeypatch):
    _answers(monkeypatch, "my-bucket", "eu-west-1", "AKIA", "shh")

    config = storage_cmd._prompt_s3_config(is_aws=True)

    assert (
        config["base_url"] == "https://my-bucket.s3.eu-west-1.amazonaws.com"
        and config["endpoint_url"] is None
    )


def test_s3_compatible_prompt_uses_the_endpoint_as_base_url(monkeypatch):
    _answers(
        monkeypatch, "b", "us-east-1", "key", "secret", "https://minio.example.org"
    )

    config = storage_cmd._prompt_s3_config(is_aws=False)

    assert config["endpoint_url"] == config["base_url"] == "https://minio.example.org"


def test_s3_prompt_needs_bucket_and_keys(monkeypatch):
    _answers(monkeypatch, "", "us-east-1", "key", "secret")

    with pytest.raises(SystemExit):
        storage_cmd._prompt_s3_config(is_aws=True)


def test_the_smoke_test_round_trips_a_file_on_local_storage(tmp_path):
    ok, message = asyncio.run(
        storage_cmd._exercise_storage_backend(
            {
                "provider": "local",
                "storage_path": str(tmp_path),
                "base_url": "/storage",
                "allocated_space_gb": 1,
            }
        )
    )

    assert ok and "passed" in message
    assert not (
        tmp_path / "cli-healthcheck" / "test.txt"
    ).exists()  # it cleans up after itself


def test_config_maps_to_the_storage_dict():
    config = types.SimpleNamespace(
        STORAGE_PROVIDER="s3",
        STORAGE_PATH="/p",
        STORAGE_BASE_URL="u",
        STORAGE_ALLOCATED_GB=5,
        S3_BUCKET_NAME="b",
        S3_REGION="r",
        S3_ACCESS_KEY="a",
        S3_SECRET_KEY="s",
        S3_ENDPOINT_URL=None,
    )

    mapped = storage_cmd._config_to_storage_dict(config)

    assert (
        mapped["provider"] == "s3"
        and mapped["bucket_name"] == "b"
        and mapped["allocated_space_gb"] == 5
    )


def test_the_test_command_exits_nonzero_when_the_backend_fails(monkeypatch):
    monkeypatch.setattr(
        storage_cmd,
        "_load_runtime_config_or_exit",
        lambda: types.SimpleNamespace(
            STORAGE_PROVIDER="local",
            STORAGE_PATH="/x",
            STORAGE_BASE_URL="/s",
            STORAGE_ALLOCATED_GB=1,
            S3_BUCKET_NAME=None,
            S3_REGION=None,
            S3_ACCESS_KEY=None,
            S3_SECRET_KEY=None,
            S3_ENDPOINT_URL=None,
        ),
    )

    async def broken(_config):
        return (False, "content mismatch")

    monkeypatch.setattr(storage_cmd, "_exercise_storage_backend", broken)

    with pytest.raises(SystemExit) as stop:
        storage_cmd.test_storage_command()

    assert stop.value.code == 1


def test_migrate_refuses_an_unknown_provider():
    with pytest.raises(SystemExit) as stop:
        storage_cmd.migrate_storage_command("local", "ftp")

    assert stop.value.code == 1


def test_migrate_imports_the_migrator_from_the_package(monkeypatch):
    """It used to import a ``scripts`` module that does not ship, so the command could never run."""
    calls = {}

    class FakeMigrator:
        def __init__(self, source_config, target_config, database_handler):
            calls["providers"] = (source_config["provider"], target_config["provider"])

        async def migrate_all_files(self, batch_size, dry_run):
            calls["args"] = (batch_size, dry_run)
            return {
                "total_files": 2,
                "migrated_files": 2,
                "failed_files": 0,
                "skipped_files": 0,
                "migrated_size": 0,
            }

    monkeypatch.setattr("pufferblow.api.storage.migrator.StorageMigrator", FakeMigrator)
    monkeypatch.setattr(
        storage_cmd,
        "_load_runtime_config_or_exit",
        lambda: types.SimpleNamespace(
            STORAGE_PROVIDER="local",
            STORAGE_PATH="/x",
            STORAGE_BASE_URL="/s",
            STORAGE_ALLOCATED_GB=1,
            S3_BUCKET_NAME=None,
            S3_REGION=None,
            S3_ACCESS_KEY=None,
            S3_SECRET_KEY=None,
            S3_ENDPOINT_URL=None,
        ),
    )
    monkeypatch.setattr(
        storage_cmd,
        "_api_initializer",
        lambda: types.SimpleNamespace(database_handler=object()),
    )

    storage_cmd.migrate_storage_command("local", "s3", batch_size=5, dry_run=True)

    assert calls == {"providers": ("local", "s3"), "args": (5, True)}


def test_a_fractional_allocation_is_rounded_up_not_down_to_zero(monkeypatch):
    saved = {}
    config = types.SimpleNamespace(
        STORAGE_PROVIDER="",
        STORAGE_PATH="",
        STORAGE_BASE_URL="",
        STORAGE_ALLOCATED_GB=10,
        S3_BUCKET_NAME=None,
        S3_REGION=None,
        S3_ACCESS_KEY=None,
        S3_SECRET_KEY=None,
        S3_ENDPOINT_URL=None,
    )
    handler = types.SimpleNamespace(
        write_config=lambda **kw: saved.update(kw["config_updates"])
    )
    monkeypatch.setattr(storage_cmd, "_load_runtime_config_or_exit", lambda: config)
    monkeypatch.setattr(
        storage_cmd,
        "_api_initializer",
        lambda: types.SimpleNamespace(
            config_handler=handler, database_handler=object()
        ),
    )

    storage_cmd._save_storage_config(
        {"provider": "local", "storage_path": "/p", "allocated_space_gb": 0.5}
    )

    assert saved["STORAGE_ALLOCATED_GB"] == 1
