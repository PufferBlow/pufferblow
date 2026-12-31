"""Unit tests for the new operator commands: migrate, doctor, backup.

These tests treat the commands as black-box CLI entrypoints driven by
typer's CliRunner and stub out the heavy bits (engine, manager,
config) so the suite doesn't need a live database. The goal is the
shapes the user sees:

  - --check returns the right exit code for the right drift state
  - doctor surfaces failures with a non-zero exit
  - backup commands emit a clear error when pg_dump is missing,
    instead of bubbling up an obscure FileNotFoundError stack

Anything that requires real DB I/O is covered by the integration
tests (conftest makes a PostgreSQL database); we don't duplicate that
here.
"""

from __future__ import annotations

import sys
import types
from dataclasses import dataclass

import pytest

from pufferblow.cli.cli import invoke as _invoke


@dataclass
class _Result:
    """Drop-in shape of typer's CliRunner result.

    Tests still consult `exit_code` and `stdout`. The new `invoke()`
    helper returns `(exit_code, stdout, stderr)` — we wrap it in a
    small dataclass so the existing assertions keep working without
    a per-test rewrite. `stdout` here is the union of both streams
    because the loguru sink writes to stderr while the rich console
    writes to stdout, and tests don't care which it was.
    """

    exit_code: int
    stdout: str
    stderr: str


def _run(argv: list[str]) -> _Result:
    code, out, err = _invoke(argv)
    return _Result(exit_code=code, stdout=out + err, stderr=err)


def _silence_loguru(monkeypatch):
    """Keep the call signature stable; the helper is now a no-op.

    Earlier revisions of these tests stubbed `configure_cli_logging`
    to keep loguru quiet. With the unified log-style CLI output the
    configurator IS what installs the stdout sink that CliRunner
    captures, so we let it run. The helper stays so individual tests
    can still take a `monkeypatch` arg via the existing call sites.
    """
    return None


def _stub_runtime(monkeypatch, *, with_manager: bool = False):
    """Stub the heavyweight runtime hooks so commands run without a real DB."""
    monkeypatch.setattr(
        "pufferblow.cli.common.load_config_or_exit",
        lambda *args, **kwargs: types.SimpleNamespace(LOGS_PATH="/tmp/test.log"),
    )
    monkeypatch.setattr(
        "pufferblow.cli.common.ensure_database_exists",
        lambda *args, **kwargs: None,
    )
    monkeypatch.setattr(
        "pufferblow.cli.common.load_runtime",
        lambda *args, **kwargs: None,
    )
    monkeypatch.setattr(
        "pufferblow.core.config.config_handler.ConfigHandler.resolve_database_uri",
        lambda self: "postgresql://u:p@db.invalid/test",
    )

    if with_manager:
        manager = types.SimpleNamespace(
            config=types.SimpleNamespace(
                BACKUP_PATH="/tmp/backups",
                BACKUP_MAX_FILES=7,
                BACKUP_MIRROR_DSN=None,
            ),
            create_database_backup=None,
            mirror_database=None,
        )
        bootstrap = types.SimpleNamespace(
            api_initializer=types.SimpleNamespace(background_tasks_manager=manager)
        )
        monkeypatch.setitem(sys.modules, "pufferblow.core.bootstrap", bootstrap)
        return manager
    return None


# ── migrate ──────────────────────────────────────────────────────────


def test_migrate_check_clean_exits_zero(monkeypatch):
    """No drift -> `migrate --check` reports clean and exits 0."""
    _silence_loguru(monkeypatch)
    _stub_runtime(monkeypatch)
    monkeypatch.setattr(
        "pufferblow.cli.commands.migrate._detect_schema_drift_before_loading",
        lambda uri: ([], []),
    )

    result = _run(["migrate", "--check"])
    assert result.exit_code == 0
    assert "up to date" in result.stdout.lower()


def test_migrate_check_drift_exits_non_zero(monkeypatch):
    """Drift present -> exits 1 and lists every missing table/column.

    Important for use as a deploy gate: 'pufferblow migrate --check ||
    exit 1' must fail when schema is behind.
    """
    _silence_loguru(monkeypatch)
    _stub_runtime(monkeypatch)
    monkeypatch.setattr(
        "pufferblow.cli.commands.migrate._detect_schema_drift_before_loading",
        lambda uri: (["new_table"], [("users", "new_col")]),
    )

    result = _run(["migrate", "--check"])
    assert result.exit_code == 1
    assert "new_table" in result.stdout
    assert "users.new_col" in result.stdout


# ── doctor ──────────────────────────────────────────────────────────


def _doctor_with(monkeypatch, **results):
    """Run ``doctor`` with every check answering ``pass``, except those named in ``results``."""
    from pufferblow.cli.commands import doctor as doctor_module

    config = types.SimpleNamespace()
    monkeypatch.setattr(
        "pufferblow.cli.common.load_config_or_exit", lambda *a, **k: config
    )
    monkeypatch.setattr(
        "pufferblow.core.config.config_handler.ConfigHandler.resolve_database_uri",
        lambda self: "postgresql://nobody",
    )
    monkeypatch.setattr(doctor_module, "_apply_stored_settings", lambda *a: None)
    ran = []
    for name in (
        "server",
        "database",
        "schema",
        "memcache",
        "storage",
        "secrets",
        "media_sfu",
    ):

        def check(_, name=name):
            ran.append(name)
            return results.get(name, ("pass", "ok"))

        monkeypatch.setattr(doctor_module, f"_check_{name}", check)
    return _run(["doctor"]), ran


def test_doctor_all_pass_exits_zero(monkeypatch):
    result, ran = _doctor_with(monkeypatch)
    assert result.exit_code == 0
    assert "All checks passed" in result.stdout
    assert len(ran) == 7


def test_doctor_failure_exits_non_zero(monkeypatch):
    result, _ = _doctor_with(monkeypatch, schema=("fail", "drift"))
    assert result.exit_code == 1
    assert "FAIL" in result.stdout and "drift" in result.stdout


def test_doctor_warn_only_still_passes(monkeypatch):
    result, _ = _doctor_with(monkeypatch, server=("warn", "offline"))
    assert result.exit_code == 0
    assert "offline" in result.stdout


def test_doctor_checks_the_rest_without_a_database(monkeypatch):
    result, ran = _doctor_with(monkeypatch, database=("fail", "unreachable"))
    assert result.exit_code == 1
    assert sorted(ran) == ["database", "memcache", "server"]
    assert "Not checked" in result.stdout


def test_doctor_reports_a_server_that_is_not_running():
    from pufferblow.cli.commands.doctor import _check_server

    level, message = _check_server(
        types.SimpleNamespace(API_HOST="0.0.0.0", API_PORT=1)
    )
    assert level == "warn" and message.startswith("offline")


def test_a_command_prints_its_own_lines_and_others_only_when_they_matter(capsys):
    from loguru import logger

    from pufferblow.cli.common import configure_cli_logging

    configure_cli_logging()
    logger.info("chatter from a part of the server")
    logger.warning("something is wrong")
    out = capsys.readouterr().out
    assert "chatter" not in out and "something is wrong" in out


def test_commands_do_not_register_background_tasks(client):
    """Loading the runtime, as commands do, schedules nothing; serving does."""
    from pufferblow.core.bootstrap import api_initializer

    api_initializer.background_tasks_manager.tasks.clear()
    api_initializer.is_loaded = False
    api_initializer.load_objects(
        database_uri=str(api_initializer.database_handler.database_engine.url)
    )
    assert api_initializer.background_tasks_manager.tasks == {}
    api_initializer.register_background_tasks()
    assert "storage_cleanup" in api_initializer.background_tasks_manager.tasks


# ── backup ──────────────────────────────────────────────────────────


@pytest.fixture
def _async_runner(monkeypatch):
    """Replace asyncio.run with a sync invoker that calls the coroutine factory.

    We want to assert which manager method was invoked; the simplest
    way is to make `asyncio.run(...)` execute the awaitable to a sync
    sentinel without spinning up a real event loop. We track calls
    instead of awaiting.
    """
    calls: list[str] = []

    def runner(coro):
        # The coroutine has a __qualname__ via its underlying function.
        name = getattr(getattr(coro, "cr_code", None), "co_name", "<unknown>")
        calls.append(name)
        coro.close()

    monkeypatch.setattr("pufferblow.cli.commands.backup.asyncio.run", runner)
    return calls


def test_backup_now_invokes_create_database_backup(monkeypatch, _async_runner):
    """`backup now` triggers the manager's pg_dump method."""
    _silence_loguru(monkeypatch)
    manager = _stub_runtime(monkeypatch, with_manager=True)

    async def fake_backup():
        return None

    manager.create_database_backup = fake_backup

    result = _run(["backup", "now"])
    assert result.exit_code == 0, result.stdout
    assert "Backup written" in result.stdout
    assert "fake_backup" in _async_runner


def test_backup_now_translates_missing_pg_dump(monkeypatch):
    """When pg_dump isn't on PATH, surface a friendly install hint.

    The stubbed asyncio.run consumes the coroutine before raising so
    pytest doesn't emit a 'coroutine was never awaited' warning.
    """
    _silence_loguru(monkeypatch)
    manager = _stub_runtime(monkeypatch, with_manager=True)

    async def fake_backup():
        raise FileNotFoundError("pg_dump not found")

    manager.create_database_backup = fake_backup

    def raising_run(coro):
        coro.close()
        raise FileNotFoundError("pg_dump not found")

    monkeypatch.setattr("pufferblow.cli.commands.backup.asyncio.run", raising_run)

    result = _run(["backup", "now"])
    assert result.exit_code == 1
    assert "pg_dump" in result.stdout
    assert "postgresql-client" in result.stdout


def test_backup_mirror_errors_when_dsn_missing(monkeypatch, _async_runner):
    """No BACKUP_MIRROR_DSN configured -> fail with a setup hint."""
    _silence_loguru(monkeypatch)
    manager = _stub_runtime(monkeypatch, with_manager=True)
    # Leave BACKUP_MIRROR_DSN as None on the stub config.

    async def fake_mirror():
        return None

    manager.mirror_database = fake_mirror

    result = _run(["backup", "mirror"])
    assert result.exit_code == 1
    assert "No mirror DSN configured" in result.stdout
    # mirror_database should NOT have been invoked because we bailed
    # before calling it.
    assert "fake_mirror" not in _async_runner
