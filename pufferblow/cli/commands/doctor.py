"""Read-only health check for a Pufferblow instance.

Run after an upgrade, after a config change, or when something looks wrong. It reports on:

  - the server, if one is running here: what it says about itself on ``/healthz``, else ``offline``
  - PostgreSQL connectivity and schema drift
  - memcached
  - the storage backend (one upload/download/delete round-trip)
  - runtime secrets still at their setup-time defaults
  - the media-sfu settings

It does not load the server's parts, so it starts no background tasks and changes nothing in the database (loading
them would create whatever is missing, and hide it). The one write is a small file under `cli-healthcheck/` in
storage, deleted at once. Every check runs even when an earlier one fails.

Exit code is 0 unless a check fails. Warnings, a server that is not running among them, do not fail the command.
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Literal

from loguru import logger

if TYPE_CHECKING:
    from pufferblow.core.config.config_model import Config

CheckLevel = Literal["pass", "warn", "fail"]


# Map our three CheckLevel values onto loguru levels so each check
# emission renders with the same color cue as elsewhere in the CLI:
# SUCCESS → green, WARNING → yellow, ERROR → red. Keeping the
# CheckLevel enum lets the helper signatures stay literal and small;
# only the emission layer cares about the loguru mapping.
_LOGURU_LEVEL: dict[CheckLevel, str] = {
    "pass": "SUCCESS",
    "warn": "WARNING",
    "fail": "ERROR",
}
_STATUS_TAG: dict[CheckLevel, str] = {
    "pass": "PASS",
    "warn": "WARN",
    "fail": "FAIL",
}


def _check_database(database_uri: str) -> tuple[CheckLevel, str]:
    """Confirm the API can open a connection against the bootstrap URI."""
    from pufferblow.database.database import Database

    try:
        if Database.check_database_existense(database_uri):
            return ("pass", "Connected to database.")
        return ("fail", "Database does not exist or is unreachable.")
    except Exception as exc:
        return ("fail", f"Database connectivity check raised: {exc}")


def _check_schema(database_uri: str) -> tuple[CheckLevel, str]:
    """Report whether the live schema matches the declared metadata."""
    from pufferblow.cli.commands.migrate import _detect_schema_drift_before_loading

    try:
        missing_tables, missing_columns = _detect_schema_drift_before_loading(
            database_uri
        )
    except Exception as exc:
        return ("fail", f"Schema introspection failed: {exc}")

    if not missing_tables and not missing_columns:
        return ("pass", "Schema is up to date.")

    parts: list[str] = []
    if missing_tables:
        parts.append(f"{len(missing_tables)} missing table(s)")
    if missing_columns:
        parts.append(f"{len(missing_columns)} missing column(s)")
    return (
        "fail",
        f"Schema drift: {' and '.join(parts)}. Run `pufferblow migrate`.",
    )


def _check_storage(config: Config) -> tuple[CheckLevel, str]:
    """Run an upload/download/delete cycle against the configured backend."""
    from pufferblow.storage.local_storage import LocalStorageBackend
    from pufferblow.storage.s3_storage import S3StorageBackend

    storage_config = {
        "provider": config.STORAGE_PROVIDER,
        "storage_path": config.STORAGE_PATH,
        "base_url": config.STORAGE_BASE_URL,
        "allocated_space_gb": config.STORAGE_ALLOCATED_GB,
        "bucket_name": getattr(config, "S3_BUCKET_NAME", None),
        "region": getattr(config, "S3_REGION", "us-east-1"),
        "access_key": getattr(config, "S3_ACCESS_KEY", None),
        "secret_key": getattr(config, "S3_SECRET_KEY", None),
        "endpoint_url": getattr(config, "S3_ENDPOINT_URL", None),
    }

    backend = (
        LocalStorageBackend(storage_config)
        if storage_config["provider"] == "local"
        else S3StorageBackend(storage_config)
    )
    test_path = "cli-healthcheck/test.txt"
    test_content = b"pufferblow doctor"

    async def cycle() -> None:
        await backend.upload_file(test_content, test_path)
        downloaded = await backend.download_file(test_path)
        if downloaded != test_content:
            raise RuntimeError("content mismatch on read-back")
        await backend.delete_file(test_path)

    try:
        asyncio.run(cycle())
    except Exception as exc:
        return ("fail", f"Storage round-trip failed: {exc}")

    return (
        "pass",
        f"Storage backend OK ({storage_config['provider']}).",
    )


def _check_secrets(config: Config) -> tuple[CheckLevel, str]:
    """Warn when runtime secrets still look like setup-time placeholders.

    The default-config strings start with 'change-this-'; if any of
    those are still in place the instance is reachable but unsafe to
    expose, so emit a hard failure rather than a warning.
    """
    fields = (
        "JWT_SECRET",
        "RTC_JOIN_SECRET",
        "RTC_INTERNAL_SECRET",
        "RTC_BOOTSTRAP_SECRET",
    )
    stale = [
        name
        for name in fields
        if str(getattr(config, name, "") or "")
        .strip()
        .lower()
        .startswith("change-this-")
    ]
    if not stale:
        return ("pass", "Runtime secrets look populated.")
    return (
        "fail",
        f"Default secrets in use: {', '.join(stale)}. Run `pufferblow setup` to regenerate.",
    )


def _check_media_sfu(config: Config) -> tuple[CheckLevel, str]:
    """Report whether the media-sfu side of the config has been filled in."""
    secret = str(getattr(config, "RTC_BOOTSTRAP_SECRET", "") or "")
    bootstrap_url = getattr(config, "RTC_BOOTSTRAP_CONFIG_URL", None)
    if secret.lower().startswith("change-this-") or not secret:
        return (
            "warn",
            "media-sfu bootstrap secret not configured. Voice channels will not work.",
        )
    if not bootstrap_url:
        return (
            "warn",
            "RTC_BOOTSTRAP_CONFIG_URL is empty. Voice channels will not work.",
        )
    return ("pass", "media-sfu bootstrap fields look populated.")


def _check_server(config: Config) -> tuple[CheckLevel, str]:
    """Ask the server running here, if there is one, how it is doing."""
    import httpx

    host = str(config.API_HOST)
    if host in ("0.0.0.0", "::", ""):
        host = "127.0.0.1"
    url = f"http://{f'[{host}]' if ':' in host else host}:{config.API_PORT}"
    try:
        response = httpx.get(f"{url}/healthz", timeout=5.0, trust_env=False)
        health = response.json()
        status = health["status"]
    except httpx.ConnectError:
        return ("warn", f"offline: nothing is listening at {url}.")
    except httpx.TimeoutException:
        return ("fail", f"Something at {url} did not answer within 5 seconds.")
    except Exception as exc:
        return ("fail", f"{url} did not answer like a Pufferblow server: {exc}")

    database = health.get("database") or {}
    sfu = health.get("media_sfu") or {}
    details = [
        f"online at {url}",
        f"status {status}",
        f"database {'connected' if database.get('connected') else 'NOT connected'}",
        f"{(health.get('realtime') or {}).get('connections', 0)} live connection(s)",
        f"media-sfu {sfu.get('status') if sfu.get('enabled') else 'not used'}",
    ]
    down = [
        name for name, ready in (health.get("components") or {}).items() if not ready
    ]
    if down:
        details.append(f"not loaded: {', '.join(down)}")
    return ("pass" if status == "ok" else "warn", ", ".join(details) + ".")


def _check_memcache(config: Config) -> tuple[CheckLevel, str]:
    """Whether memcached answers. The server works without it, more slowly."""
    import socket

    address = (str(config.MEMCACHE_HOST), int(config.MEMCACHE_PORT))
    where = f"{address[0]}:{address[1]}"
    try:
        with socket.create_connection(address, timeout=2.0) as connection:
            connection.sendall(b"version\r\n")
            reply = connection.recv(64)
    except OSError as exc:
        return ("warn", f"offline at {where} ({exc}). The server runs without a cache.")
    if not reply.startswith(b"VERSION"):
        return ("warn", f"{where} did not answer like memcached.")
    return ("pass", f"online at {where}.")


def _apply_stored_settings(handler, config: Config, database_uri: str) -> None:
    """Put the settings kept in the database onto ``config``, reading and nothing else."""
    import json
    from types import SimpleNamespace

    from sqlalchemy import create_engine, text

    engine = create_engine(database_uri)
    try:
        with engine.connect() as connection:
            rows = connection.execute(
                text("SELECT config_key, config_value FROM instance_runtime_config")
            ).fetchall()
    finally:
        engine.dispose()

    values = {}
    for key, value in rows:
        try:
            values[key] = json.loads(value)
        except (json.JSONDecodeError, TypeError):
            values[key] = value
    handler.hydrate_config_from_database(
        database_handler=SimpleNamespace(
            get_runtime_config=lambda include_secrets=True: values
        ),
        config=config,
    )


def doctor_command() -> None:
    """Run a read-only health check across the instance."""
    from pufferblow.cli.common import configure_cli_logging, load_config_or_exit
    from pufferblow.core.config.config_handler import ConfigHandler

    configure_cli_logging()
    handler = ConfigHandler()
    config = load_config_or_exit(handler)
    database_uri = handler.resolve_database_uri()

    database = _check_database(database_uri)
    # Most settings live in the database. Without them there is nothing honest to say about what they configure.
    settings_read = False
    if database[0] == "pass":
        try:
            _apply_stored_settings(handler, config, database_uri)
            settings_read = True
        except Exception as exc:
            logger.warning("Could not read the stored settings: {error}", error=exc)

    unknown: tuple[CheckLevel, str] = (
        "warn",
        "Not checked: the settings in the database could not be read.",
    )
    checks: list[tuple[str, tuple[CheckLevel, str]]] = [
        ("Server", _check_server(config)),
        ("Database", database),
        (
            "Schema",
            (
                _check_schema(database_uri)
                if database[0] == "pass"
                else ("warn", "Not checked: no database.")
            ),
        ),
        ("Memcache", _check_memcache(config)),
        ("Storage", _check_storage(config) if settings_read else unknown),
        ("Secrets", _check_secrets(config) if settings_read else unknown),
        ("Media SFU", _check_media_sfu(config) if settings_read else unknown),
    ]

    failed = False
    for name, (level, message) in checks:
        if level == "fail":
            failed = True
        # Pad the check name so the four-character status tag lines
        # up across rows ("Database  PASS  …" reads cleanly even
        # under the longer "Media SFU" label).
        logger.log(
            _LOGURU_LEVEL[level],
            "{name:<10} {status}  {detail}",
            name=name,
            status=_STATUS_TAG[level],
            detail=message,
        )

    if failed:
        logger.error("One or more checks failed.")
        raise SystemExit(1)

    logger.success("All checks passed.")
