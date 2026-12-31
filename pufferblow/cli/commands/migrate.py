"""Database schema migration command.

Schema history up to this point was shipped via SQLAlchemy declarative
tables plus a small set of idempotent ALTER scripts in
`database_handler.setup_tables` (the appearance-column migration, the
blocked_ips counter migration, etc.) — those stay exactly as they are.
New schema changes from here on are added as Alembic revisions under
`pufferblow/database/migrations/versions/` and applied by
`pufferblow.database.schema.upgrade.run_migrations`. Both run
automatically during `load_database()` (see `core/bootstrap.py`), so
every `pufferblow serve` run gets the full migration "for free" —
nobody runs `alembic upgrade head` by hand.

This command exists for the cases where boot-time migration is not
what you want:

  - Multi-replica deploys where one box should apply schema before
    the others start serving traffic.
  - A nervous operator who wants to apply schema changes during a
    maintenance window, verify, and only then start the server.
  - CI pipelines that need to assert "the model and the DB agree"
    without booting a full app.

`migrate --check` reports drift between SQLAlchemy's declared
metadata and the live database (missing tables, missing columns) but
does not apply anything. The exit code is 0 if there is no drift, 1
otherwise — useful as a deploy gate.
"""

from __future__ import annotations

from loguru import logger


def _ui_error(message: str) -> None:
    logger.error(message)


def _detect_schema_drift(engine=None) -> tuple[list[str], list[tuple[str, str]]]:
    """Return (missing_tables, missing_columns) by comparing models to DB.

    `missing_columns` is a list of (table_name, column_name) tuples for
    columns the SQLAlchemy declarative metadata declares but that are
    not present on the live database. We don't report columns the DB
    has but metadata doesn't — those are leftover state, not drift the
    server cares about.
    """
    from sqlalchemy import inspect

    # Importing the handler is what declares every table on ``Base``.
    import pufferblow.database.database_handler  # noqa: F401
    from pufferblow.database.tables.declarative_base import Base

    if engine is None:
        from pufferblow.core.bootstrap import api_initializer

        engine = api_initializer.database_handler.database_engine
    inspector = inspect(engine)
    live_tables = set(inspector.get_table_names())

    missing_tables: list[str] = []
    missing_columns: list[tuple[str, str]] = []

    for table in Base.metadata.sorted_tables:
        if table.name not in live_tables:
            missing_tables.append(table.name)
            continue
        try:
            live_cols = {col["name"] for col in inspector.get_columns(table.name)}
        except Exception:
            # If we can't introspect a single table, skip it rather than
            # erroring the whole drift check.
            continue
        for column in table.columns:
            if column.name not in live_cols:
                missing_columns.append((table.name, column.name))

    return missing_tables, missing_columns


def _detect_schema_drift_before_loading(database_uri: str):
    """Compare the models with the database as it stands, without creating anything."""
    from sqlalchemy import create_engine

    engine = create_engine(database_uri)
    try:
        return _detect_schema_drift(engine)
    finally:
        engine.dispose()


def migrate_command(
    check: bool = False,
    backfill_search: bool = False,
    backfill_batch_size: int = 500,
) -> None:
    """Apply database schema (idempotent) or report drift in --check mode.

    With `backfill_search=True`, also indexes the messages that are missing
    from the search index, or every message if the search key has changed.
    """
    from pufferblow.cli.common import (
        configure_cli_logging,
        ensure_database_exists,
        load_config_or_exit,
        load_runtime,
    )

    configure_cli_logging()

    config = load_config_or_exit()
    database_uri = config.DATABASE_URI if hasattr(config, "DATABASE_URI") else None
    if not database_uri:
        from pufferblow.core.config.config_handler import ConfigHandler

        database_uri = ConfigHandler().resolve_database_uri()
    if not database_uri:
        _ui_error("No bootstrap database URI found. Run `pufferblow setup` first.")
        raise SystemExit(1)

    ensure_database_exists(database_uri)
    # Loading the runtime creates what is missing, so look first, and do not load it at all for a check.
    missing_tables, missing_columns = _detect_schema_drift_before_loading(database_uri)
    if not check:
        load_runtime(database_uri=database_uri, setup_tables=False)

    if check:
        if not missing_tables and not missing_columns:
            logger.success("Schema is up to date. No drift detected.")
            raise SystemExit(0)

        logger.warning(
            "Schema drift detected: {tables} missing table(s), {cols} missing column(s).",
            tables=len(missing_tables),
            cols=len(missing_columns),
        )
        for name in missing_tables:
            logger.info("  missing table   {name}", name=name)
        for table_name, column_name in missing_columns:
            logger.info(
                "  missing column  {table}.{col}", table=table_name, col=column_name
            )
        logger.info("Run `pufferblow migrate` (no --check) to apply.")
        raise SystemExit(1)

    # Non-check path: apply. Reuses the same setup_tables() that runs
    # on `pufferblow serve` boot, so behavior is byte-for-byte the
    # same as what an unattended upgrade would do.
    from pufferblow.core.bootstrap import api_initializer
    from pufferblow.database.tables.declarative_base import Base

    try:
        api_initializer.database_handler.setup_tables(Base)
    except Exception as exc:
        _ui_error(f"Migration failed: {exc}")
        raise SystemExit(1)

    if missing_tables:
        logger.success("Created tables: {names}", names=", ".join(missing_tables))
    if missing_columns:
        joined = ", ".join(f"{t}.{c}" for t, c in missing_columns)
        logger.success("Added columns: {names}", names=joined)
    if not missing_tables and not missing_columns:
        logger.success("Schema already up to date.")
        logger.info(
            "Idempotent post-migrations (appearance, blocked IP counters, backfills) ran successfully."
        )

    if backfill_search:
        _backfill_search_tokens(batch_size=max(1, int(backfill_batch_size)))


def _backfill_search_tokens(batch_size: int) -> None:
    """Index the messages that are not indexed, or all of them if the search key has changed.

    Args:
        batch_size (int): How many messages are read at a time.
    """
    from pufferblow.core.bootstrap import api_initializer
    from pufferblow.database.schema import search_index

    engine = api_initializer.database_handler.database_engine
    with engine.begin() as connection:
        everything = not search_index.built_with_current_key(connection)
        done, failed = search_index.build(
            connection, everything=everything, batch=batch_size
        )
    logger.success(
        "Search index: {done} message(s) indexed, {failed} could not be read.",
        done=done,
        failed=failed,
    )
