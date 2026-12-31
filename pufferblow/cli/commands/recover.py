"""``pufferblow recover``: a reset code from the server's own command line.

For when nobody can issue one in the app: the owner lost their password and recovery codes, or the account is from
before recovery codes existed.
"""

from __future__ import annotations

from loguru import logger


def recover_command(username: str) -> None:
    """Print a one-time code that sets a new password for ``username``."""
    from pufferblow.cli.common import (
        configure_cli_logging,
        ensure_database_exists,
        load_config_or_exit,
        load_runtime,
    )
    from pufferblow.core.config.config_handler import ConfigHandler

    configure_cli_logging()
    load_config_or_exit()
    database_uri = ConfigHandler().resolve_database_uri()
    if not database_uri:
        logger.error("No database is configured. Run `pufferblow setup` first.")
        raise SystemExit(1)
    ensure_database_exists(database_uri)
    load_runtime(database_uri=database_uri, setup_tables=False)

    from pufferblow.core.bootstrap import api_initializer
    from pufferblow.services.audit.recorder import record
    from pufferblow.services.auth import account_recovery

    database = api_initializer.database_handler
    user = (
        database.get_user(username=username)
        if api_initializer.user_manager.check_username(username)
        else None
    )
    if not account_recovery.can_recover(user, api_initializer.config):
        logger.error(f"No account named {username!r} signs in here with a password.")
        raise SystemExit(1)

    code, expires_at = account_recovery.issue_reset_code(database, str(user.user_id))
    record(
        database,
        "password_reset_code_issued",
        user.user_id,
        f"Reset code issued for {user.username} from the server's command line",
        target_user_id=str(user.user_id),
        target_username=user.username,
    )
    # Printed, not logged: a secret must never reach a log file.
    print(f"  reset_code={code}")
    print(f"  Works once, until {expires_at:%Y-%m-%d %H:%M} UTC.")
    print(
        "  Use it at POST /api/v1/users/recover with the username and a new password."
    )
