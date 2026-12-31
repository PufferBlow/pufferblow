"""Small helpers shared by the database mixins."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import TypeVar

from loguru import logger
from sqlalchemy.exc import OperationalError

_T = TypeVar("_T")


def _retry_on_disconnect(
    fn: Callable[[], _T],
    *,
    retries: int = 2,
    base_backoff_seconds: float = 0.5,
) -> _T:
    """
    Run ``fn`` and retry on transient Postgres disconnects.

    Catches ``OperationalError`` (e.g. 'SSL SYSCALL error: EOF detected',
    'server closed the connection unexpectedly') and retries up to
    ``retries`` times with exponential backoff. SQLAlchemy auto-invalidates
    the broken pooled connection, so each retry pulls a fresh one.

    Only safe to wrap idempotent operations; do not use for non-idempotent
    multi-statement transactions.
    """
    last_exc: OperationalError | None = None
    for attempt in range(retries + 1):
        try:
            return fn()
        except OperationalError as exc:
            last_exc = exc
            if attempt >= retries:
                break
            backoff = base_backoff_seconds * (2**attempt)
            logger.warning(
                f"DB disconnect on attempt {attempt + 1}/{retries + 1}, "
                f"retrying in {backoff:.2f}s: {exc}"
            )
            time.sleep(backoff)
    assert last_exc is not None
    raise last_exc


def _as_uuid(value):
    """``value`` as a ``uuid.UUID``: the ``users.user_id`` column is a UUID."""
    import uuid as _uuid

    return value if isinstance(value, _uuid.UUID) else _uuid.UUID(str(value))
