"""Runtime constants: the version, the home directory and the launch banner."""

from __future__ import annotations

import os
import platform
from pathlib import Path

#: Kept in step with `version` in pyproject.toml (a test checks they match).
VERSION = "0.0.1-beta"


def _resolve_home() -> str:
    """The directory that holds `.pufferblow`.

    `PUFFERBLOW_HOME` wins when set. It exists because overriding `HOME`/`USERPROFILE` to isolate
    two instances side by side also moves Poetry's cache and venv, which breaks `poetry run`
    (the federation test harness is the motivating case). Otherwise it is the user's home.
    """
    override = os.environ.get("PUFFERBLOW_HOME", "").strip()
    return override or str(Path.home())


HOME = _resolve_home()


def banner(command: str | None = None) -> None:
    """Render the launch screen: the glyph mark beside a short summary (see `cli/glyph.py`)."""
    from pufferblow.cli.glyph import print_splash

    summary = [("platform", platform.system())]
    if command:
        summary.insert(0, ("command", command))
    print_splash(summary, version=VERSION)
