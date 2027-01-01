"""Two branches can each add a migration with the same number, and git merges both without a conflict."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

import pufferblow.database.migrations as migrations

VERSIONS = Path(next(iter(migrations.__path__))) / "versions"


def _declared(name: str) -> list[str]:
    pattern = re.compile(rf'^{name}\b[^=\n]*= "([^"]+)"', re.MULTILINE)
    return [
        found
        for path in sorted(VERSIONS.glob("[0-9]*.py"))
        for found in pattern.findall(path.read_text(encoding="utf-8"))
    ]


def test_every_migration_has_its_own_number_and_follows_one_other():
    revisions = _declared("revision")
    follows = _declared("down_revision")
    assert len(revisions) == len(list(VERSIONS.glob("[0-9]*.py")))
    assert [r for r, count in Counter(revisions).items() if count > 1] == []
    assert [r for r, count in Counter(follows).items() if count > 1] == []
    assert len(set(revisions) - set(follows)) == 1
