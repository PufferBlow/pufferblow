"""Every server names the extensions the same way, and the documentation lists all of them."""

from __future__ import annotations

import re
from pathlib import Path

from pufferblow.federation.activitypub import vocabulary

ROOT = Path(__file__).resolve().parents[3]
CODE = [
    *ROOT.glob("pufferblow/federation/**/*.py"),
    *ROOT.glob("pufferblow/services/pings/*.py"),
]


def test_the_namespace_does_not_depend_on_the_server():
    assert vocabulary.extended_context()[1]["pufferblow"] == vocabulary.NAMESPACE
    for path in CODE:
        assert "/ns#" not in path.read_text(), path


def test_every_extension_in_the_code_is_documented():
    documented = (ROOT / "docs/developer/protocol-vocabulary.md").read_text()
    used = {
        term
        for path in CODE
        for term in re.findall(r'"pufferblow:(\w+)"', path.read_text())
    }
    assert used
    missing = sorted(t for t in used if f"`pufferblow:{t}`" not in documented)
    assert not missing
