import tomllib
from pathlib import Path

from pufferblow.core import constants


def test_version_matches_pyproject():
    pyproject = Path(__file__).resolve().parents[3] / "pyproject.toml"
    assert (
        tomllib.loads(pyproject.read_text())["tool"]["poetry"]["version"]
        == constants.VERSION
    )


def test_home_override(monkeypatch):
    monkeypatch.setenv("PUFFERBLOW_HOME", "  /srv/instance-a  ")
    assert constants._resolve_home() == "/srv/instance-a"


def test_home_defaults_to_the_users_home(monkeypatch):
    monkeypatch.delenv("PUFFERBLOW_HOME", raising=False)
    assert constants._resolve_home() == str(Path.home())
    monkeypatch.setenv("PUFFERBLOW_HOME", "   ")
    assert constants._resolve_home() == str(Path.home())


def test_a_blank_override_is_ignored(monkeypatch):
    monkeypatch.setenv("PUFFERBLOW_HOME", "")
    assert constants._resolve_home() == str(Path.home())
