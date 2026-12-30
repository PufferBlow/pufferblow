"""What this instance tells other servers about itself."""

from __future__ import annotations

import pytest

from pufferblow.core.bootstrap import api_initializer


@pytest.mark.parametrize(
    "mode, advertised", [("open", True), ("invite", False), ("request", False)]
)
def test_registration_is_advertised_as_open_only_when_anyone_may_join(
    client, monkeypatch, mode, advertised
):
    monkeypatch.setattr(api_initializer.database_handler, "get_join_mode", lambda: mode)

    document = client.get("/nodeinfo/2.0").json()

    assert document["openRegistrations"] is advertised
