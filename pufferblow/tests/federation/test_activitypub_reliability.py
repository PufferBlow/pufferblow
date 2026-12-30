"""The replay guard and the inbox handlers, with a stubbed database.

Retries are covered by ``test_delivery_queue.py``.
"""

import asyncio
from types import SimpleNamespace

from pufferblow.federation.activitypub import activitypub_manager as ap_module


def _make_manager() -> ap_module.ActivityPubManager:
    # We never touch the DB / managers in these unit tests, so passing
    # stubs is fine. `_http_post_json` only reads its own state.
    return ap_module.ActivityPubManager(
        database_handler=SimpleNamespace(),  # type: ignore[arg-type]
        user_manager=SimpleNamespace(),  # type: ignore[arg-type]
        messages_manager=SimpleNamespace(),  # type: ignore[arg-type]
        websockets_manager=SimpleNamespace(),  # type: ignore[arg-type]
    )


# --- Inbox replay short-circuit ---------------------------------------------


class _FakeDatabaseHandler:
    """Just enough surface for process_inbox_activity's replay guard."""

    def __init__(self, known_uris):
        self.known = set(known_uris)
        self.stored = []
        self.finished = []

    def begin_inbox_activity(self, **kwargs) -> bool:
        if kwargs["activity_uri"] in self.known:
            return False
        self.stored.append(kwargs)
        return True

    def finish_inbox_activity(self, activity_uri, **kwargs):
        self.finished.append((activity_uri, kwargs["status"]))


def test_process_inbox_activity_short_circuits_on_duplicate(monkeypatch):
    manager = _make_manager()
    manager.database_handler = _FakeDatabaseHandler(
        known_uris={"https://remote.test/ap/activities/abc"}
    )

    result = asyncio.run(
        manager.process_inbox_activity(
            activity={
                "id": "https://remote.test/ap/activities/abc",
                "type": "Follow",
                "actor": "https://remote.test/users/alice",
            },
            base_url="https://local.test",
        )
    )

    assert result == {
        "processed": True,
        "activity_type": "Follow",
        "action": "duplicate",
    }
    # Confirm no storage attempt was made (handler short-circuited before).
    assert manager.database_handler.stored == []


def test_process_inbox_activity_stores_when_id_unknown(monkeypatch):
    manager = _make_manager()
    handler = _FakeDatabaseHandler(known_uris=set())
    manager.database_handler = handler

    # The Follow handler fails on the stubbed DB: the activity is kept to be retried, not marked as handled.
    result = asyncio.run(
        manager.process_inbox_activity(
            activity={
                "id": "https://remote.test/ap/activities/new",
                "type": "Follow",
                "actor": "https://remote.test/users/alice",
                "object": "https://local.test/ap/users/1",
            },
            base_url="https://local.test",
        )
    )

    assert result["action"] == "queued"
    assert handler.stored[0]["activity_uri"] == "https://remote.test/ap/activities/new"
    assert handler.finished == [("https://remote.test/ap/activities/new", "pending")]


def test_process_inbox_activity_synthetic_uri_when_id_missing(monkeypatch):
    manager = _make_manager()
    handler = _FakeDatabaseHandler(known_uris=set())
    manager.database_handler = handler

    # No `id` on the inbound activity — replay guard should NOT consider this
    # a duplicate (there's nothing to dedupe against), and storage should
    # receive a synthetic uri.
    asyncio.run(
        manager.process_inbox_activity(
            activity={
                "type": "Follow",
                "actor": "https://remote.test/users/alice",
                "object": "https://local.test/ap/users/1",
            },
            base_url="https://local.test",
        )
    )

    assert len(handler.stored) == 1
    assert handler.stored[0]["activity_uri"].startswith("urn:uuid:")
