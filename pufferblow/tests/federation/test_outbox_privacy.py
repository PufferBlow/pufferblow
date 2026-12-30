"""The outbox is public: nothing addressed to a person may show up in it."""

from __future__ import annotations

import json

from pufferblow.core.bootstrap import api_initializer
from pufferblow.database.tables.activitypub import (
    ActivityPubActor,
    ActivityPubOutboxActivity,
)


def test_the_public_outbox_never_shows_a_direct_message(client):
    database = api_initializer.database_handler
    for table in (ActivityPubActor, ActivityPubOutboxActivity):
        table.__table__.create(database.database_engine, checkfirst=True)
    manager = api_initializer.activitypub_manager
    user = api_initializer.user_manager.sign_up(
        username="alice", password="pw-123456789"
    )
    actor = manager.ensure_local_actor(str(user.user_id), manager.canonical_base_url())
    database.store_activitypub_outbox_activity(
        activity_uri=f"{actor.actor_uri}/activities/1",
        activity_type="Create",
        actor_uri=actor.actor_uri,
        payload_json=json.dumps(
            {
                "type": "Create",
                "to": ["https://there.example/users/bob"],
                "object": {"type": "Note", "content": "a private message"},
            }
        ),
    )

    url = f"/ap/users/{user.user_id}/outbox"
    for reply in (client.get(url), client.get(url, params={"page": 1})):
        assert reply.status_code == 200
        assert "a private message" not in reply.text
