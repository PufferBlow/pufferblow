"""The search index: words are stored as keyed hashes, in channels and in direct messages."""

from __future__ import annotations

import sqlalchemy as sa

from pufferblow.core.bootstrap import api_initializer
from pufferblow.core.security import search_index
from pufferblow.database.schema import search_index as schema

TEXT = "Meet at the Harbour, bring lemonade"


def _engine():
    return api_initializer.database_handler.database_engine


def _channel_with_a_message(client, account) -> str:
    api_initializer.database_handler.update_user_roles(
        account.user_id, ["user", "owner"]
    )
    made = client.post(
        "/api/v1/channels/create/",
        json={"auth_token": account.auth_token, "channel_name": "plans"},
    )
    assert made.status_code in (200, 201), made.text
    channel = made.json()["channel_data"]["channel_id"]
    sent = client.post(
        f"/api/v1/channels/{channel}/send_message",
        data={"auth_token": account.auth_token, "message": TEXT},
    )
    assert sent.status_code in (200, 201), sent.text
    return channel


def _stored() -> str:
    with _engine().connect() as connection:
        return connection.execute(
            sa.text("SELECT CAST(search_tokens AS text) FROM messages")
        ).scalar_one()


def _found(channel: str, query: str) -> int:
    found = api_initializer.database_handler.find_messages_by_words(
        channel_id=channel, query_text=query, limit=10
    )
    return len(found)


def test_no_word_of_a_message_is_in_the_index(client, account):
    channel = _channel_with_a_message(client, account)
    stored = _stored().lower()
    for word in ("meet", "harbour", "lemonade"):
        assert word not in stored
    assert _found(channel, "LEMONADE harbour") == 1
    assert _found(channel, "lemon") == 0  # whole words only
    assert _found(channel, "lemonade umbrella") == 0


def test_an_index_of_plain_words_is_replaced(client, account):
    channel = _channel_with_a_message(client, account)
    with _engine().begin() as connection:
        connection.execute(
            sa.text("UPDATE messages SET search_tokens = to_tsvector('simple', :t)"),
            {"t": TEXT},
        )
        assert schema.build(connection, everything=True) == (1, 0)
    assert "lemonade" not in _stored()
    assert _found(channel, "lemonade") == 1


def test_a_changed_key_is_noticed_and_the_index_can_be_built_again(
    client, account, monkeypatch
):
    channel = _channel_with_a_message(client, account)
    monkeypatch.setenv(search_index.ENV_KEY, "another key")
    with _engine().begin() as connection:
        assert not schema.built_with_current_key(connection)
        assert _found(channel, "lemonade") == 0
        schema.build(connection, everything=True)
        assert schema.built_with_current_key(connection)
    assert _found(channel, "lemonade") == 1


def test_the_key_file_is_made_once_and_only_its_owner_reads_it(tmp_path, monkeypatch):
    monkeypatch.delenv(search_index.ENV_KEY)
    monkeypatch.setattr("pufferblow.core.constants.HOME", str(tmp_path))
    first = search_index.tokens("hello")
    assert search_index.tokens("Hello HELLO") == first
    assert search_index.key_file().stat().st_mode & 0o777 == 0o600
    assert list(tmp_path.glob(".pufferblow/*")) == [search_index.key_file()]
