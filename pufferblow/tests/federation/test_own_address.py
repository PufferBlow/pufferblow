"""The server recognises itself: its own users are local however they are addressed."""

from __future__ import annotations

import asyncio

import pytest

from pufferblow.core.bootstrap import api_initializer
from pufferblow.database.tables.activitypub import ActivityPubActor


@pytest.fixture
def manager(client):
    database = api_initializer.database_handler
    ActivityPubActor.__table__.create(database.database_engine, checkfirst=True)
    return api_initializer.activitypub_manager


def _host(manager) -> str:
    return manager.canonical_base_url().split("://", 1)[1]


def _refuse_fetch(*_args, **_kwargs):
    raise AssertionError("the server asked itself over the network")


def test_its_own_host_is_local(manager):
    assert manager._is_local_origin(_host(manager).upper())
    assert manager._is_local_host(_host(manager))
    assert not manager._is_local_origin("elsewhere.example")


@pytest.mark.parametrize("form", ["handle", "actor address"])
def test_its_own_user_is_a_local_peer(manager, monkeypatch, form):
    user = api_initializer.user_manager.sign_up(
        username="carol", password="pw-123456789"
    )
    monkeypatch.setattr(manager, "_http_get_json", _refuse_fetch)
    base = manager.canonical_base_url()
    address = (
        f"carol@{_host(manager)}"
        if form == "handle"
        else manager.ensure_local_actor(str(user.user_id), base).actor_uri
    )

    peer = asyncio.run(manager._resolve_peer(address, base))

    assert peer.is_local
    assert peer.user_id == str(user.user_id)


@pytest.mark.parametrize("name", ["nobody@{host}", "{base}/ap/actor"])
def test_there_is_nobody_to_message_at_these_addresses(manager, monkeypatch, name):
    monkeypatch.setattr(manager, "_http_get_json", _refuse_fetch)
    manager.instance_actor()
    base = manager.canonical_base_url()

    with pytest.raises(ValueError):
        asyncio.run(
            manager._resolve_peer(name.format(host=_host(manager), base=base), base)
        )
