"""Tagging a channel in a direct message: only channels both people can see are offered, and a tag gives no name away."""

from __future__ import annotations

import uuid

import pytest

from pufferblow.core.bootstrap import api_initializer
from pufferblow.core.config.config_model import instance_id_of
from pufferblow.federation.activitypub.content import text_to_html


@pytest.fixture
def owner(client) -> str:
    user = api_initializer.user_manager.sign_up(
        username="owner_tags", password="12345678", is_owner=True
    )
    return api_initializer.auth_token_manager.issue_session_tokens(
        user_id=str(user.user_id), origin_server=user.origin_server
    )["access_token"]


@pytest.fixture
def make_channel(client, owner):
    def _make(name: str, private: bool = False) -> str:
        made = client.post(
            "/api/v1/channels/create/",
            json={"auth_token": owner, "channel_name": name, "is_private": private},
        )
        assert made.status_code == 200, made.text
        return made.json()["channel_data"]["channel_id"]

    return _make


def _shared(client, token: str, person: str) -> set[str]:
    answer = client.get(
        "/api/v1/channels/shared", params={"auth_token": token, "person": person}
    )
    assert answer.status_code == 200, answer.text
    return {channel["channel_id"] for channel in answer.json()["channels"]}


def _here(name: str) -> str:
    return f"{name}@{instance_id_of(api_initializer.config)}"


def test_a_private_channel_is_shared_only_when_both_can_see_it(
    client, owner, make_account, make_channel
):
    ann, bob = make_account("ann"), make_account("bob")
    public, private = make_channel("lobby"), make_channel("plans", private=True)

    assert public in _shared(client, ann.auth_token, _here(bob.username))
    # The owner sees it and Bob does not; then the other way round.
    assert private not in _shared(client, owner, _here(bob.username))
    assert private not in _shared(client, bob.auth_token, _here("owner_tags"))

    added = client.put(
        f"/api/v1/channels/{private}/add_user",
        params={"auth_token": owner, "to_add_user_id": bob.user_id},
    )
    assert added.status_code == 200, added.text
    assert private in _shared(client, owner, _here(bob.username))
    assert private in _shared(client, bob.auth_token, _here("owner_tags"))
    assert private not in _shared(client, ann.auth_token, _here(bob.username))


def test_someone_from_elsewhere_shares_channels_only_as_a_member(
    client, make_account, make_channel
):
    ann = make_account("ann")
    public = make_channel("lobby")
    manager = api_initializer.activitypub_manager
    uri = "https://there.example/users/bob"
    actor = api_initializer.database_handler.upsert_activitypub_actor(
        actor_uri=uri,
        preferred_username="bob",
        inbox_uri=f"{uri}/inbox",
        outbox_uri=f"{uri}/outbox",
        shared_inbox_uri=None,
        public_key_pem=manager._generate_keypair()[0],
        is_local=False,
    )
    bob = manager._ensure_remote_shadow_user(actor)

    assert _shared(client, ann.auth_token, "bob@there.example") == set()
    api_initializer.database_handler.set_membership_status(bob, "active")
    assert public in _shared(client, ann.auth_token, "bob@there.example")
    # Known only by the name they have there, and nobody by that name is here.
    assert _shared(client, ann.auth_token, _here("bob")) == set()
    assert _shared(client, ann.auth_token, "bob") == set()


def test_a_channel_id_does_not_follow_from_the_name(client, owner, make_channel):
    first = make_channel("secret", private=True)
    client.delete(f"/api/v1/channels/{first}/delete", params={"auth_token": owner})
    assert make_channel("secret", private=True) != first


def test_a_tag_is_kept_as_written_in_a_channel(client, make_account, make_channel):
    ann = make_account("ann")
    lobby, private = make_channel("lobby"), make_channel("plans", private=True)
    text = f"see <#{lobby}> and <#{private}>"
    principal = api_initializer.user_principal_resolver.resolve(ann.auth_token)
    sent = api_initializer.message_service.create(principal, lobby, text)
    assert sent.value["message"]["content"] == text


def test_a_tag_forwarded_to_a_person_says_which_server(
    client, make_account, make_channel
):
    ann, bob = make_account("ann"), make_account("bob")
    lobby = make_channel("lobby")
    principal = api_initializer.user_principal_resolver.resolve(ann.auth_token)
    sent = api_initializer.message_service.create(principal, lobby, f"see <#{lobby}>")
    forwarded = client.post(
        f"/api/v1/messages/{sent.value['message']['id']}/forward",
        json={"auth_token": ann.auth_token, "peer": bob.username},
    )
    assert forwarded.status_code == 201, forwarded.text
    read = client.get(
        "/api/v1/dms/messages",
        params={"auth_token": bob.auth_token, "peer": ann.username},
    )
    assert f"see <#{_here(lobby)}>" in read.text


def test_other_software_reads_where_the_channel_is():
    tag = f"<#{uuid.uuid4()}@reef.example:7575>"
    assert (
        text_to_html(f"look at {tag} & <b>")
        == "<p>look at (a channel on reef.example:7575) &amp; &lt;b&gt;</p>"
    )
