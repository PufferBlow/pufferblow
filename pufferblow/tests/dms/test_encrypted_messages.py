"""End-to-end encrypted direct messages: the server keeps and passes on what it cannot read."""

from __future__ import annotations

import base64
import secrets

import httpx
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from pufferblow.core.bootstrap import api_initializer
from pufferblow.federation.activitypub import device_keys
from pufferblow.federation.activitypub.dialects.standard import StandardDialect
from pufferblow.services.identity.keys import validate_public_key
from pufferblow.services.messages.sealed import (
    MAX_SEALED_BYTES,
    PLACEHOLDER,
    InvalidSealedMessage,
    check_sealed,
)
from pufferblow.tests.media import tiny_png


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def _jwk(key) -> dict:
    numbers = key.public_key().public_numbers()
    return {
        "kty": "EC",
        "crv": "P-256",
        "x": _b64(numbers.x.to_bytes(32, "big")),
        "y": _b64(numbers.y.to_bytes(32, "big")),
    }


def _device(signed_by=None) -> dict:
    """What an app registers: its signing key, and an encryption key signed with it."""
    identity, encryption = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
    public, key = _jwk(identity), _jwk(encryption)
    _, key_id = validate_public_key(public)
    statement = "\n".join(["pufferblow-dm-device-v1", key_id, key["x"], key["y"]])
    r, s = decode_dss_signature(
        (signed_by or identity).sign(statement.encode(), ec.ECDSA(hashes.SHA256()))
    )
    return {
        "public_key": public,
        "encryption_key": key,
        "encryption_signature": _b64(r.to_bytes(32, "big") + s.to_bytes(32, "big")),
    }


def _sealed(conversation: str, **changes) -> dict:
    """The shape of a sealed message. Nothing here can tell that there is no message in it."""
    return {
        "v": 1,
        "conversation": conversation,
        "from": "a" * 32,
        "ephemeral": {
            "x": _b64(secrets.token_bytes(32)),
            "y": _b64(secrets.token_bytes(32)),
        },
        "keys": {"a" * 32: _b64(secrets.token_bytes(48))},
        "iv": _b64(secrets.token_bytes(12)),
        "body": _b64(secrets.token_bytes(64)),
        "signature": _b64(secrets.token_bytes(64)),
        **changes,
    }


@pytest.fixture
def pair(client, make_account):
    """Ada and Ben, each with one device, and the id of their conversation."""

    class Pair:
        ada, ben = make_account("ada"), make_account("ben")
        devices = [_device(), _device()]

        def keys(self, peer=None):
            peer, token = peer or self.ben.username, self.ada.auth_token
            return client.get(
                "/api/v1/dms/keys", params={"auth_token": token, "peer": peer}
            )

        def send(self, **body):
            body = {
                "auth_token": self.ada.auth_token,
                "peer": self.ben.username,
                **body,
            }
            return client.post("/api/v1/dms/send", json=body)

        def read(self):
            token, peer = self.ben.auth_token, self.ada.username
            reply = client.get(
                "/api/v1/dms/messages", params={"auth_token": token, "peer": peer}
            )
            return reply.json()["messages"]

        def upload(self, content: bytes, **form):
            return client.post(
                "/api/v1/storage/upload",
                params={"auth_token": self.ada.auth_token},
                data={"directory": "attachments", **form},
                files={"file": ("encrypted", content, "application/octet-stream")},
            )

    people = Pair()
    for person, device in zip((people.ada, people.ben), people.devices):
        reply = client.put(
            "/api/v1/identity-keys",
            json={"auth_token": person.auth_token, "label": "Laptop", **device},
        )
        assert reply.status_code == 200, reply.text
    people.conversation = people.keys().json()["conversation_id"]
    return people


# ── keys ──────────────────────────────────────────────────────


def test_an_app_gets_both_peoples_device_keys(pair):
    answer = pair.keys().json()
    [mine], [theirs] = answer["mine"], answer["theirs"]
    assert mine["encryption_key"] == pair.devices[0]["encryption_key"]
    assert theirs["public_key"] == pair.devices[1]["public_key"]
    assert theirs["encryption_signature"] == pair.devices[1]["encryption_signature"]
    # What someone calls their device is only for themselves.
    assert mine["label"] == "Laptop" and "label" not in theirs


def test_a_key_from_before_gains_an_encryption_key(client, pair):
    device = _device()
    body = {"auth_token": pair.ben.auth_token, "public_key": device["public_key"]}
    assert client.put("/api/v1/identity-keys", json=body).status_code == 200
    assert len(pair.keys().json()["theirs"]) == 1  # it cannot read anything yet

    reply = client.put("/api/v1/identity-keys", json={**body, **device})
    assert reply.json()["created"] is False
    assert len(pair.keys().json()["theirs"]) == 2


def test_an_encryption_key_has_to_be_signed_by_the_device(client, pair):
    forged = _device(signed_by=ec.generate_private_key(ec.SECP256R1()))
    for device in (forged, {**_device(), "encryption_signature": "x"}):
        reply = client.put(
            "/api/v1/identity-keys",
            json={"auth_token": pair.ben.auth_token, **device},
        )
        assert reply.status_code == 400, reply.text


def test_other_servers_can_read_the_keys_without_the_names(client, pair):
    reply = client.get(f"/ap/users/{pair.ben.user_id}/keys")
    [key] = reply.json()["keys"]
    assert key["encryption_key"] == pair.devices[1]["encryption_key"]
    assert "label" not in key
    assert client.get("/ap/users/nobody/keys").status_code == 404


@pytest.mark.parametrize(
    "failure, status",
    [("none", 200), ("down", 502), ("broken", 502)],
)
def test_a_server_that_cannot_be_asked_is_not_one_without_keys(
    client, pair, monkeypatch, failure, status
):
    """Or a message would go out unencrypted whenever their server is down."""
    manager = api_initializer.activitypub_manager
    actor = "https://there.example/users/eve"
    public, _ = manager._generate_keypair()
    api_initializer.database_handler.upsert_activitypub_actor(
        actor_uri=actor,
        preferred_username="eve",
        inbox_uri=f"{actor}/inbox",
        outbox_uri=f"{actor}/outbox",
        shared_inbox_uri=None,
        public_key_pem=public,
        is_local=False,
    )

    async def ask(url, **_):
        assert url == f"{actor}/keys"
        if failure == "down":
            raise httpx.ConnectError("no answer")
        request = httpx.Request("GET", url)
        response = httpx.Response(404 if failure == "none" else 500, request=request)
        response.raise_for_status()

    monkeypatch.setattr(device_keys, "fetch_public_json", ask)
    reply = pair.keys(peer=actor)
    assert reply.status_code == status, reply.text
    if status == 200:
        assert reply.json()["theirs"] == []


# ── messages ──────────────────────────────────────────────────


def test_a_sealed_message_reaches_the_other_person_as_it_was(client, pair):
    sealed = _sealed(pair.conversation)
    reply = pair.send(encrypted=sealed, message="leaked by a careless app")
    assert reply.status_code == 201, reply.text

    [message] = pair.read()
    assert message["encrypted"] == sealed
    assert message["message"] == PLACEHOLDER

    [listed] = client.get(
        "/api/v1/dms/conversations", params={"auth_token": pair.ben.auth_token}
    ).json()["conversations"]
    assert listed["last_message_encrypted"] == sealed
    assert listed["last_message_id"] == message["message_id"]


def test_a_reply_brings_the_sealed_original(pair):
    sealed = _sealed(pair.conversation)
    first = pair.send(encrypted=sealed).json()["result"]["message_id"]
    pair.send(encrypted=_sealed(pair.conversation), reply_to_message_id=first)
    assert pair.read()[-1]["reply_to"]["encrypted"] == sealed


def test_it_cannot_be_found_by_searching(client, pair):
    pair.send(encrypted=_sealed(pair.conversation))
    reply = client.get(
        f"/api/v1/dms/conversations/{pair.conversation}/search",
        params={"auth_token": pair.ada.auth_token, "q": "encrypted"},
    )
    assert reply.json()["messages"] == []


@pytest.mark.parametrize(
    "changes",
    [
        {"v": 2},
        {"text": "hello"},
        {"keys": {}},
        {"keys": {"not a key id": "AAAA"}},
        {"body": "not base64!"},
        {"body": "A" * (MAX_SEALED_BYTES + 1)},
        {"ephemeral": {"x": "AAAA"}},
        {"from": None},
        {"iv": ["a"]},
    ],
)
def test_what_is_not_a_sealed_message_is_refused(changes):
    check_sealed(_sealed("dm-1"))
    with pytest.raises(InvalidSealedMessage):
        check_sealed(_sealed("dm-1", **changes))


def test_one_sealed_for_another_conversation_is_refused(pair):
    assert pair.send(encrypted=_sealed("dm-other")).status_code == 400
    assert pair.send(encrypted={"v": 1}).status_code == 400
    assert pair.read() == []


def test_an_edit_cannot_take_the_encryption_off(client, pair):
    sent = pair.send(encrypted=_sealed(pair.conversation)).json()["result"]
    path = f"/api/v1/dms/messages/{sent['message_id']}"
    token = pair.ada.auth_token

    plain = client.patch(path, json={"auth_token": token, "message": "in the open"})
    assert plain.status_code == 403
    elsewhere = {"auth_token": token, "encrypted": _sealed("dm-other")}
    assert client.patch(path, json=elsewhere).status_code == 400

    again = _sealed(pair.conversation)
    edited = client.patch(path, json={"auth_token": token, "encrypted": again})
    assert edited.status_code == 200, edited.text
    [message] = pair.read()
    assert message["encrypted"] == again and message["edit_count"] == 1


# ── files ─────────────────────────────────────────────────────


def test_an_encrypted_file_is_kept_as_it_came(client, pair):
    # Even one that looks like a picture, which would otherwise be converted.
    content = tiny_png()
    uploaded = pair.upload(content, encrypted="true").json()
    assert uploaded["type"] == "application/octet-stream"

    sent = pair.send(
        encrypted=_sealed(pair.conversation),
        attachments=[{"url": uploaded["url"], "filename": "r1"}],
    )
    assert sent.status_code == 201, sent.text
    [attachment] = pair.read()[0]["attachments"]
    assert attachment["type"] == "encrypted" and attachment["filename"] == "r1"
    assert not attachment.get("lqip_url")

    served = client.get(uploaded["url"])
    assert served.content == content
    assert served.headers["content-type"] == "application/octet-stream"


def test_an_encrypted_file_has_a_size_limit_too(pair, monkeypatch):
    storage = api_initializer.storage_manager
    monkeypatch.setattr(type(storage), "largest_file_mb", lambda self: 1)
    assert pair.upload(b"0" * (1024 * 1024 + 1), encrypted="true").status_code == 400
    assert pair.upload(b"0" * 1024, encrypted="true").status_code == 201


# ── forwarding ────────────────────────────────────────────────


def _forward(client, pair, message_id, **body):
    return client.post(
        f"/api/v1/messages/{message_id}/forward",
        json={"auth_token": pair.ada.auth_token, **body},
    )


def test_the_server_cannot_forward_what_it_cannot_read(client, pair):
    sent = pair.send(encrypted=_sealed(pair.conversation)).json()["result"]
    refused = _forward(client, pair, sent["message_id"], peer=pair.ben.username)
    assert refused.status_code == 400 and "encrypted" in refused.text

    again = _sealed(pair.conversation)
    done = _forward(
        client, pair, sent["message_id"], peer=pair.ben.username, encrypted=again
    )
    assert done.status_code == 201, done.text
    copy = pair.read()[-1]
    assert copy["encrypted"] == again
    assert copy["forwarded_from_message_id"] == sent["message_id"]


def test_its_sender_can_forward_it_in_the_open(client, pair):
    """To someone whose app cannot read encrypted messages, say."""
    sent = pair.send(encrypted=_sealed(pair.conversation)).json()["result"]
    done = _forward(
        client, pair, sent["message_id"], peer=pair.ben.username, message="hello"
    )
    assert done.status_code == 201, done.text
    copy = pair.read()[-1]
    assert copy["message"] == "hello" and copy["encrypted"] is None


def test_someone_outside_the_conversation_cannot_forward_it(client, pair, make_account):
    sent = pair.send(encrypted=_sealed(pair.conversation)).json()["result"]
    eve = make_account("eve")
    reply = client.post(
        f"/api/v1/messages/{sent['message_id']}/forward",
        json={
            "auth_token": eve.auth_token,
            "peer": pair.ben.username,
            "message": "mine now",
        },
    )
    assert reply.status_code == 403


# ── between servers ───────────────────────────────────────────


def _note(**fields) -> dict:
    return {
        "type": "Create",
        "actor": "https://there.example/users/eve",
        "object": {"type": "Note", "content": "<p>x</p>", **fields},
    }


def test_a_note_carries_the_sealed_message():
    sealed = _sealed("dm-1")
    read = StandardDialect().inbound(_note(**{"pufferblow:encrypted": sealed}))
    assert read.encrypted == sealed
    broken = StandardDialect().inbound(_note(**{"pufferblow:encrypted": {"v": 9}}))
    assert broken.encrypted is None
