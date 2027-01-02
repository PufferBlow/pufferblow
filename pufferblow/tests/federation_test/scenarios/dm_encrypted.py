"""An end-to-end encrypted DM with a file, alice@A -> bob@B.

The servers never look inside, so random bytes of the right shape stand in for a real message.
"""

from __future__ import annotations

import base64
import secrets

import httpx
from common import Reporter
from topology import ALICE, BOB


def _random(size: int) -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(size)).rstrip(b"=").decode()


def _sealed(conversation: str) -> dict:
    device = secrets.token_hex(16)
    return {
        "v": 1,
        "conversation": conversation,
        "from": device,
        "ephemeral": {"x": _random(32), "y": _random(32)},
        "keys": {device: _random(48)},
        "iv": _random(12),
        "body": _random(200),
        "signature": _random(64),
    }


def _bobs_newest() -> dict:
    messages = httpx.get(
        f"{BOB.base_url}/api/v1/dms/messages",
        params={"auth_token": BOB.auth_token, "peer": ALICE.handle},
        timeout=10.0,
    ).json()["messages"]
    return messages[-1] if messages else {}


def run(reporter: Reporter) -> None:
    reporter.section("Encrypted DM with a file (alice@A -> bob@B)")

    keys = httpx.get(
        f"{ALICE.base_url}/api/v1/dms/keys",
        params={"auth_token": ALICE.auth_token, "peer": BOB.handle},
        timeout=15.0,
    )
    reporter.check(
        "alice's server can ask bob's for his device keys",
        keys.status_code == 200 and isinstance(keys.json().get("theirs"), list),
        keys.text,
    )
    conversation = keys.json()["conversation_id"]

    content = secrets.token_bytes(5000)
    upload = httpx.post(
        f"{ALICE.base_url}/api/v1/storage/upload",
        params={"auth_token": ALICE.auth_token},
        data={"directory": "attachments", "encrypted": "true"},
        files={"file": ("encrypted", content, "application/octet-stream")},
        timeout=15.0,
    )
    sealed = _sealed(conversation)
    sent = httpx.post(
        f"{ALICE.base_url}/api/v1/dms/send",
        json={
            "auth_token": ALICE.auth_token,
            "peer": BOB.handle,
            "encrypted": sealed,
            "attachments": [{"url": upload.json().get("url"), "filename": "f1"}],
        },
        timeout=15.0,
    )
    reporter.check("alice sends it", sent.status_code == 201, sent.text)
    message_id = sent.json().get("result", {}).get("message_id", "")

    received = _bobs_newest()
    reporter.check(
        "bob gets exactly what alice sealed",
        received.get("encrypted") == sealed,
        str(received)[:300],
    )
    [attachment] = received.get("attachments") or [{}]
    fetched = httpx.get(f"{BOB.base_url}{attachment.get('url', '')}", timeout=30.0)
    reporter.check(
        "and the encrypted file, unchanged",
        attachment.get("type") == "encrypted"
        and attachment.get("filename") == "f1"
        and fetched.content == content,
        str(attachment),
    )

    again = _sealed(conversation)
    edited = httpx.patch(
        f"{ALICE.base_url}/api/v1/dms/messages/{message_id}",
        json={"auth_token": ALICE.auth_token, "encrypted": again},
        timeout=15.0,
    )
    reporter.check(
        "an encrypted edit arrives",
        edited.status_code == 200 and _bobs_newest().get("encrypted") == again,
        edited.text,
    )
    httpx.request(
        "DELETE",
        f"{ALICE.base_url}/api/v1/dms/messages/{message_id}",
        params={"auth_token": ALICE.auth_token},
        timeout=15.0,
    )
