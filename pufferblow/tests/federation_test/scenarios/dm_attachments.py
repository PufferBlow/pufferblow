"""DM with attachments, federated alice@A -> bob@B.

Alice uploads a picture first; a DM can only carry files its sender uploaded.
"""

from __future__ import annotations

import base64

import httpx
from common import Reporter
from topology import ALICE, BOB

# A 1x1 PNG, written out because these scenarios import nothing from the application.
_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC"
)


def run(reporter: Reporter) -> None:
    reporter.section("DM with attachments (alice@A -> bob@B)")

    upload = httpx.post(
        f"{ALICE.base_url}/api/v1/storage/upload",
        params={"auth_token": ALICE.auth_token},
        data={"directory": "attachments"},
        files={"file": ("federation-test.png", _PNG, "image/png")},
        timeout=15.0,
    )
    reporter.check("alice uploads a picture", upload.status_code == 201, upload.text)
    attachment_url = upload.json().get("url", "")

    resp = httpx.post(
        f"{ALICE.base_url}/api/v1/dms/send",
        json={
            "auth_token": ALICE.auth_token,
            "peer": BOB.handle,
            "message": "check out this attachment",
            "attachments": [{"url": attachment_url, "filename": "picture.png"}],
        },
        timeout=15.0,
    )
    reporter.check(
        "alice sends a DM with an attachment", resp.status_code == 201, resp.text
    )
    message_id = resp.json().get("result", {}).get("message_id", "")

    bob_messages = httpx.get(
        f"{BOB.base_url}/api/v1/dms/messages",
        params={"auth_token": BOB.auth_token, "peer": ALICE.handle},
        timeout=10.0,
    ).json()
    sent = next(
        (
            m
            for m in bob_messages.get("messages", [])
            if m.get("message") == "check out this attachment"
        ),
        None,
    )
    reporter.check(
        "bob received the attachment-bearing DM", sent is not None, str(bob_messages)
    )
    if sent is not None:
        urls = [
            a if isinstance(a, str) else a.get("url")
            for a in (sent.get("attachments") or [])
        ]
        reporter.check(
            "bob got the file's address on alice's server",
            f"{ALICE.base_url}{attachment_url}" in urls,
            str(urls),
        )

    httpx.request(
        "DELETE",
        f"{ALICE.base_url}/api/v1/dms/messages/{message_id}",
        params={"auth_token": ALICE.auth_token},
        timeout=15.0,
    )
