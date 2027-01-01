"""A sticker of one server, sent in a channel of the other."""

from __future__ import annotations

import io
import uuid
from urllib.parse import urlsplit

import httpx
from common import INSTANCE_A, INSTANCE_B, Reporter
from PIL import Image
from topology import ADMIN_A, ADMIN_B, ALICE, BOB


def run(reporter: Reporter) -> None:
    reporter.section("Stickers — one of B's sent on A")
    host_a, host_b = urlsplit(INSTANCE_A).netloc, urlsplit(INSTANCE_B).netloc
    picture = io.BytesIO()
    Image.new("RGB", (48, 48), "teal").save(picture, format="PNG")
    made = httpx.post(
        f"{INSTANCE_B}/api/v1/stickers",
        params={"auth_token": ADMIN_B.auth_token},
        data={"display_name": "Big wave"},
        files={"file": ("wave.png", picture.getvalue(), "image/png")},
        timeout=10.0,
    )
    reporter.check("B has a sticker", made.status_code == 201, made.text)
    sticker_id = made.json()["sticker"]["sticker_id"]

    given = httpx.post(
        f"{INSTANCE_B}/api/v1/stickers/{sticker_id}/pass",
        params={"auth_token": BOB.auth_token},
        json={"server": host_a},
        timeout=10.0,
    )
    reporter.check("a member of B gets a pass", given.status_code == 200, given.text)

    channel = httpx.post(
        f"{INSTANCE_A}/api/v1/channels/create/",
        json={
            "auth_token": ADMIN_A.auth_token,
            "channel_name": f"stickers-{uuid.uuid4().hex[:6]}",
            "channel_type": "text",
        },
        timeout=10.0,
    ).json()["channel_data"]["channel_id"]
    sent = httpx.post(
        f"{INSTANCE_A}/api/v1/channels/{channel}/send_message",
        data={
            "auth_token": ALICE.auth_token,
            "outside_sticker_server": host_b,
            "outside_sticker_pass": given.json().get("pass", ""),
        },
        timeout=30.0,
    )
    reporter.check("A redeems it and sends", sent.status_code == 200, sent.text)
    if sent.status_code != 200:
        return
    [sticker] = sent.json()["message_data"]["attachments"]
    copy = httpx.get(f"{INSTANCE_A}{sticker['url']}", timeout=10.0)
    reporter.check(
        "A serves its own copy",
        sticker["server"] == host_b
        and copy.status_code == 200
        and copy.headers["content-type"].startswith("image/"),
        str(sticker),
    )
