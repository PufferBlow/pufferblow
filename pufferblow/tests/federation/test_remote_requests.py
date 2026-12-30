"""Requests to addresses somebody else chose, and what a signature has to cover."""

from __future__ import annotations

import asyncio
import base64

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from pufferblow.federation import nodeinfo
from pufferblow.federation.activitypub.activitypub_manager import ActivityPubManager
from pufferblow.federation.activitypub.delivery import post_activity
from pufferblow.federation.activitypub.http_signatures import (
    SignatureVerificationError,
    sign_request,
    verify_request,
)

PUBLIC = "93.184.216.34"


@pytest.fixture
def wire(monkeypatch):
    """Record what would be sent; ``wire.answer`` decides the reply. Names resolve to ``wire.addresses``."""
    monkeypatch.delenv("PUFFERBLOW_ALLOW_PRIVATE_FEDERATION", raising=False)

    class Wire:
        sent: list = []
        addresses = {
            "a.example": PUBLIC,
            "b.example": PUBLIC,
            "inside.example": "10.0.0.5",
        }
        answer = staticmethod(lambda request: httpx.Response(200, json={}))

    def handler(request: httpx.Request) -> httpx.Response:
        Wire.sent.append((request.method, request.headers["host"], request.url.path))
        return Wire.answer(request)

    real = httpx.AsyncClient
    monkeypatch.setattr(
        nodeinfo.httpx,
        "AsyncClient",
        lambda **kw: real(transport=httpx.MockTransport(handler), **kw),
    )
    monkeypatch.setattr(
        nodeinfo,
        "public_addresses",
        _checking_resolver(nodeinfo.public_addresses, Wire.addresses),
    )
    Wire.sent = []
    return Wire


def _checking_resolver(real, table):
    def check(host, port, _resolve, allow_private):
        return real(
            host, port, lambda h, p: [(2, 1, 6, "", (table[h], p))], allow_private
        )

    return check


def manager() -> ActivityPubManager:
    return ActivityPubManager(None, None, None, None)


@pytest.mark.parametrize(
    "url", ["https://inside.example/actor", "http://a.example/actor"]
)
def test_private_and_plain_addresses_are_never_contacted(wire, url):
    with pytest.raises(nodeinfo.UnsafeHost):
        asyncio.run(manager()._http_get_json(url))
    with pytest.raises(nodeinfo.UnsafeHost):
        asyncio.run(post_activity(url, {}))
    assert wire.sent == []


def redirect_to(location):
    def answer(request):
        if request.url.path == "/start":
            return httpx.Response(302, headers={"Location": location})
        return httpx.Response(200, json={"arrived": True})

    return staticmethod(answer)


def test_a_redirect_on_the_same_host_is_followed(wire):
    wire.answer = redirect_to("/end")

    assert asyncio.run(manager()._http_get_json("https://a.example/start")) == {
        "arrived": True
    }


@pytest.mark.parametrize(
    "location, same_host_only",
    [
        ("https://b.example/end", True),
        ("https://inside.example/end", False),
        ("http://a.example/end", False),
    ],
)
def test_a_redirect_cannot_lead_somewhere_it_should_not(wire, location, same_host_only):
    wire.answer = redirect_to(location)

    with pytest.raises(nodeinfo.UnsafeHost):
        asyncio.run(
            manager()._http_get_json(
                "https://a.example/start", same_host_redirects=same_host_only
            )
        )
    assert [path for _, _, path in wire.sent] == ["/start"]


def test_a_delivery_does_not_follow_redirects(wire, monkeypatch):
    async def no_wait(_):
        return None

    monkeypatch.setattr(asyncio, "sleep", no_wait)
    wire.answer = staticmethod(
        lambda request: httpx.Response(307, headers={"Location": "/elsewhere"})
    )

    with pytest.raises(httpx.HTTPStatusError):
        asyncio.run(post_activity("https://a.example/inbox", {}))
    assert {path for _, _, path in wire.sent} == {"/inbox"}


def test_an_oversized_document_is_refused(wire):
    wire.answer = staticmethod(
        lambda request: httpx.Response(200, content=b" " * (nodeinfo.MAX_BYTES + 1))
    )

    with pytest.raises(ValueError, match="too large"):
        asyncio.run(manager()._http_get_json("https://a.example/actor"))


# ── signatures ────────────────────────────────────────────────────


@pytest.fixture(scope="module")
def keys():
    return ActivityPubManager._generate_keypair()


def signed(private_key: str, covering: list[str], **extra) -> dict:
    """Headers for ``POST /inbox`` signed over exactly ``covering``."""
    headers = sign_request(
        method="POST",
        url="https://a.example/inbox",
        body=b"{}",
        private_key_pem=private_key,
        key_id="k",
    )
    headers.update(extra)
    values = {name.lower(): value for name, value in headers.items()}
    values["(request-target)"] = "post /inbox"
    text = "\n".join(f"{name}: {values[name]}" for name in covering)
    key = serialization.load_pem_private_key(private_key.encode(), password=None)
    signature = base64.b64encode(
        key.sign(text.encode(), padding.PKCS1v15(), hashes.SHA256())
    ).decode()
    headers["Signature"] = (
        f'keyId="k",algorithm="rsa-sha256",headers="{" ".join(covering)}",signature="{signature}"'
    )
    return headers


def check(headers: dict, public_key: str) -> None:
    verify_request(
        method="POST",
        path="/inbox",
        headers=headers,
        body=b"{}",
        public_key_pem=public_key,
    )


@pytest.mark.parametrize("missing", ["(request-target)", "host", "date", "digest"])
def test_a_signature_must_cover_every_required_header(keys, missing):
    public, private = keys
    covering = [
        name
        for name in ("(request-target)", "host", "date", "digest")
        if name != missing
    ]

    with pytest.raises(SignatureVerificationError, match="does not cover"):
        check(signed(private, covering), public)


def test_a_peer_may_sign_more_than_is_required(keys):
    public, private = keys
    covering = ["(request-target)", "host", "date", "digest", "content-type"]

    check(
        signed(private, covering, **{"Content-Type": "application/activity+json"}),
        public,
    )
