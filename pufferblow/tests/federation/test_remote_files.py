"""Files on other servers are fetched by this instance, so a reader's address never reaches them."""

from __future__ import annotations

from contextlib import asynccontextmanager
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from pufferblow.core.bootstrap import api_initializer
from pufferblow.federation import remote_files
from pufferblow.federation.activitypub.events import File

HERE = "https://here.example"
THERE = "https://there.example/media/cat.png"


def _kept(url: str, media_type: str = "", name: str | None = None) -> dict | None:
    return remote_files.local_attachment(
        File(url=url, media_type=media_type, name=name),
        base_url=HERE,
        secret=api_initializer.config.JWT_SECRET,
    )


@pytest.fixture
def their_server(monkeypatch):
    """What the other server answers, what it was asked, and whether the connection was closed."""
    asked = []
    answer = {
        "status": 200,
        "type": "image/png",
        "pieces": [b"pic", b"ture"],
        "headers": {},
        "closed": 0,
    }

    @asynccontextmanager
    async def public_stream(method, url, **options):
        asked.append((method, url, options))

        async def pieces():
            for piece in answer["pieces"]:
                yield piece

        try:
            yield httpx.Response(
                answer["status"],
                headers={"content-type": answer["type"], **answer["headers"]},
                content=pieces(),
            )
        finally:
            answer["closed"] += 1

    monkeypatch.setattr(remote_files, "public_stream", public_stream)
    return asked, answer


def test_a_remote_file_is_given_an_address_here(client):
    attachment = _kept(THERE, "image/png")

    assert attachment["url"].startswith("/api/v1/remote-file?url=https%3A%2F%2Fthere")
    assert (attachment["filename"], attachment["type"]) == ("cat.png", "image/png")


@pytest.mark.parametrize(
    "url", ["javascript:alert(1)", "/api/v1/users/list", "data:,x"]
)
def test_an_address_that_is_not_a_web_one_is_dropped(client, url):
    assert _kept(url) is None


def test_our_own_file_coming_back_is_not_fetched(client):
    own = _kept(f"{HERE}/storage/{'a' * 64}")

    assert own["url"] == f"/storage/{'a' * 64}"


def test_the_instance_fetches_it_and_passes_ranges_on(client, their_server):
    asked, answer = their_server
    answer.update(status=206, headers={"content-range": "bytes 0-6/7"})

    reply = client.get(_kept(THERE)["url"], headers={"Range": "bytes=0-6"})

    assert reply.status_code == 206, reply.text
    assert reply.content == b"picture"
    assert reply.headers["content-type"] == "image/png"
    assert reply.headers["content-range"] == "bytes 0-6/7"
    [(method, url, options)] = asked
    assert (method, url) == ("GET", THERE)
    # nothing about the reader
    assert options["headers"] == {"Accept-Encoding": "identity", "Range": "bytes=0-6"}
    assert answer["closed"] == 1


def test_a_web_page_is_only_downloaded(client, their_server):
    _, answer = their_server
    answer.update(type="text/html", pieces=[b"<script>alert(1)</script>"])

    reply = client.get(_kept(THERE)["url"])

    assert reply.headers["content-type"] == "application/octet-stream"
    assert reply.headers["content-disposition"] == "attachment"
    assert reply.headers["x-content-type-options"] == "nosniff"


def test_a_drawing_is_shown_but_cannot_run_scripts(client, their_server):
    _, answer = their_server
    answer.update(type="image/svg+xml", pieces=[b"<svg/>"])

    reply = client.get(_kept(THERE)["url"])

    assert reply.headers["content-type"].startswith("image/svg+xml")
    assert reply.headers["content-security-policy"].endswith("sandbox")


def test_a_file_declared_too_large_is_refused(client, their_server):
    _, answer = their_server
    answer["headers"] = {"content-length": str(10**12)}

    reply = client.get(_kept(THERE)["url"])

    assert reply.status_code == 502
    assert answer["closed"] == 1


def test_a_file_that_turns_out_too_large_is_cut_off(client, their_server, monkeypatch):
    _, answer = their_server
    monkeypatch.setattr(api_initializer.storage_manager, "MAX_VIDEO_SIZE_MB", 0)
    monkeypatch.setattr(api_initializer.storage_manager, "MAX_IMAGE_SIZE_MB", 0)

    with pytest.raises(Exception, match="larger than allowed"):
        client.get(_kept(THERE)["url"])
    assert answer["closed"] == 1


def test_only_addresses_the_instance_signed_are_fetched(client, their_server):
    asked, _ = their_server
    signed = parse_qs(urlsplit(_kept(THERE)["url"]).query)

    reply = client.get(
        remote_files.ROUTE,
        params={"url": "https://other.example/", "sig": signed["sig"][0]},
    )

    assert reply.status_code == 404
    assert asked == []


def test_a_private_address_is_never_fetched(client, monkeypatch):
    monkeypatch.delenv("PUFFERBLOW_ALLOW_PRIVATE_FEDERATION", raising=False)

    reply = client.get(_kept("https://127.0.0.1/secret.png")["url"])

    assert reply.status_code == 502
