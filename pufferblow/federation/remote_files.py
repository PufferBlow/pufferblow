"""Files that live on other servers, fetched by this one for the people reading here.

A file attached by someone elsewhere stays on their server. If a reader's app loaded it from there, that server
would learn the reader's IP address. So the address is replaced, when the message arrives, by one on this
instance that fetches the file for them. The replacement is signed, which keeps this from being an open proxy.
"""

from __future__ import annotations

import hashlib
import hmac
import mimetypes
from urllib.parse import quote, unquote, urlsplit

from pufferblow.federation.activitypub.events import File
from pufferblow.federation.nodeinfo import public_stream
from pufferblow.storage.path_utils import is_sha256_hash

ROUTE = "/api/v1/remote-file"

#: Shown by the reader's app as they are. Anything else (HTML above all) is only offered as a download. SVG, which
#: can carry scripts, is shown because the route's Content-Security-Policy stops them from running.
INLINE_TYPES = frozenset(
    "image/png image/jpeg image/gif image/webp image/avif video/mp4 video/webm video/quicktime "
    "audio/mpeg audio/ogg audio/wav audio/mp4 audio/webm audio/flac image/svg+xml".split()
)


def _signature(url: str, secret: str) -> str:
    message = f"remote-file:{url}".encode()
    return hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()


def is_signed(url: str, signature: str, secret: str) -> bool:
    """Whether this instance made the address for ``url``."""
    return hmac.compare_digest(_signature(url, secret), signature)


def local_address(url: str, *, base_url: str, secret: str) -> str | None:
    """Where a reader here gets the file at ``url``, or ``None`` if it is not a web address."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return None

    # One of our own files coming back needs no fetching.
    own_prefix = f"{base_url.rstrip('/')}/storage/"
    if url.startswith(own_prefix) and is_sha256_hash(url[len(own_prefix) :]):
        return f"/storage/{url[len(own_prefix) :]}"
    return f"{ROUTE}?url={quote(url, safe='')}&sig={_signature(url, secret)}"


def local_attachment(file: File, *, base_url: str, secret: str) -> dict | None:
    """The attachment to keep for a file another server sent, or ``None`` if its address is not a web one."""
    url = local_address(file.url, base_url=base_url, secret=secret)
    if url is None:
        return None
    path = urlsplit(file.url).path
    name = file.name or unquote(path.rsplit("/", 1)[-1]) or "file"
    media_type = file.media_type or mimetypes.guess_type(name)[0]
    if file.sticker_of:
        return {
            "url": url,
            "filename": name,
            "type": "sticker",
            "media_type": media_type or "application/octet-stream",
            "display_name": name[:64],
            "server": file.sticker_of,
        }
    return {
        "url": url,
        "filename": name,
        "type": media_type or "application/octet-stream",
    }


def open_remote(url: str, *, range_header: str | None):
    """The file's server answering, told nothing about who is asking. Use as ``async with``."""
    headers = {"Accept-Encoding": "identity"}
    if range_header:
        headers["Range"] = range_header
    return public_stream(
        "GET",
        url,
        headers=headers,
        max_redirects=3,
        same_host_redirects=False,  # media is often served from another host; each hop is checked
        idle_timeout=30,  # no overall deadline, so that a long video can play
    )
