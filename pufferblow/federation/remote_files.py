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
from pufferblow.federation.nodeinfo import public_request
from pufferblow.storage.path_utils import is_sha256_hash

ROUTE = "/api/v1/remote-file"

#: Shown by the reader's app as they are. Anything else (SVG and HTML above all, which can carry scripts that
#: would run as this instance) is only offered as a download.
INLINE_TYPES = frozenset(
    "image/png image/jpeg image/gif image/webp image/avif video/mp4 video/webm video/quicktime "
    "audio/mpeg audio/ogg audio/wav audio/mp4 audio/webm audio/flac".split()
)


def _signature(url: str, secret: str) -> str:
    message = f"remote-file:{url}".encode()
    return hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()


def is_signed(url: str, signature: str, secret: str) -> bool:
    """Whether this instance made the address for ``url``."""
    return hmac.compare_digest(_signature(url, secret), signature)


def local_attachment(file: File, *, base_url: str, secret: str) -> dict | None:
    """The attachment to keep for a file another server sent, or ``None`` if its address is not a web one."""
    parts = urlsplit(file.url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return None

    # One of our own files coming back needs no fetching.
    own_prefix = f"{base_url.rstrip('/')}/storage/"
    if file.url.startswith(own_prefix) and is_sha256_hash(file.url[len(own_prefix) :]):
        url = f"/storage/{file.url[len(own_prefix) :]}"
    else:
        url = (
            f"{ROUTE}?url={quote(file.url, safe='')}&sig={_signature(file.url, secret)}"
        )

    name = file.name or unquote(parts.path.rsplit("/", 1)[-1]) or "file"
    media_type = file.media_type or mimetypes.guess_type(name)[0]
    return {
        "url": url,
        "filename": name,
        "type": media_type or "application/octet-stream",
    }


async def fetch(url: str, *, range_header: str | None, max_bytes: int):
    """``(response, content)`` from the file's server, told nothing about who is asking."""
    return await public_request(
        "GET",
        url,
        headers={"Range": range_header} if range_header else {},
        max_redirects=3,
        same_host_redirects=False,  # media is often served from another host; each hop is checked
        max_bytes=max_bytes,
        timeout=60,
    )
