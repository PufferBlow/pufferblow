"""Sending a sticker from one server in a channel or a direct message of another.

The person belongs to both, but the two servers do not talk about them. So the sticker's own server hands a member a
**pass**: a short signed note naming one sticker and the one server it is for. The member gives the pass to the server
they are writing on, which redeems it with the sticker's server and keeps its own copy of the picture. The message
then does not depend on the other server, whose sticker may be deleted later, and readers never contact it.

A pass says nothing about who asked for it.

In a direct message to someone on a third server, that server's rules count as well. It is asked which servers'
stickers it takes, without saying for whom, and checks again when the message arrives.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import time
from collections.abc import Iterable
from typing import Any
from urllib.parse import quote, urljoin

from fastapi import HTTPException, UploadFile
from fastapi.concurrency import run_in_threadpool
from loguru import logger

from pufferblow.core.errors import ApiError, ErrorCode
from pufferblow.federation.nodeinfo import (
    fetch_public_json,
    private_federation_allowed,
    public_request,
)
from pufferblow.federation.peers import PeerError, host_of, normalize_host
from pufferblow.services.stickers.stickers_manager import (
    ALLOWED_STICKER_MIME_TYPES,
    MAX_STICKER_BYTES,
)

PASS_TTL_SECONDS = 120
PASS_ROUTE = "/api/v1/stickers/passes"
TAKEN_ROUTE = "/ap/stickers"
#: Lets a role send stickers from other servers. Everyone has it until an owner says otherwise.
PRIVILEGE = "use_outside_stickers"
#: How many servers one question about them may name.
MAX_SERVERS = 50

_REFUSALS = {
    "role": "Your role can't send stickers from other servers here.",
    "channel": "This channel only takes this server's own stickers.",
    "server": "This server doesn't take stickers from that server.",
    "recipient": "Their server doesn't take stickers from that server.",
}


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _signature(body: str, secret: str) -> str:
    message = f"sticker-pass:{body}".encode()
    return _b64(hmac.new(secret.encode(), message, hashlib.sha256).digest())


def make_pass(
    sticker_id: str, for_server: str, secret: str, now: float | None = None
) -> str:
    expires = int(now if now is not None else time.time()) + PASS_TTL_SECONDS
    claims = {"sticker": sticker_id, "for": for_server, "exp": expires}
    body = _b64(json.dumps(claims, separators=(",", ":")).encode())
    return f"{body}.{_signature(body, secret)}"


def read_pass(
    token: str, for_server: str, secret: str, now: float | None = None
) -> str | None:
    """The sticker a pass is for, or None if it is not ours, has run out, or was made for another server."""
    body, _, signature = token.partition(".")
    try:
        if not hmac.compare_digest(
            signature.encode(), _signature(body, secret).encode()
        ):
            return None
        claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    except ValueError:
        return None
    if claims["for"] != for_server or claims["exp"] < (
        now if now is not None else time.time()
    ):
        return None
    return claims["sticker"]


def refused(reason: str) -> ApiError:
    return ApiError(
        ErrorCode.STICKERS_OUTSIDE_REFUSED,
        user_message=_REFUSALS[reason],
        details={"reason": reason},
    )


def rule_against(principal, channel) -> str | None:
    """Which of this server's own rules stops this person using another server's sticker in this channel, if one does."""
    if not principal.has(PRIVILEGE):
        return "role"
    if not getattr(channel, "outside_stickers", True):
        return "channel"
    return None


def is_outside_sticker(attachment: Any) -> bool:
    return (
        isinstance(attachment, dict)
        and attachment.get("type") == "sticker"
        and bool(attachment.get("server"))
    )


def hosts_in(listed: str) -> list[str]:
    """The servers of a comma-separated list, as written."""
    return [name.strip() for name in listed.split(",") if name.strip()][:MAX_SERVERS]


def server_host(value: str) -> str:
    try:
        return normalize_host(value)
    except PeerError as exc:
        raise ApiError(
            ErrorCode.VALIDATION_FIELD_RANGE,
            user_message="That isn't a server address.",
            details={"field": "server"},
        ) from exc


def _scheme_of(host: str) -> str:
    lab = private_federation_allowed() and host.split(":")[0] in {
        "localhost",
        "127.0.0.1",
    }
    return "http" if lab else "https"


class OutsideStickers:
    def __init__(self, activitypub_manager, storage_manager, config) -> None:
        self._activitypub = activitypub_manager
        self._storage = storage_manager
        self._secret = config.JWT_SECRET

    def _our_host(self) -> str:
        return host_of(self._activitypub.canonical_base_url())

    # ── on the sticker's server ────────────────────────────────

    def issue(self, sticker: dict | None, for_server: str) -> str:
        """A pass for one of our stickers. Whoever asks must already be known to be a member."""
        if (
            sticker is None
            or not sticker["is_active"]
            or sticker.get("kind") == "emoji"
        ):
            raise ApiError(ErrorCode.STICKERS_NOT_AVAILABLE)
        host = server_host(for_server)
        if not self._activitypub.peer_policy.may_exchange(host):
            raise refused("server")
        return make_pass(sticker["sticker_id"], host, self._secret)

    def read(self, token: str, for_server: str) -> str | None:
        return read_pass(token, for_server.strip().lower(), self._secret)

    def describe(self, sticker: dict) -> dict:
        """What the other server needs in order to copy a sticker of ours."""
        return {
            "display_name": sticker["display_name"],
            "alias": sticker["alias"],
            "url": urljoin(
                self._activitypub.canonical_base_url(), sticker["sticker_url"]
            ),
        }

    # ── on the server it is sent on ────────────────────────────

    def reason_against(self, principal, channel, host: str) -> str | None:
        """Why stickers from ``host`` cannot be sent in this channel, or None if they can."""
        return rule_against(principal, channel) or (
            None
            if self._activitypub.peer_policy.may_exchange(host, media=True)
            else "server"
        )

    def taken(self, hosts: Iterable[str]) -> dict[str, bool]:
        """For another server: whose stickers we show when its people send them to ours."""
        return {
            host: self._activitypub.peer_policy.may_exchange(
                server_host(host), media=True
            )
            for host in hosts
        }

    async def reasons_in_dm(
        self, principal, peer: str, hosts: Iterable[str]
    ) -> dict[str, str | None]:
        """Why stickers from each of ``hosts`` cannot be sent to ``peer``, or None for those that can.

        Our own stickers can be asked about too: the other person's server may not take files from this one.
        """
        policy = self._activitypub.peer_policy
        reasons: dict[str, str | None] = {}
        for name in hosts:
            host = server_host(name)
            reasons[host] = None
            if not policy.is_local(host):
                if not principal.has(PRIVILEGE):
                    reasons[host] = "role"
                elif not policy.may_exchange(host, media=True):
                    reasons[host] = "server"

        person = await self._activitypub.dm_peer(str(principal.id), peer)
        open_hosts = [host for host, reason in reasons.items() if reason is None]
        if person.is_local or not open_hosts:
            return reasons
        taken = await self._ask_what_is_taken(host_of(person.actor_uri), open_hosts)
        for host in open_hosts:
            if taken.get(host) is False:
                reasons[host] = "recipient"
        return reasons

    async def require_in_dm(
        self, principal, peer: str, attachments: Iterable[Any] = (), outside: str = ""
    ) -> None:
        """Raise unless every sticker in ``attachments``, and one from ``outside``, may be sent to ``peer``."""
        hosts = {
            server_host(item.get("server") or self._our_host())
            for item in attachments
            if isinstance(item, dict) and item.get("type") == "sticker"
        }
        if outside:
            hosts.add(server_host(outside))
        if not hosts:
            return
        for reason in (await self.reasons_in_dm(principal, peer, hosts)).values():
            if reason:
                raise refused(reason)

    async def _ask_what_is_taken(self, host: str, hosts: list[str]) -> dict:
        """Ask the other person's server. One that can't say (older, other software, down) is taken to have no objection:
        it still decides for itself when the message arrives."""
        address = (
            f"{_scheme_of(host)}://{host}{TAKEN_ROUTE}"
            f"?servers={quote(','.join(hosts), safe='')}"
        )
        try:
            answer = await fetch_public_json(
                address, timeout=5, signer=self._activitypub.fetch_signer()
            )
            servers = answer["servers"]
            return servers if isinstance(servers, dict) else {}
        except Exception as exc:
            logger.debug(
                "{host} does not say which stickers it takes: {error!r}",
                host=host,
                error=exc,
            )
            return {}

    async def redeem(self, user_id: str, server: str, token: str) -> dict:
        """Copy the sticker a pass is for and return it as a message attachment. The rules are checked before this."""
        host = server_host(server)
        if self._activitypub.peer_policy.is_local(host):
            raise ApiError(ErrorCode.STICKERS_NOT_AVAILABLE)
        if self._storage is None:
            raise HTTPException(
                status_code=503, detail="File uploads are disabled on this server."
            )
        name, alias, content = await self._fetch(host, token)
        # The admin sees where stickers come from, as with anything else that arrives from another server.
        await run_in_threadpool(self._activitypub.peer_policy.decide_outbound, host)

        extension = self._extension_of(content)
        url, _duplicate, _name, _mime, size = await self._storage.upload_file(
            file=UploadFile(
                file=io.BytesIO(content), filename=f"{alias or 'sticker'}.{extension}"
            ),
            user_id=user_id,
            reference_type="message_attachment",
            force_category="stickers",
        )
        return {
            "url": url,
            "filename": f"{alias or 'sticker'}.{extension}",
            "type": "sticker",
            "size": size,
            "display_name": name,
            "alias": alias,
            "server": host,
        }

    async def _fetch(self, host: str, token: str) -> tuple[str, str | None, bytes]:
        address = (
            f"{_scheme_of(host)}://{host}{PASS_ROUTE}/{quote(token, safe='')}"
            f"?server={quote(self._our_host(), safe='')}"
        )
        try:
            _, body = await public_request("GET", address)
            sticker = json.loads(body)["sticker"]
            name = str(sticker["display_name"]).strip()[:64] or "Sticker"
            alias = sticker.get("alias")
            # Their files may be served from somewhere else (S3, a CDN); every address is checked before it is asked.
            _, content = await public_request(
                "GET",
                sticker["url"],
                max_redirects=3,
                same_host_redirects=False,
                max_bytes=MAX_STICKER_BYTES,
            )
        except (
            Exception
        ) as exc:  # whatever is wrong with their server is one answer here
            logger.info(
                "Could not get a sticker from {host}: {error!r}", host=host, error=exc
            )
            raise ApiError(ErrorCode.STICKERS_OUTSIDE_UNREACHABLE) from exc
        usable = isinstance(alias, str) and alias.replace("_", "").isalnum()
        return name, alias[:32] if usable else None, content

    def _extension_of(self, content: bytes) -> str:
        """From the picture itself: what the other server calls it proves nothing. Must be a type this server takes."""
        mime = self._storage.mime_detector.from_buffer(content)
        if mime not in ALLOWED_STICKER_MIME_TYPES:
            raise ApiError(ErrorCode.STICKERS_UNSUPPORTED_TYPE)
        kind = mime.removeprefix("image/")
        self._storage.update_server_limits()
        for extension in ("jpg", "jpeg") if kind == "jpeg" else (kind,):
            if extension in self._storage.STICKER_EXTENSIONS:
                return extension
        raise ApiError(
            ErrorCode.STICKERS_UNSUPPORTED_TYPE,
            user_message=f"This server doesn't take {kind.upper()} stickers.",
            details={"detected_type": mime},
        )
