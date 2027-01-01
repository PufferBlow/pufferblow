"""Other servers' actors: finding them, fetching them, checking their signatures."""

from __future__ import annotations

import datetime
import hashlib
import secrets
import uuid
from urllib.parse import quote

from fastapi.concurrency import run_in_threadpool
from loguru import logger

from pufferblow.federation.activitypub.conversations import CANNOT_WRITE
from pufferblow.federation.activitypub.http_signatures import (
    key_id_for_actor,
    sign_get,
)
from pufferblow.federation.activitypub.peer import ActivityPubPeer
from pufferblow.federation.nodeinfo import (
    fetch_public_json,
    private_federation_allowed,
)
from pufferblow.federation.peers import host_of


class RemoteActorMixin:
    """Part of ``ActivityPubManager``."""

    def fetch_signer(self):
        """Signs a fetch as the server. None, leaving it unsigned, if the server's actor cannot be had."""
        try:
            actor = self.instance_actor()
        except Exception as exc:
            logger.warning("Fetching unsigned, no server actor: {error}", error=exc)
            return None
        return lambda url: sign_get(
            url=url,
            private_key_pem=actor.private_key_pem,
            key_id=key_id_for_actor(actor.actor_uri),
        )

    async def _http_get_json(
        self, url: str, timeout: float = 10.0, *, same_host_redirects: bool = True
    ) -> dict:
        """GET a remote ActivityPub document through the guarded client."""
        document = await fetch_public_json(
            url,
            accept='application/activity+json, application/ld+json; profile="https://www.w3.org/ns/activitystreams", application/json',
            timeout=timeout,
            max_redirects=3,
            same_host_redirects=same_host_redirects,
            signer=self.fetch_signer(),
        )
        if not isinstance(document, dict):
            raise ValueError("Remote document is not an object")
        return document

    @staticmethod
    def _parse_handle(handle: str) -> tuple[str, str]:
        """
        Parse handle formats:
        - user@domain
        - @user@domain
        - acct:user@domain
        """
        normalized = handle.strip()
        if normalized.startswith("acct:"):
            normalized = normalized[5:]
        if normalized.startswith("@"):
            normalized = normalized[1:]

        if "@" not in normalized:
            raise ValueError("Remote handle must be in format user@domain")

        username, domain = normalized.split("@", 1)
        username = username.strip()
        domain = domain.strip().lower()
        if not username or not domain:
            raise ValueError("Invalid remote handle")
        return username, domain

    async def resolve_actor_uri_from_handle(self, handle: str) -> str:
        """
        Resolve actor URI from a WebFinger handle.
        """
        username, domain = self._parse_handle(handle)
        resource = quote(f"acct:{username}@{domain}", safe="")
        candidates = [f"https://{domain}/.well-known/webfinger?resource={resource}"]
        if private_federation_allowed():  # a lab: instances may speak plain http
            candidates.append(
                f"http://{domain}/.well-known/webfinger?resource={resource}"
            )

        last_error: Exception | None = None
        for candidate in candidates:
            try:
                # A domain may delegate WebFinger to another host.
                wf = await self._http_get_json(candidate, same_host_redirects=False)
                for link in wf.get("links", []):
                    if link.get("rel") == "self" and "href" in link:
                        return str(link["href"])
            except Exception as exc:
                last_error = exc

        raise ValueError(
            f"Failed to resolve remote actor from handle '{handle}': {last_error}"
        )

    async def fetch_remote_actor(self, actor_uri: str) -> object:
        """
        Fetch and cache a remote actor.

        The address may come from a stranger, so it goes through the guarded client; a redirect to another host is
        refused, or an open redirect there would let someone else answer with their own key.
        """
        existing = await run_in_threadpool(
            self.database_handler.get_activitypub_actor_by_uri, actor_uri=actor_uri
        )
        # Our own people are never fetched: the answer would be stored over their record as a remote actor.
        if existing is not None and existing.is_local:
            return existing
        if self._is_local_host(host_of(actor_uri)):
            raise ValueError("That actor belongs to this instance")

        now = datetime.datetime.now(datetime.UTC)
        if existing is not None and existing.fetched_at is not None:
            fetched = existing.fetched_at
            if fetched.tzinfo is None:  # a time without a zone is UTC
                fetched = fetched.replace(tzinfo=datetime.UTC)
            age = now - fetched
            if age.total_seconds() < 3600:
                return existing

        actor_doc = await self._http_get_json(actor_uri)
        if host_of(str(actor_doc.get("id") or actor_uri)) != host_of(actor_uri):
            raise ValueError("Remote actor document belongs to another host")
        inbox_uri = actor_doc.get("inbox")
        outbox_uri = actor_doc.get("outbox")
        preferred_username = (
            actor_doc.get("preferredUsername") or actor_uri.rsplit("/", 1)[-1]
        )
        public_key = actor_doc.get("publicKey", {}) or {}
        public_key_pem = public_key.get("publicKeyPem", "")
        endpoints = actor_doc.get("endpoints", {}) or {}
        shared_inbox_uri = endpoints.get("sharedInbox")

        if not inbox_uri or not outbox_uri or not public_key_pem:
            raise ValueError("Remote actor document missing required fields")

        actor = await run_in_threadpool(
            self.database_handler.upsert_activitypub_actor,
            actor_uri=actor_uri,
            preferred_username=preferred_username,
            inbox_uri=inbox_uri,
            outbox_uri=outbox_uri,
            shared_inbox_uri=shared_inbox_uri,
            public_key_pem=public_key_pem,
            is_local=False,
        )
        if actor.user_id:
            await run_in_threadpool(self.copy_profile, str(actor.user_id), actor_doc)
        else:
            actor.document = actor_doc  # for the account that may be made for them next
        return actor

    def _remote_shadow_username(self, preferred_username: str, actor_uri: str) -> str:
        base = preferred_username.lower().replace(" ", "_")
        digest = hashlib.sha1(actor_uri.encode("utf-8")).hexdigest()[:10]
        candidate = f"fedi_{base}_{digest}"[:64]
        if not self.user_manager.check_username(candidate):
            return candidate
        return f"fedi_{digest}_{secrets.token_hex(3)}"[:64]

    def _ensure_remote_shadow_user(self, remote_actor: object) -> str:
        """
        Ensure remote ActivityPub actor has a local read-only shadow user for message history.
        """
        if remote_actor.user_id:
            return str(remote_actor.user_id)

        generated_password = secrets.token_urlsafe(32)
        username = self._remote_shadow_username(
            preferred_username=remote_actor.preferred_username,
            actor_uri=remote_actor.actor_uri,
        )
        # ``remote``: known here (a DM, a friend request), but not a member until they join through the join policy.
        user = self.user_manager.sign_up(
            username=username, password=generated_password, membership_status="remote"
        )
        remote_domain = (
            remote_actor.actor_uri.split("/")[2]
            if "://" in remote_actor.actor_uri
            else ""
        )
        self.database_handler.update_user_origin_server(
            user_id=str(user.user_id), origin_server=remote_domain or "remote"
        )
        updated_actor = self.database_handler.upsert_activitypub_actor(
            actor_uri=remote_actor.actor_uri,
            preferred_username=remote_actor.preferred_username,
            inbox_uri=remote_actor.inbox_uri,
            outbox_uri=remote_actor.outbox_uri,
            shared_inbox_uri=remote_actor.shared_inbox_uri,
            public_key_pem=remote_actor.public_key_pem,
            is_local=False,
            user_id=str(user.user_id),
        )
        if document := getattr(remote_actor, "document", None):
            self.copy_profile(str(updated_actor.user_id), document)
        return str(updated_actor.user_id)

    async def resolve_user_id_for_handle(
        self,
        *,
        username: str,
        origin_server: str | None,
        base_url: str,
    ) -> str | None:
        """Resolve `(username, origin_server)` to a local-DB `user_id`.

        Used by the friend-request flow when the user adds a friend
        by handle (e.g. typing `alice` + "This instance" in the
        Add Friend modal, or `alice` + `mastodon.example` for a
        federated friend).

        Behaviour:
          * Local (`origin_server` is empty / None / matches THIS
            instance's host) → straight `users.username` lookup. The
            global UNIQUE constraint on `username` guarantees at
            most one hit.
          * Remote → WebFinger → `fetch_remote_actor` →
            `_ensure_remote_shadow_user`, returning the shadow row's
            `user_id` so the friend-graph row can reference it the
            same way it would a local one. This is the only path
            that triggers shadow creation outside of an inbound
            Create(Note); we want it here because adding a friend
            shouldn't require the remote user to message you first.

        Returns `None` when the local lookup misses or when the
        WebFinger lookup fails — the route layer translates that
        into a 404 for the client.
        """
        normalized_username = (username or "").strip()
        if not normalized_username:
            return None

        if self._is_local_origin(origin_server):
            user = self.database_handler.get_user(username=normalized_username)
            return str(user.user_id) if user is not None else None

        # Remote — let WebFinger resolve actor URI, fetch it, and
        # create / reuse the shadow user row.
        handle = f"{normalized_username}@{(origin_server or '').strip()}"
        try:
            actor_uri = await self.resolve_actor_uri_from_handle(handle)
            remote_actor = await self.fetch_remote_actor(actor_uri=actor_uri)
        except Exception as exc:
            logger.warning(
                "Friend handle resolution failed: handle={h} err={e}",
                h=handle,
                e=str(exc),
            )
            return None
        return self._ensure_remote_shadow_user(remote_actor=remote_actor)

    async def _resolve_peer(self, peer: str, base_url: str) -> ActivityPubPeer:
        """
        Resolve a peer as local user, remote handle, or actor URI.
        """
        normalized_peer = peer.strip()

        # A person known here, by user id or username. One from another server is reached there.
        user = None
        try:
            uuid.UUID(normalized_peer)
            user = self.database_handler.get_user(user_id=normalized_peer)
        except ValueError:
            pass
        if user is None:
            user = self.database_handler.get_user(username=normalized_peer)
        if user is not None:
            actor = self.database_handler.get_dm_actor(str(user.user_id))
            if actor is None or actor.is_local:
                actor = self.ensure_local_actor(
                    user_id=str(user.user_id), base_url=base_url
                )
            return ActivityPubPeer(
                actor_uri=actor.actor_uri,
                preferred_username=actor.preferred_username,
                is_local=actor.is_local,
                user_id=str(user.user_id),
                inbox_uri=actor.inbox_uri,
                outbox_uri=actor.outbox_uri,
                shared_inbox_uri=actor.shared_inbox_uri,
            )

        is_uri = normalized_peer.startswith(("http://", "https://"))

        # One of ours, by handle or actor address: never looked up over the network
        if is_uri and self._is_local_host(host_of(normalized_peer)):
            row = self.database_handler.get_activitypub_actor_by_uri(normalized_peer)
            if row is None or not row.user_id:
                raise ValueError("No such user on this server")
            return await self._resolve_peer(str(row.user_id), base_url)
        if not is_uri and "@" in normalized_peer:
            username, domain = self._parse_handle(normalized_peer)
            if self._is_local_host(domain):
                if self.database_handler.get_user(username=username) is None:
                    raise ValueError("No such user on this server")
                return await self._resolve_peer(username, base_url)

        # Actor URI
        if is_uri:
            remote_actor = await self.fetch_remote_actor(actor_uri=normalized_peer)
            return ActivityPubPeer(
                actor_uri=remote_actor.actor_uri,
                preferred_username=remote_actor.preferred_username,
                is_local=False,
                user_id=str(remote_actor.user_id) if remote_actor.user_id else None,
                inbox_uri=remote_actor.inbox_uri,
                outbox_uri=remote_actor.outbox_uri,
                shared_inbox_uri=remote_actor.shared_inbox_uri,
            )

        # Handle user@domain
        actor_uri = await self.resolve_actor_uri_from_handle(normalized_peer)
        remote_actor = await self.fetch_remote_actor(actor_uri=actor_uri)
        return ActivityPubPeer(
            actor_uri=remote_actor.actor_uri,
            preferred_username=remote_actor.preferred_username,
            is_local=False,
            user_id=str(remote_actor.user_id) if remote_actor.user_id else None,
            inbox_uri=remote_actor.inbox_uri,
            outbox_uri=remote_actor.outbox_uri,
            shared_inbox_uri=remote_actor.shared_inbox_uri,
        )

    async def dm_peer(self, user_id: str, peer: str) -> ActivityPubPeer:
        """The person ``user_id`` would write to as ``peer``. Raises ``PermissionError`` if a block is between them."""
        found = await self._resolve_peer(peer=peer, base_url=self.canonical_base_url())
        if self._is_blocked_between(user_id, found.user_id):
            raise PermissionError(CANNOT_WRITE)
        return found

    async def verify_fetch_signature(
        self, *, path: str, headers, readers: set[str]
    ) -> None:
        """Whether a ``GET`` is signed by one of ``readers``, or raise ``ValueError``.

        Always required, whatever ``require_http_signatures`` says: what is asked for is private. The signer is
        checked against the readers before their key is looked up, so a stranger cannot make us fetch anything.
        """
        from pufferblow.federation.activitypub.http_signatures import signer_of

        signer = signer_of(headers.get("signature", ""))
        if signer not in readers:
            raise ValueError("not signed by someone it was sent to")
        if not self.peer_policy.decide_inbound(host_of(signer)).allowed:
            raise ValueError("that server is refused")
        await self._verify_get_signature(signer, path, headers)

    async def verify_peer_signature(self, *, path: str, headers) -> None:
        """Whether a ``GET`` is signed by an instance this one federates with, or raise ``ValueError``.

        Unlike an ordinary fetch this never takes on a new peer: asking does not make anyone one.
        """
        from pufferblow.federation.activitypub.http_signatures import signer_of

        signer = signer_of(headers.get("signature", ""))
        peer = self.database_handler.get_peer(host_of(signer))
        if peer is None or peer["status"] not in ("federating", "limited"):
            raise ValueError("not an instance this one federates with")
        if self.peer_policy.mode() == "closed":
            raise ValueError("federation is closed")
        await self._verify_get_signature(signer, path, headers)

    async def _verify_get_signature(self, signer: str, path: str, headers) -> None:
        from pufferblow.federation.activitypub.http_signatures import (
            SignatureVerificationError,
            verify_request,
        )

        try:
            actor = await self.fetch_remote_actor(actor_uri=signer)
            verify_request(
                method="get",
                path=path,
                headers=headers,
                body=b"",
                public_key_pem=actor.public_key_pem,
                required=("(request-target)", "host", "date"),
            )
        except SignatureVerificationError as exc:
            raise ValueError(str(exc)) from exc
        except Exception as exc:
            raise ValueError(f"could not resolve signer actor: {exc}") from exc

    async def verify_inbox_signature(
        self,
        *,
        method: str,
        path: str,
        headers,
        raw_body: bytes,
        claimed_actor_uri: str,
        self_delete: bool = False,
    ) -> None:
        """Verify an inbound activity's HTTP Signature, or raise `ValueError`.

        No-ops when `[activitypub] require_http_signatures` is turned off
        (the operator escape hatch for a misbehaving peer). Resolves the
        signer's public key via the existing `fetch_remote_actor` cache —
        the same lookup `_handle_follow`/`_handle_create` already do, so
        this adds no new network call on top of what inbound handling
        already does for a previously-unseen actor.

        Deliberately does not disclose *which* check failed — never to the
        remote caller, and the exception message here is for logs only.
        """
        from pufferblow.federation.activitypub.http_signatures import (
            SignatureVerificationError,
            verify_request,
        )

        config = getattr(self.database_handler, "config", None)
        if config is not None and not getattr(
            config, "ACTIVITYPUB_REQUIRE_HTTP_SIGNATURES", True
        ):
            return

        try:
            remote_actor = await self.fetch_remote_actor(actor_uri=claimed_actor_uri)
        except Exception as exc:
            # A deleted account can no longer be fetched: its goodbye is checked against the key we kept.
            remote_actor = (
                self.database_handler.get_activitypub_actor_by_uri(claimed_actor_uri)
                if self_delete
                else None
            )
            if remote_actor is None or remote_actor.is_local:
                raise ValueError(f"could not resolve signer actor: {exc}") from exc

        try:
            verify_request(
                method=method,
                path=path,
                headers=headers,
                body=raw_body,
                public_key_pem=remote_actor.public_key_pem,
            )
        except SignatureVerificationError as exc:
            raise ValueError(str(exc)) from exc
