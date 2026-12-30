"""Which addresses are this server's, and what its identities are built on."""

from __future__ import annotations

# Avoid circular import — PingManager is resolved at runtime via TYPE_CHECKING
from typing import TYPE_CHECKING

from pufferblow.federation.peers import host_of

if TYPE_CHECKING:
    pass


class AddressMixin:
    """Part of ``ActivityPubManager``."""

    def _is_local_host(self, host: str) -> bool:
        """Whether ``host`` is this instance itself (which is never policed)."""
        try:
            return self._is_local_origin(host)
        except Exception:
            return False

    def _is_own_host(self, host: str) -> bool:
        """Whether ``host`` is any address this instance knows itself by."""
        if self._is_local_host(host):
            return True
        try:
            return host == host_of(self.canonical_base_url())
        except Exception:
            return False

    def _is_local_origin(self, origin_server: str | None) -> bool:
        """True iff `origin_server` is empty / None / equals this host.

        The empty / None case is the natural shape when the client
        ticks "This instance" in the Add Friend modal. The
        host-comparison case is defensive — a federated client that
        explicitly passes our own host should still resolve locally
        instead of round-tripping through WebFinger.
        """
        if not origin_server:
            return True
        normalized = origin_server.strip().lower().rstrip("/")
        if not normalized:
            return True
        try:
            base = self._base_url().rstrip("/")
        except Exception:
            return False
        # `base` is `http(s)://host[:port]` — strip the scheme so the
        # comparison ignores the wire scheme the operator picked.
        for scheme in ("https://", "http://"):
            if base.startswith(scheme):
                base = base[len(scheme) :]
                break
        return normalized == base.lower()

    def canonical_base_url(self) -> str:
        """The address this instance's ActivityPub identities and object ids are built on.

        It comes from the instance itself (its server id, which is also the host in every ``name@host`` address),
        never from a request: the Host header is whatever a caller sent, and what is built on it is stored and
        shown to other servers. The scheme is https unless the host is a local one. Without a server row (a bare
        test database) it falls back to the configured listen address.
        """
        try:
            server_id = (
                str(getattr(self.database_handler.get_server(), "server_id", "") or "")
                .strip()
                .lower()
            )
        except Exception:
            server_id = ""
        if (
            server_id
            and "/" not in server_id
            and "@" not in server_id
            and " " not in server_id
        ):
            host = (
                server_id.rsplit(":", 1)[0] if server_id.count(":") == 1 else server_id
            )
            local = host in {
                "localhost",
                "127.0.0.1",
                "::1",
                "0.0.0.0",
            } or host.endswith(".local")
            scheme = getattr(self.database_handler.config, "PUBLIC_SCHEME", None) or (
                "http" if local else "https"
            )
            return f"{scheme}://{server_id}"
        return self.build_base_url()

    def build_base_url(self, request_base_url: str | None = None) -> str:
        """
        Build the canonical base URL for ActivityPub object IDs.
        """
        if request_base_url:
            return request_base_url.rstrip("/")

        config = self.database_handler.config
        public = str(getattr(config, "PUBLIC_HOST", "") or "").strip()
        host, _, port = (
            public.rpartition(":") if public.count(":") == 1 else (public, "", "")
        )
        if not public:
            host = str(config.API_HOST).strip()
            port = str(config.API_PORT).strip()
        scheme = getattr(config, "PUBLIC_SCHEME", None) or (
            "https" if host not in {"127.0.0.1", "localhost"} else "http"
        )
        if public and not port:
            return f"{scheme}://{public}"
        if (scheme == "https" and port == "443") or (scheme == "http" and port == "80"):
            return f"{scheme}://{host}"
        return f"{scheme}://{host}:{port}"

    def _actor_uri_for_user(self, user_id: str, base_url: str) -> str:
        """Actor uri for user."""
        return f"{base_url}/ap/users/{user_id}"

    def _inbox_uri_for_user(self, user_id: str, base_url: str) -> str:
        """Inbox uri for user."""
        return f"{base_url}/ap/users/{user_id}/inbox"

    def _outbox_uri_for_user(self, user_id: str, base_url: str) -> str:
        """Outbox uri for user."""
        return f"{base_url}/ap/users/{user_id}/outbox"

    def _actor_uri_of(self, user_id: str) -> str:
        """A local person's actor address: the one on record, which conversation ids were built from, or the canonical one."""
        row = self.database_handler.get_activitypub_actor_by_user_id(
            user_id=str(user_id)
        )
        return (
            row.actor_uri
            if row is not None
            else self._actor_uri_for_user(str(user_id), self.canonical_base_url())
        )
