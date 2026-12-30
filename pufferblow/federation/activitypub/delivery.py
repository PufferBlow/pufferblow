"""Getting activities to other servers, and retrying what failed on either side.

A handler queues an activity and returns; the worker posts it. Incoming activities are handled as they arrive, and
only the ones whose handling failed are picked up here again.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import httpx
from loguru import logger

from pufferblow.core.constants import VERSION
from pufferblow.federation.activitypub.http_signatures import (
    key_id_for_actor,
    sign_request,
)
from pufferblow.federation.nodeinfo import public_request
from pufferblow.federation.peers import FederationRefused, host_of

if TYPE_CHECKING:
    from pufferblow.federation.activitypub.activitypub_manager import (
        ActivityPubManager,
    )

_USER_AGENT = f"PufferBlow-ActivityPub/{VERSION}"

#: Seconds to wait after each failed attempt; after the last one the delivery is given up (about three days in all).
RETRY_DELAYS = (30, 120, 600, 3600, 21600, 43200, 86400, 86400)
#: How long a claimed row is left alone before another worker may take it.
LEASE = timedelta(minutes=2)
POLL_SECONDS = 5.0
KEEP_FINISHED = timedelta(days=30)


def _now() -> datetime:
    return datetime.now(UTC)


def next_attempt(attempts: int, now: datetime) -> datetime | None:
    """When to try again after ``attempts`` failures, or None to give up."""
    if attempts > len(RETRY_DELAYS):
        return None
    return now + timedelta(seconds=RETRY_DELAYS[attempts - 1])


async def post_activity(
    url: str, payload: dict, signing_actor: Any | None = None, timeout: float = 10.0
) -> None:
    """One signed POST to an inbox: public addresses only, no redirects, and the answer is not read."""
    headers = {
        "Content-Type": "application/activity+json",
        "Accept": "application/activity+json, application/json",
        "User-Agent": _USER_AGENT,
    }
    body = json.dumps(payload).encode("utf-8")
    if signing_actor is not None and getattr(signing_actor, "private_key_pem", None):
        headers.update(
            sign_request(
                method="POST",
                url=url,
                body=body,
                private_key_pem=signing_actor.private_key_pem,
                key_id=key_id_for_actor(signing_actor.actor_uri),
            )
        )
    await public_request(
        "POST", url, headers=headers, content=body, timeout=timeout, read=False
    )


def _is_final(error: Exception) -> bool:
    """Whether trying again cannot help: the other server understood and said no."""
    if isinstance(error, FederationRefused):
        return True
    if isinstance(error, httpx.HTTPStatusError) and error.response is not None:
        status = error.response.status_code
        return 400 <= status < 500 and status not in (408, 429)
    return False


class DeliveryQueue:
    """The outgoing queue, and the retries for the incoming one."""

    def __init__(self, manager: ActivityPubManager) -> None:
        self.manager = manager
        self._loop: asyncio.AbstractEventLoop | None = None
        self._wake: asyncio.Event | None = None

    @property
    def database(self):
        return self.manager.database_handler

    def enqueue(self, inbox_url: str, payload: dict) -> None:
        """Queue ``payload``, to be signed by its actor, for one inbox.

        Raises ``FederationRefused`` straight away for a host this instance does not federate with, so the person
        who asked hears about it.
        """
        decision = self.manager.peer_policy.decide_outbound(host_of(inbox_url))
        if not decision.allowed:
            raise FederationRefused(host_of(inbox_url), decision.reason)
        self.database.enqueue_delivery(
            activity_uri=str(payload["id"]),
            activity_type=str(payload["type"]),
            actor_uri=str(payload["actor"]),
            inbox_url=inbox_url,
            payload_json=json.dumps(payload),
            now=_now(),
        )
        self.wake()

    def wake(self) -> None:
        """Have the worker look now instead of at its next poll. Safe from any thread."""
        if self._loop is not None and self._wake is not None:
            with contextlib.suppress(RuntimeError):  # the loop is closing
                self._loop.call_soon_threadsafe(self._wake.set)

    async def run_once(self, now: datetime | None = None) -> int:
        """Try everything that is due, and return how many rows were taken."""
        now = now or _now()
        taken = 0
        # Finishing one delivery frees the next for the same inbox, so go round until nothing is due.
        while batch := [
            row
            for row in self.database.due_deliveries(now)
            if self.database.claim_delivery(row.delivery_id, now, now + LEASE)
        ]:
            await asyncio.gather(*(self._deliver(row, now) for row in batch))
            taken += len(batch)
        for row in self.database.due_inbox_activities(now):
            if self.database.claim_inbox_activity(row.activity_uri, now, now + LEASE):
                await self.manager.retry_inbox_activity(row, now)
                taken += 1
        return taken

    async def _deliver(self, row, now: datetime) -> None:
        host = host_of(row.inbox_url)
        attempts = row.attempts + 1
        started = time.perf_counter()
        status, error, retry_at = "delivered", None, None
        try:
            decision = self.manager.peer_policy.decide_outbound(host)
            if not decision.allowed:
                raise FederationRefused(host, decision.reason)
            actor = self.database.get_activitypub_actor_by_uri(row.actor_uri)
            payload = json.loads(self.database.open_payload(row.payload_json))
            await post_activity(row.inbox_url, payload, actor)
        except Exception as exc:
            if not isinstance(exc, FederationRefused):
                self.manager.peer_policy.record_delivery(host, False)
            retry_at = None if _is_final(exc) else next_attempt(attempts, now)
            status, error = ("pending" if retry_at else "failed"), str(exc)[:500]
            logger.warning(
                "Delivery of {type} to {url} failed (attempt {attempts}, {outcome}): {error}",
                type=row.activity_type,
                url=row.inbox_url,
                attempts=attempts,
                outcome="will retry" if retry_at else "giving up",
                error=exc,
            )
        else:
            self.manager.peer_policy.record_delivery(
                host, True, round((time.perf_counter() - started) * 1000)
            )
        self.database.finish_delivery(
            row.delivery_id,
            status=status,
            attempts=attempts,
            error=error,
            next_attempt_at=retry_at,
        )
        if row.activity_type == "Ping" and status != "pending":
            ping = self.database.get_ping_by_activity_uri(row.activity_uri)
            if ping is not None and ping.status == "sent":
                self.database.update_ping_status(
                    ping_id=str(ping.ping_id), status=status
                )

    async def run(self) -> None:
        """Work through the queues until cancelled."""
        self._loop = asyncio.get_running_loop()
        self._wake = asyncio.Event()
        purge_at = _now()
        while True:
            try:
                self._wake.clear()
                await self.run_once()
                if _now() >= purge_at:
                    self.database.purge_deliveries(_now() - KEEP_FINISHED)
                    purge_at = _now() + timedelta(hours=1)
            except asyncio.CancelledError:
                raise
            except Exception:  # a failed pass must never stop the queue
                logger.exception("federation queue pass failed")
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._wake.wait(), POLL_SECONDS)


@contextlib.asynccontextmanager
async def delivery_worker(get_manager: Callable[[], Any]):
    """Run the queue worker for as long as the application is up."""
    manager = get_manager()
    task = asyncio.create_task(manager.delivery.run()) if manager else None
    try:
        yield
    finally:
        if task is not None:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
