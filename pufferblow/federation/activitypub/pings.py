"""Ping and PingAck, which the ping manager handles."""

from __future__ import annotations

from loguru import logger

from pufferblow.federation.activitypub.events import Ping, PingAck


class PingMixin:
    """Part of ``ActivityPubManager``."""

    async def _handle_ping(
        self,
        request: Ping,
        base_url: str,
        target_actor_uri: str | None,
    ) -> dict:
        """
        Dispatch incoming ``Ping`` activity to PingManager.

        If no PingManager is wired (e.g. in tests), falls back to stored-only.
        """
        if self.ping_manager is None:
            logger.warning(
                "Received Ping activity but ping_manager is not wired; stored only."
            )
            return {"processed": True, "activity_type": "Ping", "action": "stored_only"}

        return await self.ping_manager.process_federated_ping(
            ping=request,
            base_url=base_url,
            target_actor_uri=target_actor_uri,
        )

    async def _handle_ping_ack(self, request: PingAck, base_url: str) -> dict:
        """
        Dispatch incoming ``PingAck`` activity to PingManager.
        """
        if self.ping_manager is None:
            logger.warning(
                "Received PingAck activity but ping_manager is not wired; stored only."
            )
            return {
                "processed": True,
                "activity_type": "PingAck",
                "action": "stored_only",
            }

        return await self.ping_manager.process_federated_ping_ack(
            ack=request,
            base_url=base_url,
        )
