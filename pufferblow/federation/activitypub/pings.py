"""Ping and PingAck, which the ping manager handles."""

from __future__ import annotations

# Avoid circular import — PingManager is resolved at runtime via TYPE_CHECKING
from typing import TYPE_CHECKING

from loguru import logger

if TYPE_CHECKING:
    pass


class PingMixin:
    """Part of ``ActivityPubManager``."""

    async def _handle_ping(
        self,
        activity: dict,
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
            activity=activity,
            base_url=base_url,
            target_actor_uri=target_actor_uri,
        )

    async def _handle_ping_ack(self, activity: dict, base_url: str) -> dict:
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
            activity=activity,
            base_url=base_url,
        )
