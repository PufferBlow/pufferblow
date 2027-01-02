"""The public keys of people's devices, which apps encrypt direct messages for. See ``services/identity/keys.py``."""

from __future__ import annotations

import json
import time

import httpx
from loguru import logger

from pufferblow.federation.nodeinfo import fetch_public_json
from pufferblow.services.identity.keys import MAX_KEYS_PER_USER

#: How long another server's answer is used, in seconds. A new device waits at most this long to be written to.
REMEMBERED_FOR = 30


class DeviceKeysMixin:
    """Part of ``ActivityPubManager``."""

    def device_keys(self, user_id: str, *, labels: bool = False) -> list[dict]:
        """One of our people's devices that can read encrypted messages. ``labels`` only for the person themselves:
        what someone calls their devices is nobody else's business."""
        return [
            {
                "key_id": key["key_id"],
                "public_key": json.loads(key["public_key"]),
                "encryption_key": json.loads(key["encryption_key"]),
                "encryption_signature": key["encryption_signature"],
                **({"label": key["label"]} if labels else {}),
            }
            for key in self.database_handler.list_identity_keys(user_id)
            if key["encryption_key"]
        ]

    async def dm_device_keys(self, user_id: str, peer: str) -> dict:
        """Everything an app needs to seal a message for ``peer``: the conversation it is for, and both people's keys."""
        base_url = self.canonical_base_url()
        person = await self.dm_peer(user_id, peer)
        mine = self.ensure_local_actor(user_id=user_id, base_url=base_url)
        theirs = (
            self.device_keys(person.user_id)
            if person.is_local
            else await self._remote_device_keys(person.actor_uri)
        )
        return {
            "conversation_id": self._conversation_id(mine.actor_uri, person.actor_uri),
            "mine": self.device_keys(user_id, labels=True),
            "theirs": theirs,
        }

    async def _remote_device_keys(self, actor_uri: str) -> list[dict]:
        """Ask their server. An empty list means it says there are none, or is software that has no such thing.

        Not being able to ask is a different matter and raises ``httpx.HTTPError``: taken for "none", it would have a
        message sent unencrypted whenever a server is down.
        """
        remembered = self._device_keys_seen.get(actor_uri)
        if remembered and time.monotonic() - remembered[0] < REMEMBERED_FOR:
            return remembered[1]
        try:
            answer = await fetch_public_json(f"{actor_uri}/keys", timeout=5)
            keys = answer.get("keys") if isinstance(answer, dict) else None
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code not in (401, 403, 404, 405, 406, 410):
                raise
            keys = None
        except json.JSONDecodeError:
            keys = None
        except (ValueError, TimeoutError, OSError) as exc:
            logger.info(
                "Could not ask {uri} for keys: {error!r}", uri=actor_uri, error=exc
            )
            raise httpx.ConnectError("Could not ask for the keys.") from exc
        # What is in them is checked by the app, which trusts neither server. Here only the shape and the number count.
        found = [
            {
                name: key.get(name)
                for name in (
                    "key_id",
                    "public_key",
                    "encryption_key",
                    "encryption_signature",
                )
            }
            for key in (keys if isinstance(keys, list) else [])[:MAX_KEYS_PER_USER]
            if isinstance(key, dict)
        ]
        if len(self._device_keys_seen) >= 1000:
            self._device_keys_seen.clear()
        self._device_keys_seen[actor_uri] = (time.monotonic(), found)
        return found
