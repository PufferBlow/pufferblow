"""Encrypting stored text that is not in ``messages``: activities (which hold direct messages) and private answers."""

from __future__ import annotations

import os

from sqlalchemy import select

from pufferblow.core.security import payload_cipher
from pufferblow.database.tables.keys import Keys


class DatabasePayloadMixin:
    """``seal_payload`` before writing a ``payload_json``, ``open_payload`` after reading one."""

    _payload_keys: tuple[object, list[str]] | None = None

    def _load_payload_keys(self, *, create: bool, reload: bool = False) -> list[str]:
        cached = self._payload_keys
        if cached and cached[0] is self.database_engine and cached[1] and not reload:
            return cached[1]
        # Two processes can each make a key at first use; both are kept and tried when reading.
        stmt = (
            select(Keys.key_value)
            .where(Keys.associated_to == payload_cipher.KEY_PURPOSE)
            .order_by(Keys.created_at, Keys.key_value)
        )
        with self.database_session() as session:
            keys = list(session.execute(stmt).scalars().all())
            if not keys and create:
                keys = [payload_cipher.new_key()]
                session.add(
                    Keys(
                        key_value=keys[0],
                        iv=os.urandom(16).hex(),  # unused: each payload has its own
                        associated_to=payload_cipher.KEY_PURPOSE,
                    )
                )
                session.commit()
        self._payload_keys = (self.database_engine, keys)
        return keys

    def seal_payload(self, text: str) -> str:
        return payload_cipher.seal(self._load_payload_keys(create=True)[0], text)

    def open_payload(self, text: str) -> str:
        opened = payload_cipher.unseal(self._load_payload_keys(create=False), text)
        if opened is None:  # perhaps a key another process has made since
            keys = self._load_payload_keys(create=False, reload=True)
            opened = payload_cipher.unseal(keys, text)
        if opened is None:
            raise ValueError("No key opens this stored activity")
        return opened
