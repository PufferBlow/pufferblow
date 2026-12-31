"""How other software shapes the same things. A dialect changes what documents look like, never what is allowed.

Which one a server gets comes from the software name in its NodeInfo. Unknown software gets ``standard``. A new dialect
subclasses :class:`~.standard.StandardDialect`, overrides what differs, and is added to ``_BY_SOFTWARE``.
"""

from __future__ import annotations

from typing import Protocol

from pufferblow.federation.activitypub.dialects.standard import StandardDialect
from pufferblow.federation.activitypub.events import DirectMessage, Inbound, Outbound


class Dialect(Protocol):
    name: str

    def outbound(self, event: Outbound) -> list[dict]:
        """One event, as the activities this peer understands."""

    def inbound(self, activity: dict) -> Inbound:
        """An activity, as a request the core understands."""

    def note(self, message: DirectMessage, author: str, to: str) -> dict:
        """One message, as it is served at its own address."""


STANDARD: Dialect = StandardDialect()

#: NodeInfo software name to its dialect.
_BY_SOFTWARE: dict[str, Dialect] = {}


def dialect_for_software(software: str | None) -> Dialect:
    return _BY_SOFTWARE.get((software or "").strip().lower(), STANDARD)
