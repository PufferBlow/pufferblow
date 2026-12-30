"""The JSON-LD vocabulary this server speaks. ``docs/developer/protocol-vocabulary.md`` describes every term."""

from __future__ import annotations

ACTIVITYSTREAMS = "https://www.w3.org/ns/activitystreams"

#: The same on every server. A change to what a term means needs a new version in the address.
NAMESPACE = "https://pufferblow.space/ns/v1#"


def extended_context() -> list:
    """``@context`` for a document that uses ``pufferblow:`` terms or types."""
    return [
        ACTIVITYSTREAMS,
        {
            "pufferblow": NAMESPACE,
            "Ping": "pufferblow:Ping",
            "PingAck": "pufferblow:PingAck",
        },
    ]
