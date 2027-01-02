"""Sealed (end-to-end encrypted) direct messages, as far as the server is concerned.

The clients seal and open them; ``docs/developer/encrypted-messages.md`` has the format. The server checks that what it
is given has the right shape and is not too big, stores it, and passes it on. It can read none of it.
"""

from __future__ import annotations

import json
import re

#: What stands in for the text wherever a client or server that knows nothing of sealed messages looks for it.
PLACEHOLDER = (
    "This message is end-to-end encrypted. Open it in an up-to-date Pufferblow app."
)

#: The type of an attachment that is sealed too. What it really is, and its name, are inside the message.
ATTACHMENT_TYPE = "encrypted"

MAX_SEALED_BYTES = 256 * 1024
#: Ten devices for each of the two people.
MAX_RECIPIENT_KEYS = 20

_KEY_ID = re.compile(r"[0-9a-f]{32}")
_BASE64URL = re.compile(r"[A-Za-z0-9_-]+")
_FIELDS = {"v", "conversation", "from", "ephemeral", "keys", "iv", "body", "signature"}


class InvalidSealedMessage(ValueError):
    """It is not a sealed message. The text says what is wrong with it."""


def _encoded(value: object, longest: int) -> bool:
    return (
        isinstance(value, str)
        and len(value) <= longest
        and _BASE64URL.fullmatch(value) is not None
    )


def _key_id(value: object) -> bool:
    return isinstance(value, str) and _KEY_ID.fullmatch(value) is not None


def check_sealed(sealed: object) -> dict:
    """The sealed message, if it has the right shape. Raises :class:`InvalidSealedMessage`."""
    if not isinstance(sealed, dict) or set(sealed) != _FIELDS:
        raise InvalidSealedMessage(
            "The encrypted message has missing or unknown parts."
        )
    if sealed["v"] != 1 or isinstance(sealed["v"], bool):
        raise InvalidSealedMessage("That version of encrypted message is not known.")
    if len(json.dumps(sealed)) > MAX_SEALED_BYTES:
        raise InvalidSealedMessage("The encrypted message is too long.")
    keys, ephemeral = sealed["keys"], sealed["ephemeral"]
    well_formed = (
        isinstance(sealed["conversation"], str)
        and 0 < len(sealed["conversation"]) <= 64
        and _key_id(sealed["from"])
        and isinstance(ephemeral, dict)
        and set(ephemeral) == {"x", "y"}
        and all(_encoded(value, 64) for value in ephemeral.values())
        and isinstance(keys, dict)
        and 0 < len(keys) <= MAX_RECIPIENT_KEYS
        and all(_key_id(k) and _encoded(v, 128) for k, v in keys.items())
        and _encoded(sealed["iv"], 32)
        and _encoded(sealed["body"], MAX_SEALED_BYTES)
        and _encoded(sealed["signature"], 128)
    )
    if not well_formed:
        raise InvalidSealedMessage("The encrypted message is malformed.")
    return sealed


def sealed_or_none(sealed: object) -> dict | None:
    """The same for something another server sent, where a bad one is dropped rather than answered."""
    try:
        return check_sealed(sealed)
    except InvalidSealedMessage:
        return None
