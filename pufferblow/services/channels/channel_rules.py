"""Which settings a channel has depends on its type: slow mode is for messages, a people limit and sound quality for calls."""

from __future__ import annotations

from collections.abc import Iterable

HAS_TEXT = frozenset({"text", "mixed"})
HAS_VOICE = frozenset({"voice", "mixed"})

#: The longest wait between messages, six hours.
MAX_SLOW_MODE_SECONDS = 21600
MAX_USER_LIMIT = 99

_APPLIES_TO = {
    "slow_mode_seconds": HAS_TEXT,
    "outside_stickers": HAS_TEXT,
    "user_limit": HAS_VOICE,
    "audio_quality": HAS_VOICE,
}


def settings_not_for(channel_type: str | None, fields: Iterable[str]) -> list[str]:
    """The given settings that a channel of this type does not have."""
    kind = channel_type or "text"
    return sorted(
        field
        for field in fields
        if field in _APPLIES_TO and kind not in _APPLIES_TO[field]
    )
