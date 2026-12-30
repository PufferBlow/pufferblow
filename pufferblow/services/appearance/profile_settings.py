"""What a person may customise on their profile, and the rules for it.

The profile is the one surface a person is allowed to paint: an avatar frame, a colour (or two), a
card theme, a banner pattern, a name style, which sections show on the card, and whether the avatar
moves. Every look is a choice from a short list, never a free colour, so a profile can be rendered by
any client and can never be made unreadable: the client mixes the chosen colour into a dark card at a
fixed, low strength and the person never picks the text colour. The one thing that is typed is
``links``: a few labelled web addresses, limited in number, length and scheme.

The settings live in one JSON column (``users.profile_settings``) so a new option does not need a new
column. Unknown keys are refused rather than stored, which keeps the column from becoming a place to
put arbitrary data.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

# The six identity colours (see the design language). Names, not hex values: a client maps them.
TONES = ("brass", "coral", "rose", "violet", "sky", "sage")
# What a person may pick: the six, and the neutrals that stay readable as a name on a dark surface.
PROFILE_TONES = (*TONES, "paper", "silver", "ash")
EXPRESSIONS = ("default", "happy", "wink", "sleepy", "surprised", "grumpy")
FRAMES = ("none", "ring", "duo", "glow", "spines", "fins", "scales", "bubbles")
# mono: no tint. ink: near black. tinted: the colour mixed into the card. fade: the colour fading out
# down the card. duo: the colour fading into the second one.
CARD_THEMES = ("mono", "ink", "tinted", "fade", "duo")
# What drifts over the card, behind its text.
CARD_EFFECTS = ("none", "bubbles", "school", "ripple")
# The four patterns a handle can give, "duo" (a gradient between the two colours), and the scenes drawn with the fish
# and bubble art, which are only ever chosen. An uploaded banner is banner_kind "image".
BANNER_PATTERNS = (
    "ripple",
    "burst",
    "halftone",
    "crowd",
    "duo",
    "bubbles",
    "school",
    "peek",
    "fish",
    "rings",
    "plain",
)
# Which part of an uploaded banner stays in view when a client crops it.
BANNER_FOCUSES = ("top", "center", "bottom")
NAME_FONTS = ("marcellus", "barlow", "condensed", "mono")
NAME_EFFECTS = ("plain", "colour", "gradient", "glow")
# What sits behind the person's row in a member list.
NAMEPLATES = ("none", "tint", "pattern")
MOTIONS = ("puff", "still")
SECTIONS = ("play", "mains", "accounts", "badges")

PRONOUNS_MAX = 40
CUSTOM_STATUS_MAX = 60
ABOUT_MAX = 190
LINKS_MAX = 4
LINK_LABEL_MAX = 30
LINK_URL_MAX = 200

DEFAULT_PROFILE_SETTINGS: dict[str, Any] = {
    "expression": None,
    "frame": "none",
    "tone": None,
    "tone2": None,
    "card_theme": "mono",
    "banner_pattern": None,
    "banner_focus": "center",
    "card_effect": "none",
    "name_font": "barlow",
    "name_effect": "plain",
    "nameplate": "none",
    "links": [],
    "motion": "puff",
    "sections": {"play": True, "mains": True, "accounts": False, "badges": True},
}

_CHOICES: dict[str, tuple[str, ...]] = {
    "expression": EXPRESSIONS,
    "frame": FRAMES,
    "tone": PROFILE_TONES,
    "tone2": PROFILE_TONES,
    "card_theme": CARD_THEMES,
    "banner_pattern": BANNER_PATTERNS,
    "banner_focus": BANNER_FOCUSES,
    "card_effect": CARD_EFFECTS,
    "name_font": NAME_FONTS,
    "name_effect": NAME_EFFECTS,
    "nameplate": NAMEPLATES,
    "motion": MOTIONS,
}
# These may be null: "use the face/colour/pattern derived from my handle".
_NULLABLE = {"expression", "tone", "tone2", "banner_pattern"}


class ProfileSettingsError(ValueError):
    """A setting that is not allowed. ``field`` names it for the error's details."""

    def __init__(self, field: str, message: str) -> None:
        super().__init__(message)
        self.field = field


def effective_profile_settings(stored: dict[str, Any] | None) -> dict[str, Any]:
    """The settings a person has, with defaults for anything they never chose."""
    merged = {
        k: (dict(v) if isinstance(v, dict) else list(v) if isinstance(v, list) else v)
        for k, v in DEFAULT_PROFILE_SETTINGS.items()
    }
    if not isinstance(stored, dict):
        return merged
    for key, value in stored.items():
        if key == "sections" and isinstance(value, dict):
            merged["sections"].update(
                {k: bool(v) for k, v in value.items() if k in SECTIONS}
            )
        elif key in merged and key != "sections":
            merged[key] = value
    return merged


def _is_web_address(url: str) -> bool:
    """Whether ``url`` is a plain http(s) address: no other scheme, no credentials, nothing invisible."""
    if any(c.isspace() or not c.isprintable() for c in url):
        return False
    try:
        parts = urlsplit(url)
        _ = parts.port  # raises for a port that is not a number
    except ValueError:
        return False
    return (
        parts.scheme in ("http", "https")
        and bool(parts.hostname)
        and "@" not in parts.netloc
        and "\\" not in url
    )


def _check_links(value: Any) -> list[dict[str, str]]:
    """The links as they are stored, or a :class:`ProfileSettingsError` naming the first bad one."""
    if not isinstance(value, list):
        raise ProfileSettingsError("links", "links must be a list")
    if len(value) > LINKS_MAX:
        raise ProfileSettingsError("links", f"links can hold at most {LINKS_MAX}")
    links: list[dict[str, str]] = []
    for i, link in enumerate(value):
        field = f"links.{i}"
        if not isinstance(link, dict) or not set(link) <= {"label", "url"}:
            raise ProfileSettingsError(
                field, f"{field} must be an object with a label and a url"
            )
        label, url = link.get("label", ""), link.get("url")
        if not isinstance(label, str) or not isinstance(url, str):
            raise ProfileSettingsError(
                field, f"{field} must have text for its label and url"
            )
        label = check_text_length(f"{field}.label", label, LINK_LABEL_MAX)
        url = check_text_length(f"{field}.url", url, LINK_URL_MAX)
        if not _is_web_address(url):
            raise ProfileSettingsError(
                f"{field}.url",
                f"{field}.url must be a web address starting with http:// or https://",
            )
        links.append({"label": label, "url": url})
    return links


def merge_profile_settings(
    current: dict[str, Any] | None, changes: Any
) -> dict[str, Any]:
    """Apply a partial update to the stored settings, validating every part of it.

    ``changes`` is a (partial) settings object: only the keys sent change, and ``sections`` is merged
    one section at a time; ``links`` is replaced whole. Raises :class:`ProfileSettingsError` for anything unknown or out of range,
    in which case nothing should be written.
    """
    if not isinstance(changes, dict):
        raise ProfileSettingsError(
            "profile_settings", "profile_settings must be an object"
        )

    result = effective_profile_settings(current)
    for key, value in changes.items():
        if key == "sections":
            if not isinstance(value, dict):
                raise ProfileSettingsError(
                    "sections", "sections must be an object of true/false values"
                )
            for name, shown in value.items():
                if name not in SECTIONS:
                    raise ProfileSettingsError(
                        f"sections.{name}",
                        f"sections.{name} is not a section; use one of {list(SECTIONS)}",
                    )
                if not isinstance(shown, bool):
                    raise ProfileSettingsError(
                        f"sections.{name}", f"sections.{name} must be true or false"
                    )
                result["sections"][name] = shown
            continue
        if key == "links":
            result["links"] = _check_links(value)
            continue
        choices = _CHOICES.get(key)
        if choices is None:
            raise ProfileSettingsError(
                key,
                f"{key} is not a profile setting; use any of {sorted([*_CHOICES, 'links', 'sections'])}",
            )
        if value is None and key in _NULLABLE:
            result[key] = None
        elif isinstance(value, str) and value in choices:
            result[key] = value
        else:
            raise ProfileSettingsError(
                key,
                f"{key} must be one of {list(choices)}"
                + (" or null" if key in _NULLABLE else ""),
            )
    return result


def check_text_length(field: str, value: str, limit: int) -> str:
    """The value, trimmed, or a :class:`ProfileSettingsError` if it is longer than ``limit`` characters."""
    text = value.strip()
    if len(text) > limit:
        raise ProfileSettingsError(field, f"{field} can be at most {limit} characters")
    return text
