"""What happens to a picture before it is stored.

Camera and editor metadata (including where a photo was taken) is left behind, a picture too large to show is
scaled down, and it is saved as AVIF where that is clearly smaller. All of it happens before the file is hashed,
so its address never changes afterwards.

Animations are not saved again, which could lose frames or timing: their metadata is cut out instead.
"""

from __future__ import annotations

import io
from pathlib import PurePath

from PIL import Image, ImageOps, features

from .animations import strip_metadata

#: Longest side of a stored picture, in pixels.
MAX_DIMENSION = 2048

# The formats that are rewritten, and how each is saved. Anything else is stored as it is.
_SAVE_OPTIONS = {
    "JPEG": {"quality": 90},
    "PNG": {"optimize": True},
    "WEBP": {"quality": 90},
    "AVIF": {"quality": 85},
}
# AVIF has to save at least this share of the size to be worth changing the format for.
_AVIF_MIN_SAVING = 0.05


class UnusableImage(ValueError):
    """The picture cannot be read, or is an animation too large to store."""


def prepare_image(content: bytes, *, prefer_avif: bool) -> tuple[bytes, str | None]:
    """The bytes to store for this picture, and ``"avif"`` if it changed format (else ``None``)."""
    try:
        with Image.open(io.BytesIO(content)) as image:
            # Phones write JPEGs that carry a second picture (depth, preview) and report as "MPO".
            kind = "JPEG" if image.format == "MPO" else image.format
            animated = image.format != "MPO" and getattr(image, "is_animated", False)
            if animated or kind not in _SAVE_OPTIONS:
                if max(image.size) > MAX_DIMENSION:
                    raise UnusableImage(
                        f"Animations may be at most {MAX_DIMENSION}x{MAX_DIMENSION}."
                    )
                image.verify()
                if kind in ("GIF", "PNG", "WEBP"):
                    return strip_metadata(content, kind), None
                if animated:  # an AVIF sequence: there is no way here to clean it
                    raise UnusableImage("This kind of animation is not accepted.")
                return content, None
            picture = _clean(image)
        cleaned = _save(picture, kind)
        if prefer_avif and kind != "AVIF" and features.check("avif"):
            if picture.mode != "CMYK":
                colour = "RGBA" if picture.has_transparency_data else "RGB"
                smaller = _save(picture.convert(colour), "AVIF")
                if len(smaller) < len(cleaned) * (1 - _AVIF_MIN_SAVING):
                    return smaller, "avif"
        return cleaned, None
    except UnusableImage:
        raise
    except Exception as exc:
        raise UnusableImage("Invalid image file") from exc


def with_extension(filename: str, extension: str) -> str:
    """``filename`` under the extension of the format it is now in."""
    return str(PurePath(filename).with_suffix(f".{extension}"))


def _clean(image: Image.Image) -> Image.Image:
    """A copy that is upright, small enough, and carries nothing but the picture and its colours."""
    picture = ImageOps.exif_transpose(image)  # the rotation is lost with the metadata
    if max(picture.size) > MAX_DIMENSION:
        if picture.mode in ("1", "P"):  # these cannot be scaled smoothly
            picture = picture.convert("RGBA")
        picture.thumbnail((MAX_DIMENSION, MAX_DIMENSION), Image.Resampling.LANCZOS)
    # Some encoders copy whatever is left in ``info`` into the new file.
    picture.info = {
        key: value
        for key, value in picture.info.items()
        if key in ("icc_profile", "transparency")
    }
    return picture


def _save(picture: Image.Image, kind: str) -> bytes:
    output = io.BytesIO()
    picture.save(
        output,
        format=kind,
        icc_profile=picture.info.get("icc_profile"),
        **_SAVE_OPTIONS[kind],
    )
    return output.getvalue()
