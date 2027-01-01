"""What happens to a picture before it is stored.

Camera and editor metadata (including where a photo was taken) is left behind, a picture too large to show is
scaled down, and it is saved as AVIF where that is clearly smaller. All of it happens before the file is hashed,
so its address never changes afterwards.

Converting is what costs the most here, so a client may do all of this itself and send the finished AVIF, which is
then stored as it is. Nothing is taken on trust: a file that is not finished is treated like any other.

Animations are not saved again, which could lose frames or timing: their metadata is cut out instead.
"""

from __future__ import annotations

import io
from pathlib import PurePath
from typing import NamedTuple

from PIL import Image, ImageOps, features

from .animations import strip_metadata
from .avif import holds_only_a_picture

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
# A finished AVIF larger than this is saved again: at the quality used here, even a noisy photo needs half of it.
_FINISHED_MAX_BYTES_PER_PIXEL = 0.5
_FINISHED_SPARE_BYTES = 4096  # what a tiny picture needs around its pixels

#: Longest side of the preview shown while a picture loads: a few hundred bytes, to be drawn blurred.
PREVIEW_DIMENSION = 32


class PreparedImage(NamedTuple):
    """A picture as it will be stored."""

    content: bytes
    #: ``"avif"`` if it changed format, else ``None``.
    new_extension: str | None
    #: Made here because reading the picture again for it would double the work. ``None`` for an animation.
    preview: bytes | None


def takes_finished_avif() -> bool:
    """Whether a client saves this server work by converting pictures itself."""
    return features.check("avif")


class UnusableImage(ValueError):
    """The picture cannot be read, or is an animation too large to store."""


def prepare_image(content: bytes, *, prefer_avif: bool) -> PreparedImage:
    """What to store for this picture."""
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
                    return PreparedImage(strip_metadata(content, kind), None, None)
                if animated:  # an AVIF sequence: there is no way here to clean it
                    raise UnusableImage("This kind of animation is not accepted.")
                return PreparedImage(content, None, None)
            if kind == "AVIF" and _is_finished(content, image.size):
                image.load()  # it has to be a picture all the way through
                return PreparedImage(content, None, make_preview(image))
            picture = _clean(image)
        cleaned = _save(picture, kind)
        preview = make_preview(picture)
        if prefer_avif and kind != "AVIF" and features.check("avif"):
            if picture.mode != "CMYK":
                colour = "RGBA" if picture.has_transparency_data else "RGB"
                smaller = _save(picture.convert(colour), "AVIF")
                if len(smaller) < len(cleaned) * (1 - _AVIF_MIN_SAVING):
                    return PreparedImage(smaller, "avif", preview)
        return PreparedImage(cleaned, None, preview)
    except UnusableImage:
        raise
    except Exception as exc:
        raise UnusableImage("Invalid image file") from exc


def make_preview(picture: Image.Image) -> bytes:
    """A tiny WebP of a picture, on white where it is transparent."""
    if picture.has_transparency_data:
        picture = picture.convert("RGBA")
        small = picture.resize(
            _preview_size(picture), Image.Resampling.LANCZOS, reducing_gap=2
        )
        flat = Image.new("RGB", small.size, (255, 255, 255))
        flat.paste(small, mask=small.getchannel("A"))
    else:
        picture = picture.convert("RGB")
        flat = picture.resize(
            _preview_size(picture), Image.Resampling.LANCZOS, reducing_gap=2
        )
    output = io.BytesIO()
    flat.save(output, format="WEBP", quality=60, method=6)
    return output.getvalue()


def _preview_size(picture: Image.Image) -> tuple[int, int]:
    scale = min(1, PREVIEW_DIMENSION / max(picture.size))
    return (
        max(1, round(picture.width * scale)),
        max(1, round(picture.height * scale)),
    )


def _is_finished(avif: bytes, size: tuple[int, int]) -> bool:
    """Whether this AVIF is already what would be stored: small enough, and nothing in it but the picture."""
    budget = size[0] * size[1] * _FINISHED_MAX_BYTES_PER_PIXEL + _FINISHED_SPARE_BYTES
    return (
        max(size) <= MAX_DIMENSION
        and len(avif) <= budget
        and holds_only_a_picture(avif)
    )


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
