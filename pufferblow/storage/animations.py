"""Take metadata out of GIF, APNG and WebP files without touching their frames.

These formats are lists of labelled blocks, so the blocks that describe the file rather than draw it are left
out and everything else is copied byte for byte. Anything after the end of the picture is dropped too.
"""

from __future__ import annotations

_PNG_METADATA = {b"eXIf", b"tEXt", b"zTXt", b"iTXt", b"tIME"}
_WEBP_METADATA = {b"EXIF", b"XMP "}
_WEBP_METADATA_FLAGS = 0x08 | 0x04  # "has EXIF" and "has XMP" in the VP8X header
# The GIF application blocks that affect what is shown: how often to loop, and the colour profile.
_GIF_KEPT_APPLICATIONS = (b"NETSCAPE2.0", b"ANIMEXTS1.0", b"ICCRGBG1012")


def strip_metadata(content: bytes, kind: str) -> bytes:
    """``content`` without its metadata. ``kind`` is Pillow's format name: ``GIF``, ``PNG`` or ``WEBP``."""
    return {"GIF": _strip_gif, "PNG": _strip_png, "WEBP": _strip_webp}[kind](content)


def _strip_png(content: bytes) -> bytes:
    kept = [content[:8]]  # signature
    at = 8
    while at < len(content):
        # length (4), type (4), data, checksum (4)
        end = at + 12 + int.from_bytes(content[at : at + 4], "big")
        kind = content[at + 4 : at + 8]
        if kind not in _PNG_METADATA:
            kept.append(content[at:end])
        if kind == b"IEND":
            break
        at = end
    return b"".join(kept)


def _strip_webp(content: bytes) -> bytes:
    kept = []
    at = 12  # "RIFF", total size, "WEBP"
    end_of_file = 8 + int.from_bytes(content[4:8], "little")
    while at < end_of_file:
        size = int.from_bytes(content[at + 4 : at + 8], "little")
        end = at + 8 + size + size % 2  # chunks are padded to an even length
        kind = content[at : at + 4]
        if kind == b"VP8X":
            chunk = bytearray(content[at:end])
            chunk[8] &= ~_WEBP_METADATA_FLAGS
            kept.append(bytes(chunk))
        elif kind not in _WEBP_METADATA:
            kept.append(content[at:end])
        at = end
    body = b"WEBP" + b"".join(kept)
    return b"RIFF" + len(body).to_bytes(4, "little") + body


def _colour_table_size(flags: int) -> int:
    return 3 * 2 ** ((flags & 0x07) + 1) if flags & 0x80 else 0


def _after_sub_blocks(content: bytes, at: int) -> int:
    """Where a run of length-prefixed sub-blocks ends (after its zero terminator)."""
    while content[at]:
        at += content[at] + 1
    return at + 1


def _strip_gif(content: bytes) -> bytes:
    at = 13 + _colour_table_size(content[10])  # header and screen descriptor
    kept = [content[:at]]
    while content[at] != 0x3B:  # 0x3B ends the file
        if content[at] == 0x2C:  # a frame: descriptor, colour table, code size, pixels
            data = at + 10 + _colour_table_size(content[at + 9]) + 1
            end = _after_sub_blocks(content, data)
            kept.append(content[at:end])
        elif content[at] == 0x21:  # an extension, named by its second byte
            label = content[at + 1]
            end = _after_sub_blocks(content, at + 2)
            is_comment = label == 0xFE
            is_private = label == 0xFF and not content[at + 3 :].startswith(
                _GIF_KEPT_APPLICATIONS
            )
            if not (is_comment or is_private):
                kept.append(content[at:end])
        else:
            raise ValueError("Not a GIF block")
        at = end
    return b"".join(kept) + b"\x3b"
