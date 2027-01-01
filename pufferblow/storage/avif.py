"""Telling whether an AVIF holds a still picture and nothing else, without decoding it.

A client can convert a picture before it uploads it. Such a file is stored as it is, but only when everything in it
is accounted for here: a picture, perhaps its transparency, and what is needed to show them. Anything more (camera
metadata, a preview, bytes nothing refers to) makes it an ordinary upload, which is saved again without it.
"""

from __future__ import annotations

from collections.abc import Iterator

# What may describe the picture: size, depth, codec setup, colours, "this is transparency", pixel shape. Rotation and
# cropping are left out on purpose: they are applied when the picture is saved again.
_PROPERTIES = {b"ispe", b"pixi", b"av1C", b"colr", b"auxC", b"pasp"}
_META = {b"hdlr", b"pitm", b"iloc", b"iinf", b"iref", b"iprp"}


def is_avif(head: bytes) -> bool:
    """Whether these leading bytes are an AVIF's. Not every libmagic knows the format."""
    if head[4:8] != b"ftyp":
        return False
    brands = head[8 : min(int.from_bytes(head[:4], "big"), 256)]
    return any(
        brands[i : i + 4] in (b"avif", b"avis") for i in range(0, len(brands), 4)
    )


def holds_only_a_picture(content: bytes) -> bool:
    """False for anything unexpected, including a file that cannot be followed."""
    try:
        return _holds_only_a_picture(content)
    except (ValueError, LookupError):
        return False


def _holds_only_a_picture(content: bytes) -> bool:
    top = list(_boxes(content, 0, len(content)))
    if [kind for kind, _, _ in top] != [b"ftyp", b"meta", b"mdat"]:
        return False
    _, meta_start, meta_end = top[1]
    _, data_start, data_end = top[2]

    meta = {}
    for kind, start, end in _boxes(content, meta_start + 4, meta_end):
        if kind not in _META or kind in meta:
            return False
        meta[kind] = (start, end)

    start, end = meta[b"iinf"]
    count_size = 2 if content[start] == 0 else 4
    items = list(_boxes(content, start + 4 + count_size, end))
    if not 1 <= len(items) <= 2:  # the picture and its transparency
        return False
    for _, start, _ in items:
        # An item entry (version 2): version and flags, id, protection, then its type.
        if content[start] != 2 or content[start + 8 : start + 12] != b"av01":
            return False

    for kind, start, end in _boxes(content, *meta[b"iprp"]):
        if kind == b"ipco":
            if any(
                name not in _PROPERTIES for name, _, _ in _boxes(content, start, end)
            ):
                return False
        elif kind != b"ipma":
            return False

    return _filled(_extents(content, *meta[b"iloc"]), data_start, data_end)


def _boxes(content: bytes, at: int, end: int) -> Iterator[tuple[bytes, int, int]]:
    """Each box between two positions: its type, and where its contents start and end."""
    while at < end:
        size = int.from_bytes(content[at : at + 4], "big")
        # Sizes 0 ("to the end") and 1 ("a longer size follows") are not used for pictures of this size.
        if size < 8 or at + size > end:
            raise ValueError("Not a box")
        yield content[at + 4 : at + 8], at + 8, at + size
        at += size


def _extents(content: bytes, at: int, end: int) -> list[tuple[int, int]]:
    """Where the file keeps the data of its items, as (start, length)."""
    version = content[at]
    if version > 2:
        raise ValueError("Unknown item locations")
    sizes = content[at + 4 : at + 6]
    offset_size, length_size = sizes[0] >> 4, sizes[0] & 15
    base_size, index_size = sizes[1] >> 4, sizes[1] & 15 if version else 0
    at += 6

    def number(size: int) -> int:
        nonlocal at
        if at + size > end:
            raise ValueError("Cut short")
        value = int.from_bytes(content[at : at + size], "big")
        at += size
        return value

    wide = 4 if version == 2 else 2
    extents = []
    for _ in range(number(wide)):
        number(wide)  # the item's id
        if version and number(2) & 15:
            raise ValueError("Data kept somewhere else")
        number(2)  # which file: always this one
        base = number(base_size)
        for _ in range(number(2)):
            number(index_size)
            start = base + number(offset_size)
            extents.append((start, number(length_size)))
    return extents


def _filled(extents: list[tuple[int, int]], start: int, end: int) -> bool:
    """Whether these cover everything from ``start`` to ``end``, with no gap."""
    for at, length in sorted(extents):
        if at != start:
            return False
        start += length
    return start == end
