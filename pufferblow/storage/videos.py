"""Take metadata (location, device, dates) out of a video before it is stored.

ffmpeg copies the picture and sound into a new file without re-encoding them. It comes with the
``imageio-ffmpeg`` package, so there is nothing to install on the system.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import imageio_ffmpeg
from loguru import logger

# type of video -> (how ffmpeg reads it, file extension it writes)
_CONTAINERS = {
    "video/mp4": ("mov", "mp4"),
    "video/quicktime": ("mov", "mov"),
    "video/webm": ("matroska", "webm"),
    "video/x-matroska": ("matroska", "mkv"),
    "video/x-msvideo": ("avi", "avi"),
}
_TIMEOUT_SECONDS = 120


class UnusableVideo(ValueError):
    """The video cannot be read, so its metadata cannot be removed."""


def strip_video_metadata(source: Path, mime_type: str) -> Path:
    """A copy of ``source``, beside it, with the same picture and sound and nothing that says where they came from."""
    if mime_type not in _CONTAINERS:
        raise UnusableVideo("This video format is not accepted.")
    reader, extension = _CONTAINERS[mime_type]

    target = source.with_name(f"clean.{extension}")
    command = [
        imageio_ffmpeg.get_ffmpeg_exe(),
        "-nostdin",
        *("-loglevel", "error"),
        # The upload is untrusted: read it only as what it claims to be, and open nothing else.
        *("-protocol_whitelist", "file"),
        *("-f", reader, "-i", str(source)),
        # Picture, sound and subtitles only. Data tracks (such as a phone's location track) are left.
        *("-map", "0:V?", "-map", "0:a?", "-map", "0:s?"),
        *("-c", "copy", "-map_metadata", "-1", "-map_chapters", "-1"),
        # No timestamps or random ids, so the same upload always gives the same file.
        *("-fflags", "+bitexact"),
        str(target),
    ]
    try:
        subprocess.run(
            command, check=True, capture_output=True, timeout=_TIMEOUT_SECONDS
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        logger.info("Could not read an uploaded video: {}", exc)
        raise UnusableVideo("Invalid video file") from exc
    return target
