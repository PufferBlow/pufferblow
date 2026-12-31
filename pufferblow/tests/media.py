"""Small real media files for tests."""

import io
import subprocess
from pathlib import Path

import imageio_ffmpeg
from PIL import Image


def tiny_mp4(folder: Path) -> bytes:
    """A second of video that ffmpeg (and so the server) can read."""
    path = folder / "tiny.mp4"
    subprocess.run(
        [
            imageio_ffmpeg.get_ffmpeg_exe(),
            *("-y", "-f", "lavfi", "-i", "testsrc=size=64x48:rate=5:duration=1"),
            str(path),
        ],
        check=True,
        capture_output=True,
    )
    return path.read_bytes()


def tiny_png(colour: str = "red") -> bytes:
    """A small picture; a different colour gives a different file."""
    buffer = io.BytesIO()
    Image.new("RGB", (16, 16), colour).save(buffer, "PNG")
    return buffer.getvalue()
