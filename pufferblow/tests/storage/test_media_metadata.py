"""Animations and videos are stored without the metadata they arrived with."""

import io
import subprocess

import imageio_ffmpeg
import pytest
from PIL import Image

from pufferblow.storage.images import prepare_image
from pufferblow.storage.videos import UnusableVideo, strip_video_metadata

SECRET = b"CanaryCam"


def frames(content: bytes) -> list[tuple[int, tuple]]:
    """Each frame's duration and pixels, to show that nothing visible changed."""
    with Image.open(io.BytesIO(content)) as image:
        found = []
        for index in range(image.n_frames):
            image.seek(index)
            pixels = image.convert("RGBA").tobytes()
            found.append((image.info.get("duration"), pixels))
        return found


def animation(kind: str) -> bytes:
    pictures = [
        Image.new("RGB", (32, 24), colour) for colour in ("red", "lime", "blue")
    ]
    exif = Image.Exif()
    exif[0x010F] = SECRET.decode()
    metadata = {
        "GIF": {"comment": SECRET},
        "PNG": {"exif": exif},
        "WEBP": {"exif": exif, "xmp": b"<x>CanaryCam</x>", "lossless": True},
    }[kind]
    output = io.BytesIO()
    pictures[0].save(
        output,
        format=kind,
        save_all=True,
        append_images=pictures[1:],
        duration=[40, 80, 120],
        loop=0,
        **metadata,
    )
    return output.getvalue()


@pytest.mark.parametrize("kind", ["GIF", "PNG", "WEBP"])
def test_an_animation_loses_its_metadata_and_nothing_else(kind):
    original = animation(kind)
    assert SECRET in original

    stored, *_ = prepare_image(original, prefer_avif=True)

    assert SECRET not in stored
    assert frames(stored) == frames(original)
    with Image.open(io.BytesIO(stored)) as image:
        assert image.info.get("loop") == 0


def test_data_after_the_end_of_a_picture_is_dropped():
    stored, *_ = prepare_image(animation("GIF") + SECRET * 3, prefer_avif=False)
    assert stored.endswith(b"\x3b") and SECRET not in stored


def ffmpeg(*arguments) -> str:
    done = subprocess.run(
        [imageio_ffmpeg.get_ffmpeg_exe(), "-y", *arguments],
        capture_output=True,
        text=True,
    )
    return done.stderr


def video(folder, extension: str) -> bytes:
    path = folder / f"clip.{extension}"
    codecs = {"webm": ["-c:v", "libvpx", "-c:a", "libopus"]}.get(extension, [])
    ffmpeg(
        *("-f", "lavfi", "-i", "testsrc=size=64x48:rate=5:duration=1"),
        *("-f", "lavfi", "-i", "sine=duration=1"),
        *codecs,
        *("-metadata", "title=CanaryCam"),
        *("-metadata", "location=CanaryCam"),
        *("-metadata:s:v:0", "handler_name=CanaryCam"),
        str(path),
    )
    return path.read_bytes()


def stripped(folder, content: bytes, mime_type: str) -> bytes:
    """What is stored for an upload of ``content``."""
    source = folder / "upload"
    source.write_bytes(content)
    return strip_video_metadata(source, mime_type).read_bytes()


@pytest.mark.parametrize(
    "extension, mime_type",
    [
        ("mp4", "video/mp4"),
        ("mov", "video/quicktime"),
        ("webm", "video/webm"),
        ("avi", "video/x-msvideo"),
    ],
)
def test_a_video_loses_its_metadata(tmp_path, extension, mime_type):
    original = video(tmp_path, extension)
    assert SECRET in original

    stored = stripped(tmp_path, original, mime_type)

    assert SECRET not in stored
    (tmp_path / f"stored.{extension}").write_bytes(stored)
    described = ffmpeg("-i", str(tmp_path / f"stored.{extension}"))
    assert "Video:" in described and "Audio:" in described
    # The same upload gives the same file, so it is still only kept once.
    assert stripped(tmp_path, original, mime_type) == stored


def test_a_sideways_video_stays_sideways(tmp_path):
    video(tmp_path, "mp4")
    turned = tmp_path / "turned.mp4"
    ffmpeg(
        *("-display_rotation", "90", "-i", str(tmp_path / "clip.mp4")),
        *("-c", "copy", str(turned)),
    )
    stored = tmp_path / "stored.mp4"
    stored.write_bytes(stripped(tmp_path, turned.read_bytes(), "video/mp4"))
    assert "rotation of" in ffmpeg("-i", str(stored))


@pytest.mark.parametrize(
    "content, mime_type",
    [(b"not a video", "video/mp4"), (b"#EXTM3U\n/etc/passwd", "video/x-flv")],
)
def test_what_cannot_be_cleaned_is_refused(tmp_path, content, mime_type):
    with pytest.raises(UnusableVideo):
        stripped(tmp_path, content, mime_type)
