"""File-type detection used for uploads: the signature fallback and the choice between detectors."""

import sys

import pytest

from pufferblow.storage import mime
from pufferblow.storage.mime import SignatureMimeDetector, create_mime_detector


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (b"\x89PNG\r\n\x1a\n" + b"\x00" * 8, "image/png"),
        (b"\xff\xd8\xff\xe0" + b"\x00" * 12, "image/jpeg"),
        (b"GIF89a" + b"\x00" * 10, "image/gif"),
        (b"GIF87a" + b"\x00" * 10, "image/gif"),
        (b"%PDF-1.7\n", "application/pdf"),
        (b"PK\x03\x04" + b"\x00" * 12, "application/zip"),
        (b"OggS" + b"\x00" * 12, "audio/ogg"),
        (b"ID3\x03" + b"\x00" * 12, "audio/mpeg"),
        (b"fLaC" + b"\x00" * 12, "audio/flac"),
        (b"RIFF\x00\x00\x00\x00WEBPVP8 ", "image/webp"),
        (b"RIFF\x00\x00\x00\x00WAVEfmt ", "audio/wav"),
        (b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 8, "video/mp4"),
        (b"\x00\x00\x00\x1cftypavif" + b"\x00" * 16, "image/avif"),
        (b"\x00\x00\x00\x18ftypmif1\x00\x00\x00\x00avif" + b"\x00" * 4, "image/avif"),
        (b"\x1aE\xdf\xa3" + b"\x00" * 12, "video/webm"),
    ],
)
def test_the_signature_detector_recognises_common_upload_types(content, expected):
    assert SignatureMimeDetector().from_buffer(content) == expected


def test_plain_text_is_text_and_other_bytes_are_octet_stream():
    detector = SignatureMimeDetector()

    assert detector.from_buffer("héllo wörld\n".encode()) == "text/plain"
    assert (
        detector.from_buffer(b"\x80\x81\x82\xff\xfe binary")
        == "application/octet-stream"
    )


def test_an_empty_buffer_does_not_crash():
    assert SignatureMimeDetector().from_buffer(b"") == "text/plain"


def test_a_png_extension_cannot_make_other_bytes_an_image():
    """Detection looks at the bytes, never the name, so a renamed file keeps its real type."""
    assert (
        SignatureMimeDetector().from_buffer(b"MZ\x90\x00 this is an executable")
        != "image/png"
    )


def test_the_fallback_is_used_when_libmagic_cannot_load(monkeypatch):
    monkeypatch.setitem(
        sys.modules, "magic", None
    )  # makes `import magic` raise ImportError

    assert isinstance(create_mime_detector(), SignatureMimeDetector)


def test_the_fallback_is_used_when_an_msys_libmagic_would_crash_windows(monkeypatch):
    monkeypatch.setattr(mime, "_libmagic_would_crash", lambda: True)

    assert isinstance(create_mime_detector(), SignatureMimeDetector)


def test_the_crash_check_is_off_outside_windows(monkeypatch):
    monkeypatch.setattr(mime.sys, "platform", "linux")

    assert mime._libmagic_would_crash() is False


@pytest.mark.parametrize("library", ["msys-magic-1.dll", "cygmagic-1.dll"])
def test_an_msys_or_cygwin_libmagic_on_windows_is_treated_as_crashing(
    monkeypatch, library
):
    monkeypatch.setattr(mime.sys, "platform", "win32")
    monkeypatch.setattr(
        mime.importlib.util,
        "find_spec",
        lambda name: type("S", (), {"origin": "/nowhere/magic/__init__.py"})(),
    )
    monkeypatch.setattr(
        mime, "_first_windows_libmagic", lambda: f"C:/Git/usr/bin/{library}"
    )

    assert mime._libmagic_would_crash() is True


def test_a_native_libmagic_on_windows_is_fine(monkeypatch):
    monkeypatch.setattr(mime.sys, "platform", "win32")
    monkeypatch.setattr(
        mime.importlib.util,
        "find_spec",
        lambda name: type("S", (), {"origin": "/nowhere/magic/__init__.py"})(),
    )
    monkeypatch.setattr(
        mime, "_first_windows_libmagic", lambda: "C:/Windows/System32/libmagic-1.dll"
    )

    assert mime._libmagic_would_crash() is False
