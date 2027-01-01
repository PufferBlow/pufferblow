"""What is stored of a picture: no camera metadata, a sensible size, and AVIF where it is smaller."""

import io

import pytest
from PIL import Image

from pufferblow.storage.images import MAX_DIMENSION, UnusableImage, prepare_image

SECRET = b"CanaryCam"
GPS_TAG, MAKE_TAG, ORIENTATION_TAG = 0x8825, 0x010F, 0x0112


def picture(kind: str, size=(64, 32), mode="RGB", **options) -> bytes:
    output = io.BytesIO()
    Image.effect_noise(size, 80).convert(mode).save(output, format=kind, **options)
    return output.getvalue()


def camera_exif(orientation: int = 1) -> Image.Exif:
    exif = Image.Exif()
    exif[MAKE_TAG] = SECRET.decode()
    exif[ORIENTATION_TAG] = orientation
    exif.get_ifd(GPS_TAG)[1] = "N"
    return exif


def opened(content: bytes) -> Image.Image:
    return Image.open(io.BytesIO(content))


@pytest.mark.parametrize("kind", ["JPEG", "PNG", "WEBP", "AVIF"])
@pytest.mark.parametrize("prefer_avif", [False, True])
def test_camera_metadata_is_not_kept(kind, prefer_avif):
    original = picture(kind, exif=camera_exif(), xmp=b"<x>CanaryCam</x>")
    assert SECRET in original

    stored, *_ = prepare_image(original, prefer_avif=prefer_avif)

    assert SECRET not in stored
    assert not opened(stored).getexif()


def test_a_comment_is_not_kept():
    stored, *_ = prepare_image(picture("JPEG", comment=SECRET), prefer_avif=True)
    assert SECRET not in stored


def test_a_rotated_photo_stays_upright():
    stored, *_ = prepare_image(
        picture("JPEG", exif=camera_exif(orientation=6)), prefer_avif=False
    )
    assert opened(stored).size == (32, 64)


@pytest.mark.parametrize("mode", ["RGB", "P"])
def test_a_large_picture_is_scaled_down(mode):
    stored, *_ = prepare_image(
        picture("PNG", size=(4000, 1000), mode=mode), prefer_avif=False
    )
    assert opened(stored).size == (MAX_DIMENSION, MAX_DIMENSION // 4)


def test_avif_is_used_when_it_is_smaller():
    original = picture("PNG", size=(400, 400))
    stored, extension, _ = prepare_image(original, prefer_avif=True)
    assert extension == "avif" and opened(stored).format == "AVIF"
    assert len(stored) < len(original)


def test_transparency_survives():
    output = io.BytesIO()
    Image.new("RGBA", (200, 200), (255, 0, 0, 0)).save(output, format="PNG")
    stored, *_ = prepare_image(output.getvalue(), prefer_avif=True)
    assert opened(stored).convert("RGBA").getpixel((0, 0))[3] == 0


def test_a_phone_photo_with_a_second_picture_is_not_taken_for_an_animation():
    frame = Image.new("RGB", (3000, 2000), "blue")
    output = io.BytesIO()
    frame.save(
        output,
        format="MPO",
        save_all=True,
        append_images=[frame.copy()],
        exif=camera_exif(),
    )
    assert opened(output.getvalue()).format == "MPO"

    stored, *_ = prepare_image(output.getvalue(), prefer_avif=False)

    assert opened(stored).format == "JPEG"
    assert max(opened(stored).size) == MAX_DIMENSION
    assert SECRET not in stored


def animation(size) -> bytes:
    frames = [Image.new("RGB", size, colour) for colour in ("red", "green")]
    output = io.BytesIO()
    frames[0].save(output, format="GIF", save_all=True, append_images=frames[1:])
    return output.getvalue()


def test_an_animation_is_stored_as_it_is():
    original = animation((32, 32))
    assert prepare_image(original, prefer_avif=True) == (original, None, None)


@pytest.mark.parametrize(
    "content", [b"not a picture", animation((MAX_DIMENSION + 1, 8))]
)
def test_what_cannot_be_stored_is_refused(content):
    with pytest.raises(UnusableImage):
        prepare_image(content, prefer_avif=True)


@pytest.mark.parametrize("prefer_avif", [False, True])
def test_a_preview_comes_with_the_picture(prefer_avif):
    output = io.BytesIO()
    half = Image.new("RGBA", (400, 200), (255, 0, 0, 255))
    half.paste((0, 0, 0, 0), (200, 0, 400, 200))
    half.save(output, format="PNG")

    preview = opened(prepare_image(output.getvalue(), prefer_avif=prefer_avif).preview)

    assert (preview.format, preview.size) == ("WEBP", (32, 16))
    red, white = (preview.convert("RGB").getpixel((x, 8)) for x in (4, 28))
    assert red[0] > 200 and red[1] < 60
    assert min(white) > 240
