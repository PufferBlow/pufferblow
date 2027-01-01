"""A picture the client has already converted is stored as it is, and only when nothing else is in it."""

import io

import pytest
from fastapi import UploadFile
from PIL import Image

from pufferblow.core.bootstrap import api_initializer
from pufferblow.storage.avif import holds_only_a_picture
from pufferblow.storage.images import MAX_DIMENSION, UnusableImage, prepare_image

SECRET = b"CanaryCam"


def avif(size=(300, 200), mode="RGB", quality=60, **options) -> bytes:
    picture = Image.effect_noise(size, 40).convert(mode)
    if mode == "RGBA":
        picture.putalpha(Image.linear_gradient("L").resize(size))
    output = io.BytesIO()
    picture.save(output, format="AVIF", quality=quality, **options)
    return output.getvalue()


def camera_exif(orientation: int = 1) -> Image.Exif:
    exif = Image.Exif()
    exif[0x010F] = SECRET.decode()
    exif[0x0112] = orientation
    return exif


@pytest.mark.parametrize("mode", ["RGB", "RGBA"])
def test_a_finished_picture_is_kept_byte_for_byte(mode):
    finished = avif(mode=mode)
    assert prepare_image(finished, prefer_avif=True)[:2] == (finished, None)


@pytest.mark.parametrize(
    "extra",
    [
        {"exif": camera_exif()},
        {"xmp": b"<x>CanaryCam</x>"},
        {"exif": camera_exif(orientation=6)},
    ],
)
def test_metadata_still_gets_it_saved_again(extra):
    sent = avif(**extra)
    assert SECRET in sent or "xmp" not in extra
    stored, *_ = prepare_image(sent, prefer_avif=True)
    assert stored != sent and SECRET not in stored


def box(kind: bytes, content: bytes) -> bytes:
    return (len(content) + 8).to_bytes(4, "big") + kind + content


def test_bytes_nothing_refers_to_are_not_kept():
    clean = avif()
    at = clean.index(b"mdat") - 4
    padded = clean[:at] + box(b"mdat", clean[at + 8 :] + SECRET)
    for sent in (clean + SECRET, clean + box(b"free", SECRET), padded):
        assert not holds_only_a_picture(sent)
        stored, *_ = prepare_image(sent, prefer_avif=True)
        assert SECRET not in stored


@pytest.mark.parametrize("length", [0, 7, 30, 100, 250])
def test_a_file_cut_short_is_not_a_picture(length):
    assert not holds_only_a_picture(avif()[:length])


def test_a_damaged_picture_is_refused_or_saved_again():
    finished = avif()
    at = finished.index(b"mdat") + 4
    damaged = finished[:at] + b"\xff" * (len(finished) - at)
    with pytest.raises(UnusableImage):
        prepare_image(damaged, prefer_avif=True)


def test_one_that_is_too_large_is_saved_again():
    stored, *_ = prepare_image(avif(size=(MAX_DIMENSION + 400, 100)), prefer_avif=True)
    assert max(Image.open(io.BytesIO(stored)).size) == MAX_DIMENSION

    heavy = avif(quality=100, subsampling="4:4:4")
    assert len(heavy) > 300 * 200 * 0.5 + 4096
    assert len(prepare_image(heavy, prefer_avif=True)[0]) < len(heavy)


async def test_it_is_uploaded_under_its_own_name_and_stored_as_avif(
    client, account, monkeypatch
):
    """`avif` is not among the types a server allows by default; the picture it was made from is."""
    finished = avif()

    async def upload(name):
        file = UploadFile(io.BytesIO(finished), filename=name)
        return await api_initializer.storage_manager.upload_file(
            file=file, user_id=account.user_id, reference_type="message_attachment"
        )

    # Its preview comes from the one time it is read.
    monkeypatch.delattr(
        api_initializer.storage_manager.__class__, "_generate_lqip_bytes"
    )
    url, _, filename, mime_type, size = await upload("SPOILER_photo.jpg")
    preview = client.get(f"{url}?variant=lqip")
    assert preview.headers["content-type"] == "image/webp"
    assert max(Image.open(io.BytesIO(preview.content)).size) == 32
    assert (filename, mime_type) == ("SPOILER_photo.avif", "image/avif")
    assert size == len(finished)

    info = client.get("/api/v1/system/server-info").json()["server_info"]
    assert info["takes_finished_avif"] is True
