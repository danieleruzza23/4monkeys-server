"""L'immagine di un avviso arriva ricodificata, senza metadati (D725f)."""

from __future__ import annotations

from io import BytesIO

import pytest
from PIL import Image

from four_monkeys_api.announcement_image import MAX_UPLOAD_BYTES, BadImage, reencode


def _jpeg(size=(800, 600), exif: bool = False) -> bytes:
    out = BytesIO()
    image = Image.new("RGB", size, (200, 30, 30))
    if exif:
        meta = Image.Exif()
        meta[0x010F] = "Fotocamera di prova"
        image.save(out, format="JPEG", exif=meta.tobytes())
    else:
        image.save(out, format="JPEG")
    return out.getvalue()


def _png(size=(300, 300)) -> bytes:
    out = BytesIO()
    Image.new("RGBA", size, (0, 0, 255, 128)).save(out, format="PNG")
    return out.getvalue()


def test_un_jpeg_esce_jpeg_senza_metadati() -> None:
    out = reencode(_jpeg(exif=True))
    with Image.open(BytesIO(out)) as image:
        assert image.format == "JPEG"
        assert dict(image.getexif()) == {}


def test_un_png_esce_jpeg() -> None:
    with Image.open(BytesIO(reencode(_png()))) as image:
        assert image.format == "JPEG"


def test_un_png_trasparente_esce_bianco() -> None:
    out = BytesIO()
    Image.new("RGBA", (20, 20), (0, 0, 0, 0)).save(out, format="PNG")

    pixel = Image.open(BytesIO(reencode(out.getvalue()))).getpixel((10, 10))

    assert all(channel >= 245 for channel in pixel)


def test_il_lato_lungo_scende_a_1600() -> None:
    with Image.open(BytesIO(reencode(_jpeg(size=(3200, 1000))))) as image:
        assert max(image.size) == 1600


@pytest.mark.parametrize(
    ("data", "why"),
    [
        (b"GIF89a" + b"\0" * 100, "not_jpeg_or_png"),
        (b"\xff\xd8\xff" + b"\0" * 100, "unreadable"),
        (b"\xff\xd8\xff" + b"\0" * MAX_UPLOAD_BYTES, "too_big"),
    ],
    # Id esplicito: senza, pytest mette i byte nel nome e Windows rompe
    # l'ambiente (PYTEST_CURRENT_TEST > 32767 caratteri).
    ids=["not_jpeg_or_png", "unreadable", "too_big"],
)
def test_i_rifiuti(data: bytes, why: str) -> None:
    with pytest.raises(BadImage, match=why):
        reencode(data)


def test_troppo_grande_in_pixel() -> None:
    with pytest.raises(BadImage, match="too_large"):
        reencode(_png(size=(5000, 10)))
