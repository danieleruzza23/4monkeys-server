"""L'immagine di un avviso: decodificata e ricodificata dal server (D725f).

**Si ricodifica e non si controlla soltanto**: un file costruito apposta per il
decoder di un telefono passa ogni controllo sui primi byte. Ricodificato, al
telefono arriva solo quel che Pillow ha saputo disegnare. Escono anche i
metadati, GPS compreso.
"""

from __future__ import annotations

from io import BytesIO

from PIL import Image, ImageOps, UnidentifiedImageError

MAX_UPLOAD_BYTES = 2 * 1024 * 1024
MAX_SIDE_IN = 4096
MAX_SIDE_OUT = 1600
JPEG_QUALITY = 85

# Contro le bombe di decompressione: oltre questa soglia Pillow solleva.
# Nessun altro modulo del server usa Pillow, quindi la soglia globale e' questa.
Image.MAX_IMAGE_PIXELS = MAX_SIDE_IN * MAX_SIDE_IN

_JPEG = b"\xff\xd8\xff"
_PNG = b"\x89PNG\r\n\x1a\n"


class BadImage(ValueError):
    """L'immagine non si pubblica; il messaggio e' il motivo."""


def _on_white(image: Image.Image) -> Image.Image:
    """Il JPEG non ha trasparenza: i pixel trasparenti si posano sul bianco,
    o mostrerebbero l'RGB nascosto (spesso nero)."""
    if image.mode in ("RGBA", "LA") or (image.mode == "P" and "transparency" in image.info):
        rgba = image.convert("RGBA")
        canvas = Image.new("RGBA", rgba.size, (255, 255, 255, 255))
        return Image.alpha_composite(canvas, rgba).convert("RGB")
    return image.convert("RGB")


def reencode(data: bytes) -> bytes:
    if len(data) > MAX_UPLOAD_BYTES:
        raise BadImage("too_big")
    if not data.startswith((_JPEG, _PNG)):
        raise BadImage("not_jpeg_or_png")
    try:
        with Image.open(BytesIO(data)) as probe:
            if probe.format not in ("JPEG", "PNG"):
                raise BadImage("not_jpeg_or_png")
            width, height = probe.size
            if width > MAX_SIDE_IN or height > MAX_SIDE_IN:
                raise BadImage("too_large")
            probe.load()
            image = _on_white(ImageOps.exif_transpose(probe))
    except BadImage:
        raise
    except (
        UnidentifiedImageError,
        OSError,
        Image.DecompressionBombError,
        ValueError,
        # Un PNG col CRC rotto (`SyntaxError`), un EXIF storto in
        # `exif_transpose` (`KeyError`, `TypeError`): un file guasto e' un
        # rifiuto, non un 500.
        SyntaxError,
        KeyError,
        TypeError,
    ) as error:
        raise BadImage("unreadable") from error

    image.thumbnail((MAX_SIDE_OUT, MAX_SIDE_OUT))
    out = BytesIO()
    # Nessun `exif=`: Pillow non copia i metadati se non glieli si passa.
    image.save(out, format="JPEG", quality=JPEG_QUALITY)
    return out.getvalue()
