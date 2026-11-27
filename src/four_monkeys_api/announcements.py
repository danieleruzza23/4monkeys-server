"""Le regole degli avvisi della piattaforma che non sono il parser (D725)."""

from __future__ import annotations

import hashlib

from .announcement_markdown import parse


def content_digest(body_md: str, image_sha256: str | None) -> str:
    """L'impronta di quel che si approva: testo **e** immagine (D725a)."""
    return hashlib.sha256(
        body_md.encode("utf-8") + b"\n" + (image_sha256 or "").encode("ascii")
    ).hexdigest()


def problems_for(body_md: str, *, has_image: bool) -> list[str]:
    document = parse(body_md)
    problems = list(document.problems)
    if not has_image and any(block["type"] == "image" for block in document.blocks):
        problems.append("image_missing")
    return problems
