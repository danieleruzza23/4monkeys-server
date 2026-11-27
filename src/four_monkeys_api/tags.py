"""La forma unica di un tag (utente, rifugio, azienda).

Modulo senza dipendenze: lo importano `store`, `roles` e le app.
"""

from __future__ import annotations


def tag_key(raw: str) -> str:
    """Un tag come lo tengono registri e utenti: senza `@`, minuscolo."""
    return raw.strip().lstrip("@").lower()
