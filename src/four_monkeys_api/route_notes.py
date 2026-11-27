"""Le annotazioni di una via (D891): testo che arriva da un telefono e va su
quelli di tutti, quindi **si pulisce qui**, non dove si mostra.

Quel che resta e' testo semplice con i tre segni delle note (D783): `- `,
`1. `, `###### `. Niente markup, niente caratteri di controllo o invisibili:
il telefono lo mostra come testo, ma un client di domani che lo mettesse in
una pagina web non deve trovarci un `<script>`.
"""

from __future__ import annotations

import re
import unicodedata

#: Tetto dopo la pulizia (D891).
NOTE_MAX_CHARS = 500

#: Righe al massimo: 500 caratteri a capo uno per riga riempirebbero la carta.
NOTE_MAX_LINES = 20

#: Annotazioni tenute per via: una nuova scaccia la piu' vecchia.
NOTES_PER_ROUTE = 3

#: Invii al giorno per account: senza, uno solo riscriverebbe una via intera.
NOTES_PER_DAY = 5

_TAG = re.compile(r"<[^>]*>")
_BLANKS = re.compile(r"\n{3,}")


def clean_note(text: str) -> str:
    """Il testo come si conserva: vuoto se non resta niente da leggere."""
    text = unicodedata.normalize("NFC", text.replace("\r\n", "\n").replace("\r", "\n"))
    # Prima i tag interi, poi qualunque `<` o `>` rimasto: un tag spezzato a
    # meta' (`<scr` + `ipt>`) non deve sopravvivere a meta'.
    text = _TAG.sub("", text).replace("<", "").replace(">", "")
    # Controllo (Cc) e formato (Cf: zero-width, inversioni bidi) fuori; l'a
    # capo resta, la tabulazione diventa spazio.
    text = "".join(
        " " if ch == "\t" else ch
        for ch in text
        if ch == "\n" or ch == "\t" or unicodedata.category(ch) not in ("Cc", "Cf")
    )
    lines = [line.rstrip() for line in text.split("\n")]
    text = _BLANKS.sub("\n\n", "\n".join(lines[:NOTE_MAX_LINES])).strip()
    return text
