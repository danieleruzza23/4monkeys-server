"""Le vetrine: cosa e' un link accettabile, e quali sono le cinque (D440, D412).

**La validazione sta qui e non nella rotta** perche' e' una regola del dominio,
non della richiesta: **un link e' l'unica cosa che una vetrina fa davvero**
(D412c), e chi lo scrive nel database decide cosa ogni telefono aprira'.
"""

from __future__ import annotations

import posixpath
from urllib.parse import urlparse

#: Le cinque vetrine. **Gli stessi nomi di `CommunityMore` sul device**: un
#: elenco parallelo si separerebbe dal primo alla prima aggiunta.
KINDS: frozenset[str] = frozenset({"tips", "courses", "library", "news", "products"})


#: I formati che una vetrina sa disegnare. **Gli stessi di `ShowcasePackage`
#: sul device**: quel che il server accetta di servire e quel che l'app sa
#: aprire sono lo stesso elenco, e due copie divergerebbero alla prima aggiunta.
#:
#: **Niente SVG**: le immagini di una vetrina sono fotografie e copertine, e un
#: SVG e' un documento che si esegue.
IMAGE_EXTENSIONS: frozenset[str] = frozenset({".jpg", ".jpeg", ".png", ".webp"})


class BadLink(ValueError):
    """Il link non e' apribile, e non si pubblica."""


class BadImageName(ValueError):
    """Il nome non e' un file che questa vetrina possa servire."""


def check_image_name(raw: str) -> str:
    """Il nome del file, validato. Solleva [BadImageName] se non lo e'.

    **Si valida in uscita e non solo entrando** (D455b): il nome arriva dal
    database, cioe' da chi ha pubblicato, e finisce in un `join` con la
    cartella delle immagini. `../../4monkeys.sqlite3` e' un nome che
    qualcuno puo' scrivere, e servito cosi' consegnerebbe il database a
    chiunque conosca la rotta.

    **Elenco positivo, e non si prova a ripulire un nome storto**: un nome che
    non e' `qualcosa.jpg` e basta **non e' un nome che questa vetrina usa**, e
    correggerlo vorrebbe dire indovinare cosa intendeva chi l'ha scritto.
    Stessa regola dei nomi delle entry sul device (D443d), e vale qui **anche
    se vale li'** — una difesa in un posto solo e' una difesa che qualcuno
    dimentichera'.
    """
    name = raw.strip()
    if not name:
        raise BadImageName("empty_name")

    # Nessun separatore, in nessuna delle due convenzioni: le immagini stanno
    # tutte nella stessa cartella, quindi un nome con dentro un percorso non e'
    # una struttura da ricreare — e' un nome che non ci si aspetta.
    if "/" in name or "\\" in name:
        raise BadImageName("has_separator")

    # `.` e `..` non sono nomi di file: sono modi di dire «un'altra cartella».
    if name in (".", ".."):
        raise BadImageName("not_a_name")

    # Windows: `C:foto.jpg` non ha separatori ma non e' relativo alla cartella
    # che crediamo. Vale anche su un server Linux: il nome puo' arrivare da un
    # database copiato da altrove.
    if ":" in name:
        raise BadImageName("has_drive")

    # Dopo tutti i controlli, il nome deve restare se stesso: se `normpath` lo
    # cambia, dentro c'era qualcosa che non era un nome.
    if posixpath.normpath(name) != name:
        raise BadImageName("not_normal")

    extension = posixpath.splitext(name)[1].lower()
    if extension not in IMAGE_EXTENSIONS:
        raise BadImageName("bad_extension")

    # Una sola estensione (`.jpg`) e' un file senza nome: non corrisponderebbe
    # a nessuna voce, e si leggerebbe come nome vuoto.
    if not posixpath.splitext(name)[0]:
        raise BadImageName("no_stem")

    return name


def check_link(raw: str) -> str:
    """Il link, ripulito. Solleva [BadLink] se non e' apribile.

    **Stessa regola di `normaliseLink` sul device**, e vale scrivendo e non
    leggendo (D440b): validarlo solo dove si apre vorrebbe dire fidarsi che ogni
    futuro lettore — un'altra app, il web, un export — rifaccia lo stesso
    controllo. Uno solo che se lo dimentichi, e il `javascript:` pubblicato da
    console arriva a schermo.

    **Nessuno schema implicito**: sul device un indirizzo senza schema prende
    `https://`, perche' li' lo scrive una persona di fretta. Qui lo scrive un
    Admin in un modulo, e indovinare cosa intendeva e' come si pubblica il link
    sbagliato senza che nessuno se ne accorga.
    """
    text = raw.strip()
    if not text:
        raise BadLink("empty_link")

    parsed = urlparse(text)
    if parsed.scheme not in ("http", "https"):
        raise BadLink("bad_scheme")

    # L'host deve reggere da solo: `urlparse` accetta volentieri una frase e ne
    # fa un percorso. Un punto e nessuno spazio e' il minimo che distingue un
    # nome di dominio da due parole.
    host = parsed.hostname or ""
    if not host or " " in host or "." not in host:
        raise BadLink("bad_host")

    return text
