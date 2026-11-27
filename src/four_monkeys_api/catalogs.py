"""Quali pacchetti sono pubblicati, dove stanno e con che impronta (D272).

**L'indice, non i pacchetti.** Il server API dice *quali zone esistono, di che
tipo, quanto pesano, a che URL stanno e con che impronta*; i byte stanno
altrove — un `.pmtiles` di una regione sta sulle centinaia di megabyte, non
entra in una tabella e FastAPI non e' un CDN (D272a).

**Non c'e' nessuna colonna che punti a un utente**, e non e' una
semplificazione da riempire piu' tardi: se un giorno servisse sapere chi ha
scaricato cosa, sarebbe il registro di chi va dove che D215 e D237 esistono per
evitare. Per la stessa ragione qui **non c'e' nessuna scrittura**: l'indice si
legge e basta.

**L'impronta sta qui e non accanto al file** (D272c): un'impronta che viaggia
col pacchetto che dovrebbe verificare non verifica niente. Il device la legge
da questa risposta e la controlla **prima** di importare, come lo script dei
tile fa col binario di Planetiler (D65) e per la stessa ragione — un catalogo
scaricato entra nel database dell'app.

Il listino lo compila l'Admin. Finche' `apps/admin` non esiste (F7) sta
nell'ambiente, **lo stesso precedente di `refuges.py` (D196) e `upgrades.py`
(D275)**: il giorno che la console arriva, `published()` diventa una lettura dal
database e il resto non cambia.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING

from .config import ENV_FILE, read_env_file

if TYPE_CHECKING:  # pragma: no cover - solo per i tipi
    from .store import Store

#: I tipi di pacchetto che questa versione del server sa pubblicare.
#:
#: Gli stessi nomi che l'app usa nel suo `PackageKind` (D271) piu' `gear`
#: (D303) e `icons` (D310), e **devono coincidere alla lettera**: sono nomi del
#: filo, e due elenchi che divergono fanno rifiutare pacchetti validi senza che
#: nessun test se ne accorga (`tools/check_wire_names.py`).
#:
#: `gear` e `icons` stanno **solo qui**: non hanno zona e non si scelgono dalla
#: schermata Database, quindi non sono valori di `PackageKind`.
#: `styles` (D643b) come `icons`: zona `global`, `dettaglio` = id dello stile.
KINDS = ("maps", "shelters", "routes", "gear", "icons", "showcase", "styles")

#: La zona con cui si pubblica quel che non ha una zona (D303, D310).
#:
#: Il catalogo dell'attrezzatura e il set di icone sono gli stessi ovunque, ma
#: ogni voce dell'indice e' identificata da zona e tipo: una zona vuota non si
#: scriverebbe. **Zona uguale, tipo diverso**: le due voci non si confondono
#: perche' la chiave le separa gia' (`key`).
GEAR_ZONE = "global"

#: Da dove si compila il listino senza rilasciare una versione.
#:
#: Una voce per riga, i campi separati da `|`, le righe da `,`:
#: `zona|tipo|dettaglio|versione|byte|url|sha256`. Il dettaglio e' vuoto dove
#: non serve. Sta nell'ambiente per la stessa ragione di `FOUR_MONKEYS_REFUGES`:
#: un pacchetto nuovo esce quando qualcuno lo genera, non quando si rilascia il
#: server.
_ENV = "FOUR_MONKEYS_CATALOGS"

#: Un'impronta SHA-256 in esadecimale: 64 cifre, niente altro.
_SHA256 = re.compile(r"^[0-9a-f]{64}$")

#: Gli schemi da cui un pacchetto puo' arrivare.
#:
#: **`https` e basta, e non e' pignoleria**: l'impronta dice che i byte sono
#: quelli attesi, non che nessuno abbia guardato quali zone si scaricano — e
#: quelle dicono dove uno va (D215). Un `http://` nel listino sarebbe una
#: svista che nessuno vede, quindi la riga si salta.
_SCHEMES = ("https://",)


#: L'id di uno stile (D643): **la stessa regex dell'app** (`style_spec.dart`),
#: confrontata da `tools/check_wire_names.py`. Comincia con una lettera: in
#: `/upgrades` `styles:global:1984:3` si leggerebbe zona:versione:byte.
STYLE_ID = re.compile(r"^[a-z][a-z0-9-]{0,39}$")


def style_shape_ok(zone: str, kind: str, detail: str | None) -> bool:
    """Uno stile si pubblica in zona `global` col suo id nel dettaglio (D646).

    **Il server e' l'autorita'** (S1): una voce storta andrebbe a ogni telefono,
    che la rifiuterebbe solo dopo averla scaricata. Gli altri tipi passano.
    """
    if kind != "styles":
        return True
    return zone == GEAR_ZONE and detail is not None and STYLE_ID.match(detail) is not None


@dataclass(frozen=True)
class Package:
    """Un pacchetto pubblicato, come lo si annuncia."""

    zone: str
    kind: str
    version: str
    url: str
    sha256: str
    detail: str | None = None
    bytes_: int | None = None

    @property
    def key(self) -> tuple[str, str, str | None]:
        """Cosa identifica questa voce: zona, tipo e dettaglio."""
        return (self.zone, self.kind, self.detail)


def _entry(chunk: str) -> Package | None:
    """Legge una riga del listino, o `None` se non si sta in piedi.

    **Salta invece di sollevare**, come `refuges.py` e `upgrades.py`: una riga
    storta non deve impedire al server di partire — gli altri pacchetti sono
    buoni, e un server fermo e' peggio di un pacchetto in meno.

    Quel che rende una riga inutilizzabile e' **il campo che serve a fidarsi**:
    senza impronta, o con un'impronta che non ha la forma di uno SHA-256, il
    device non potrebbe verificare niente — e un pacchetto che non si verifica
    non si annuncia, o l'unica difesa di D272c diventa facoltativa.
    """
    parts = [part.strip() for part in chunk.split("|")]
    if len(parts) < 7:
        return None

    zone, kind, detail, version, size, url, sha256 = parts[:7]

    if not zone or kind not in KINDS or not version:
        return None

    if not style_shape_ok(zone, kind, detail or None):
        return None

    if not url.startswith(_SCHEMES):
        return None

    sha256 = sha256.lower()
    if not _SHA256.match(sha256):
        return None

    try:
        bytes_ = int(size) if size else None
    except ValueError:
        bytes_ = None

    return Package(
        zone=zone,
        kind=kind,
        version=version,
        url=url,
        sha256=sha256,
        detail=detail or None,
        bytes_=bytes_,
    )


def seed_from_env(env: Mapping[str, str] | None = None) -> list[Package]:
    """Il seme: quel che dice l'ambiente, letto **una volta sola** (D404).

    Il `.env` vale anche qui, non solo per `Settings`: **una variabile che si
    puo' scrivere in due posti e ne funziona uno solo non da' errore, da' un
    listino vuoto** — e un listino vuoto e' indistinguibile da «non c'e' niente
    pubblicato» (D327). L'ambiente vince sul file: chi lo esporta per una prova
    sta scavalcando apposta.
    """
    source = {**read_env_file(Path.cwd() / ENV_FILE), **os.environ} if env is None else env

    found: dict[tuple[str, str, str | None], Package] = {}
    for chunk in source.get(_ENV, "").split(","):
        entry = _entry(chunk)
        if entry is not None:
            # A parita' di chiave vince **l'ultima riga**: chi corregge una voce
            # la riscrive in fondo senza dover cercare quella vecchia.
            found[entry.key] = entry
    return list(found.values())


def seed(store: Store, now: datetime, env: Mapping[str, str] | None = None) -> int:
    """Semina il listino se e' vuoto, e torna quante voci ha scritto.

    **A listino pieno non fa niente e non e' un errore**: e' il caso normale dal
    secondo avvio in poi (D403).
    """
    return store.seed_catalog(
        [
            {
                "zone": p.zone,
                "kind": p.kind,
                "detail": p.detail,
                "version": p.version,
                "url": p.url,
                "sha256": p.sha256,
                "bytes": p.bytes_,
            }
            for p in seed_from_env(env)
        ],
        now,
    )


def published(store: Store) -> list[Package]:
    """Tutto quel che e' pubblicato, adesso.

    **Ordinato**, e non per estetica: due server con lo stesso listino devono
    rispondere la stessa cosa, o un client che confronta due risposte vedrebbe
    una differenza dove non ce n'e'.
    """
    found = [
        Package(
            zone=str(row["zone"]),
            kind=str(row["kind"]),
            version=str(row["version"]),
            url=str(row["url"]),
            sha256=str(row["sha256"]),
            detail=None if row["detail"] is None else str(row["detail"]),
            bytes_=row["bytes"],  # type: ignore[arg-type]
        )
        for row in store.catalog_packages()
    ]
    return sorted(found, key=lambda p: (p.zone, p.kind, p.detail or ""))


#: Lo stile dentro l'app (D643b): una carta che lo porta non ne porta nessuno.
STANDARD_STYLE = "standard"


def published_styles(store: Store) -> frozenset[str]:
    """Gli id degli stili pubblicati adesso: l'elenco chiuso di D643g."""
    return frozenset(
        package.detail
        for package in published(store)
        if package.kind == "styles" and package.detail is not None
    )


def card_style(value: str | None, styles: frozenset[str]) -> str | None:
    """Lo stile di una carta Community, sull'elenco chiuso (D643g).

    L'elenco e' **quel che e' pubblicato adesso** (`styles`, dettaglio = id).
    Uno stile ritirato o mai pubblicato **non fa rifiutare la carta**: diventa
    `None`, cioe' Standard — una carta ferma per uno stile tolto sarebbe chi
    sfoglia punito per una scelta della console. Si applica in scrittura **e**
    in lettura: in mezzo uno stile puo' essere ritirato.
    """
    if value is None or value == STANDARD_STYLE:
        return None
    return value if value in styles else None


def for_zone(zone: str, store: Store) -> list[Package]:
    """Quel che e' pubblicato per una zona sola.

    La schermata Database si sceglie **una zona alla volta** (D271), e chiedere
    l'indice intero per mostrarne una vorrebbe dire scaricare tutto il listino
    a ogni sfoglio.
    """
    wanted = zone.strip()
    return [package for package in published(store) if package.zone == wanted]
