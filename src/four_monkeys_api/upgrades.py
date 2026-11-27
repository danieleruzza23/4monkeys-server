"""Che versione e' l'ultima, per l'app e per i pacchetti (D275).

Il device dice cosa ha, questo modulo dice cosa c'e' di piu' nuovo. **La
domanda non e' autenticata e non si trattiene**: legare l'elenco delle zone
scaricate a un account darebbe il registro di chi va dove che D215 e D237
esistono per evitare — le montagne che uno ha in tasca dicono dove va.

Per questo qui **non c'e' nessuna tabella e nessuna scrittura**: la richiesta
arriva, si confronta con un listino in memoria, e non ne resta niente. Non e'
una semplificazione da sostituire piu' avanti — e' la forma che rende vera la
riga sopra.

**Il listino della console vale anche qui** (D647): ogni voce pubblicata
(`catalogs.published`) e' una versione da confrontare, col soggetto del suo
tipo (`KIND_SUBJECT`). Uno stile, un set di icone o una mappa ripubblicati
accendono l'avviso senza toccare l'ambiente. `FOUR_MONKEYS_UPGRADES` resta per
quel che il listino non ha (l'app, le prove); a parita' di chiave vince il
listino.
"""

from __future__ import annotations

import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover - solo per i tipi
    from .catalogs import Package

#: I soggetti che questa versione del server sa confrontare.
#:
#: Un soggetto sconosciuto **non e' un errore**: e' un'app piu' nuova che chiede
#: di una cosa che questo server non pubblica ancora, e la risposta giusta e'
#: "di quello non ho niente", non un 422 che farebbe fallire tutto il giro.
SUBJECTS = ("app", "map", "catalog", "gear", "icons", "styles")

#: `gear` **non ha zona** (D303).
#:
#: Il catalogo dell'attrezzatura e' uno solo per tutti: un casco e' un casco in
#: Lombardia come in Slovenia. Per questo e' un soggetto suo e non una zona di
#: `catalog` — riusare quello con `zone` a `None` metterebbe due significati
#: nella stessa colonna, e il listino non saprebbe piu' dire quale dei due sta
#: leggendo. Nel listino si scrive senza zona: `gear::4:41234` non si legge, la
#: forma e' `gear:global:4:41234` con `global` al posto della zona.
GEAR_ZONE = "global"

#: Il set di icone sta nella stessa zona convenzionale di `gear` (D328).
#:
#: **Stessa zona, soggetto diverso**: la chiave e' a tre pezzi, quindi le due
#: voci non si coprono. *Cosa esiste* e *come si disegna* restano separate
#: (D305d), e lo **stile** del set viaggia nel dettaglio:
#: `icons:global:equip:v1`, `icons:global:target:v1` (D766).
ICONS_ZONE = GEAR_ZONE

#: Gli stili grafici (D643b): stessa zona, l'id nel dettaglio —
#: `styles:global:carta-matita:2`. **Un id comincia con una lettera**, o
#: `styles:global:1984:3` si leggerebbe zona:versione:byte.
STYLES_ZONE = GEAR_ZONE

#: Il set di icone che si assume senza contrassegno (D328): lo stesso
#: `defaultIconSet` dell'app (`check_wire_names.py`). Una voce `icons` del
#: listino senza dettaglio e' questo set, come un set installato senza `.set`.
DEFAULT_ICON_SET = "equip"

#: Il nome di `equip` prima di D766: lo mandano i telefoni con l'app vecchia e
#: lo scrive un listino non ripubblicato. **Si legge `equip` da tutt'e due i
#: lati**, o l'avviso tacerebbe senza che niente diventi rosso (D328f).
LEGACY_ICON_SET = "classic"


def _icon_set(subject: str, detail: str | None) -> str | None:
    """Il dettaglio di una voce, con `classic` letto `equip` per le icone."""
    if subject == "icons" and detail == LEGACY_ICON_SET:
        return DEFAULT_ICON_SET
    return detail


#: Il soggetto di `/upgrades` di ogni tipo del listino (D647). `showcase` non
#: ne ha: le immagini di una vetrina si riscaricano con la vetrina.
KIND_SUBJECT = {
    "maps": "map",
    "shelters": "catalog",
    "routes": "catalog",
    "gear": "gear",
    "icons": "icons",
    "styles": "styles",
}

#: L'ultima versione dell'app pubblicata.
#:
#: **Scritta qui e non dedotta dal repository**: la versione che il server ha
#: sotto mano e' quella del server, non quella dell'app sugli store — e per
#: dire "la tua e' vecchia" serve sapere qual e' l'ultima *pubblicata*, che e'
#: un fatto che sta fuori dal codice.
_APP = "1.0.3"

#: Da dove si aggiorna il listino senza rilasciare una versione.
#:
#: `FOUR_MONKEYS_UPGRADES=map:IT-25:3,catalog:IT-25:routes-climbing:7`. Sta
#: nell'ambiente per la stessa ragione di `FOUR_MONKEYS_REFUGES`: un pacchetto
#: nuovo esce quando qualcuno lo genera, non quando si rilascia il server.
_ENV = "FOUR_MONKEYS_UPGRADES"

#: La versione dell'app pubblicata, sovrascrivibile senza rilascio.
_ENV_APP = "FOUR_MONKEYS_APP_VERSION"


@dataclass(frozen=True)
class Published:
    """Una cosa pubblicata, e a che versione."""

    subject: str
    version: str
    zone: str | None = None
    detail: str | None = None
    bytes_: int | None = None

    @property
    def key(self) -> tuple[str, str | None, str | None]:
        """Cosa identifica questa voce, per confrontarla con l'installata."""
        return (self.subject, self.zone, self.detail)


def _parse(raw: str) -> dict[tuple[str, str | None, str | None], Published]:
    """Legge `soggetto:zona[:dettaglio]:versione[:byte]`, saltando quel che non torna.

    Salta invece di sollevare, come `refuges.py`: una riga storta nel listino
    non deve impedire al server di partire — le altre restano valide, e una
    voce assente vuol dire "niente da aggiornare", che e' un esito e non un
    guasto.
    """
    catalogue: dict[tuple[str, str | None, str | None], Published] = {}

    for chunk in raw.split(","):
        parts = [part.strip() for part in chunk.split(":") if part.strip()]
        if len(parts) < 3:
            continue

        subject = parts[0]
        if subject not in SUBJECTS:
            continue

        zone = parts[1]
        # `map:IT-25:3` ha tre pezzi, `catalog:IT-25:routes-climbing:7` ne ha
        # quattro: il dettaglio c'e' solo dove serve a distinguere due pacchetti
        # della stessa zona.
        # Una mappa non ha un dettaglio — la zona basta a identificarla — e i
        # byte devono poter arrivare lo stesso: `map:IT-25:3:9321597`. Con il
        # dettaglio la forma e' `catalog:IT-25:routes-climbing:7:41234`.
        if len(parts) == 3:
            detail, version, size = None, parts[2], None
        elif parts[2].isdigit() and len(parts) == 4:
            # Quattro pezzi e il terzo tutto cifre: e' `zona:versione:byte`,
            # non un dettaglio che si chiama "3".
            detail, version, size = None, parts[2], parts[3]
        else:
            detail, version = parts[2], parts[3]
            size = parts[4] if len(parts) > 4 else None

        try:
            bytes_ = int(size) if size is not None else None
        except ValueError:
            bytes_ = None

        entry = Published(
            subject=subject,
            version=version,
            zone=zone,
            detail=_icon_set(subject, detail),
            bytes_=bytes_,
        )
        catalogue[entry.key] = entry

    return catalogue


def from_package(package: Package) -> Published | None:
    """La voce di `/upgrades` di un pacchetto del listino, o `None` (D647).

    La chiave e' quella che l'app dichiara: zona e dettaglio del listino,
    tranne il set di icone senza dettaglio, che e' `DEFAULT_ICON_SET`.
    """
    subject = KIND_SUBJECT.get(package.kind)
    if subject is None:
        return None
    detail = _icon_set(subject, package.detail)
    if subject == "icons" and detail is None:
        detail = DEFAULT_ICON_SET
    if subject == "gear":
        detail = None
    return Published(
        subject=subject,
        version=package.version,
        zone=package.zone,
        detail=detail,
        bytes_=package.bytes_,
    )


def _catalogue(
    env: Mapping[str, str] | None = None,
    listed: Iterable[Package] = (),
) -> dict[tuple[str, str | None, str | None], Published]:
    """Cosa c'e' di pubblicato, adesso: l'ambiente, poi il listino sopra."""
    source = env if env is not None else os.environ

    catalogue = _parse(source.get(_ENV, ""))
    for package in listed:
        entry = from_package(package)
        if entry is not None:
            catalogue[entry.key] = entry
    catalogue[("app", None, None)] = Published(
        subject="app",
        version=source.get(_ENV_APP, _APP),
    )
    return catalogue


def outdated(
    installed: Iterable[Mapping[str, object]],
    env: Mapping[str, str] | None = None,
    listed: Iterable[Package] = (),
) -> list[Published]:
    """Quali delle cose installate hanno una versione piu' nuova.

    **L'ordine lo decide solo il server** (D917): `1.0.3` installata contro
    `1.0.0` pubblicata non e' un avviso — le build di prova sono piu' nuove
    di quella pubblicata. Si ordina quando tutt'e due le versioni si leggono
    come numeri separati da punti (`v` iniziale ammessa); altrimenti si
    confronta per uguaglianza, come prima. Il device non ordina niente.

    Quel che non si sa leggere si salta (D87): una voce senza soggetto o senza
    versione e' rumore, e far fallire tutto per una riga storta toglierebbe
    l'avviso anche sulle altre.
    """
    catalogue = _catalogue(env, listed)
    found: list[Published] = []

    for item in installed:
        subject = item.get("subject")
        version = item.get("version")
        if not isinstance(subject, str) or not isinstance(version, str):
            continue
        if subject not in SUBJECTS:
            continue

        zone = item.get("zone")
        detail = item.get("detail")
        key = (
            subject,
            zone if isinstance(zone, str) else None,
            _icon_set(subject, detail) if isinstance(detail, str) else None,
        )

        published = catalogue.get(key)
        # **Assente vuol dire "niente da aggiornare"**, non "sconosciuto": una
        # zona per cui nessuno ha ancora pubblicato un pacchetto non ha una
        # versione piu' nuova, e dirlo come errore riempirebbe il pannello di
        # avvisi che non portano da nessuna parte.
        if published is None or not _is_older(version, published.version):
            continue

        found.append(published)

    return found


def _numbers(version: str) -> tuple[int, ...] | None:
    """`1.0.3` → (1, 0, 3); `v2` → (2,); `None` se non e' fatta di numeri."""
    parts = version.strip().removeprefix("v").split(".")
    if not all(part.isdigit() for part in parts):
        return None
    numbers = [int(part) for part in parts]
    # `1.0` e `1.0.0` sono la stessa versione.
    while len(numbers) > 1 and numbers[-1] == 0:
        numbers.pop()
    return tuple(numbers)


def _is_older(installed: str, published: str) -> bool:
    """Se [installed] va aggiornata a [published] (D917)."""
    mine, theirs = _numbers(installed), _numbers(published)
    if mine is None or theirs is None:
        return installed != published
    return mine < theirs
