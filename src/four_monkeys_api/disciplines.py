"""Quali discipline sono registrate, e **il server non interpreta niente** (D341).

Le quattro core — arrampicata, ghiaccio e misto, scialpinismo, alpinismo — non
stanno qui: vivono nell'asset dell'app con `core: true`, sono nel codice come
`Sport`, e una riga che le nominasse renderebbe cancellabile l'arrampicata
(D336). Qui ci sono **solo** quelle che un Admin registra.

**Il server non sa cosa sia un grado ne' quale casella valga per quale
disciplina** (D300). Trasporta un id, un nome, un colore e il nome di un glifo:
quel che significano lo decide il device, che ha il catalogo dei campi (D334).
Per questo qui non c'e' nessuna validazione dei campi — non ci sono campi.

**Non c'e' nessuna scrittura.** Registrare e revocare si fanno da `apps/admin`
(D55), mai dall'app Flutter nemmeno dietro un flag: finirebbe sul telefono di
ogni utente. Finche' `apps/admin` non esiste (F7) il registro sta
nell'ambiente, **lo stesso precedente di `catalogs.py` (D272), `refuges.py`
(D196) e `upgrades.py` (D275)**: il giorno che la console arriva, `published()`
diventa una lettura dal database e il resto non cambia.

**L'id si valida con la stessa regex dell'app**, alla lettera: un id arbitrario
sul filo e' il buco che `tools/check_wire_names.py` chiude, e due espressioni
che divergono lo riaprirebbero senza che nessun test se ne accorga.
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

#: Un id di disciplina: minuscolo, comincia per lettera, 2-30 caratteri.
#:
#: **La stessa espressione di `Discipline.idPattern`**, alla lettera. Sta in
#: due posti perche' i due lati del filo devono poterla applicare da soli;
#: `check_wire_names.py` verifica che restino uguali, o un id che l'app accetta
#: e il server rifiuta (o viceversa) passerebbe inosservato.
ID = re.compile(r"^[a-z][a-z0-9_]{1,29}$")

#: I quattro id che **non** possono essere registrati.
#:
#: Sono le core: stanno nell'asset dell'app e nel codice. Una riga che ne
#: usasse uno sarebbe il modo di spegnere l'arrampicata dal listino, e viene
#: **scartata** — non applicata e non segnalata come errore del server, che non
#: e' rotto: e' il listino a chiedere una cosa che non si fa.
CORE = ("climbing", "ice_mixed", "skialp", "mountaineering")

#: Un colore in esadecimale: `#RRGGBB`, e nient'altro.
#:
#: **Il server non lo interpreta**, ma ne verifica la forma: un colore che il
#: device non sa leggere gli farebbe scartare la voce (D336), e annunciare quel
#: che si sa gia' inutilizzabile e' peggio che non annunciarlo.
_COLOUR = re.compile(r"^#[0-9a-fA-F]{6}$")

#: Da dove si compila il registro senza rilasciare una versione.
#:
#: Una voce per riga, i campi separati da `|`, le righe da `,`:
#: `id|nome|colore|glifo|abilitata|ordine`. `abilitata` e' `1` o `0`,
#: `ordine` un intero.
_ENV = "FOUR_MONKEYS_DISCIPLINES"

#: I **campi** di una disciplina, che l'annuncio non porta (D346).
#:
#: Separata da `_ENV` perche' sono due domande diverse: l'indice dei cataloghi
#: annuncia **tutte** le discipline a tutti — nome, colore, glifo — e i campi
#: viaggiano solo verso chi installa. Tenerli nella stessa riga vorrebbe dire
#: mandare a ogni device i campi di discipline che non installera' mai.
#:
#: Una voce per riga, i campi separati da `|`, le righe da `,`:
#: `id|routeFields;…|activityFields;…|skillFields;…|estimate`
#: dove `estimate` e' `kind` piu' le bandiere separate da `;`
#: (`pitches;minPerPitchLeader;minPerPitchSecond`).
_FIELDS_ENV = "FOUR_MONKEYS_DISCIPLINE_FIELDS"


@dataclass(frozen=True)
class Discipline:
    """Una disciplina registrata, come la si annuncia."""

    id: str
    name: str
    colour: str
    icon: str
    enabled: bool = True
    position: int = 0

    def as_json(self) -> dict[str, object]:
        """La forma sul filo. **Gli stessi nomi che l'app legge** (D333)."""
        return {
            "id": self.id,
            "name": self.name,
            "colour": self.colour,
            "materialIcon": self.icon,
            "enabled": self.enabled,
            "order": self.position,
        }


def _entry(chunk: str) -> Discipline | None:
    """Legge una riga del registro, o `None` se non si sta in piedi.

    **Salta invece di sollevare**, come `catalogs.py` e `refuges.py`: una riga
    storta non deve impedire al server di partire — le altre discipline sono
    buone, e un server fermo e' peggio di una disciplina in meno.

    Quel che rende una riga inutilizzabile e' **quel che il device non potrebbe
    disegnare**: un id malformato, un nome vuoto, un colore che non si legge.
    Il glifo invece si trasporta com'e': l'elenco chiuso dei glifi sta nell'app
    (`disciplineGlyphs`), e tenerne una copia qui sarebbe un secondo elenco da
    allineare a mano — quello che l'app non conosce, l'app lo scarta.
    """
    parts = [part.strip() for part in chunk.split("|")]
    if len(parts) < 4:
        return None

    id_, name, colour, icon = parts[:4]
    enabled = parts[4] if len(parts) > 4 else "1"
    position = parts[5] if len(parts) > 5 else "0"

    if not ID.match(id_) or id_ in CORE:
        return None
    if not name or not icon:
        return None
    if not _COLOUR.match(colour):
        return None

    try:
        order = int(position)
    except ValueError:
        order = 0

    return Discipline(
        id=id_,
        name=name,
        colour=colour.upper(),
        icon=icon,
        enabled=enabled != "0",
        position=order,
    )


def seed_from_env(env: Mapping[str, str] | None = None) -> list[Discipline]:
    """Il seme del registro, letto **una volta sola** (D404).

    Il `.env` vale anche qui, non solo per `Settings`: **una variabile che si
    puo' scrivere in due posti e ne funziona uno solo non da' errore, da' un
    registro vuoto** — indistinguibile da «non ce n'e' nessuna» (D327).
    """
    source = {**read_env_file(Path.cwd() / ENV_FILE), **os.environ} if env is None else env

    found: dict[str, Discipline] = {}
    for chunk in source.get(_ENV, "").split(","):
        entry = _entry(chunk)
        if entry is not None:
            # A parita' di id vince **l'ultima riga**.
            found[entry.id] = entry
    return list(found.values())


def seed(store: Store, now: datetime, env: Mapping[str, str] | None = None) -> int:
    """Semina il registro se e' vuoto, e torna quante voci ha scritto (D403)."""
    return store.seed_disciplines(
        [
            {
                "id": d.id,
                "name": d.name,
                "colour": d.colour,
                "icon": d.icon,
                "enabled": d.enabled,
                "position": d.position,
            }
            for d in seed_from_env(env)
        ],
        now,
    )


def published(store: Store) -> list[Discipline]:
    """Tutte le discipline registrate, adesso.

    **Ordinate**, e non per estetica: due server con lo stesso registro devono
    rispondere la stessa cosa, o un client che confronta due risposte vedrebbe
    una differenza dove non ce n'e'.

    Le **spente ci sono lo stesso**: una disciplina disattivata sparisce dagli
    elenchi ma non dai dati (D333), e il device deve sapere che esiste per
    disegnare le uscite che la nominano. E' anche perche' si spegne invece di
    cancellarsi (D383): l'indice e' **l'elenco intero**, e quel che non c'e'
    piu' si spegne sul device per differenza.
    """
    found = [
        Discipline(
            id=str(row["id"]),
            name=str(row["name"]),
            colour=str(row["colour"]),
            icon=str(row["icon"]),
            enabled=bool(row["enabled"]),
            position=int(row["position"]),  # type: ignore[arg-type]
        )
        for row in store.registered_disciplines()
    ]
    return sorted(found, key=lambda d: (d.position, d.id))


@dataclass(frozen=True)
class DisciplineFields:
    """I campi di una disciplina, il pacchetto che si installa (D346).

    **Il server non sa cosa siano** (D300): trasporta nomi di campo, e quali
    esistano lo decide il device, che ha il catalogo chiuso (D334). Quel che
    l'app non conosce, l'app lo scarta — lo stesso patto gia' in piedi per il
    glifo (D341d), e la ragione e' identica: un secondo elenco qui sarebbe una
    copia da allineare a mano.
    """

    id: str
    route_fields: tuple[str, ...] = ()
    activity_fields: tuple[str, ...] = ()
    skill_fields: tuple[str, ...] = ()
    estimate: Mapping[str, object] | None = None

    def as_json(self) -> dict[str, object]:
        """La forma sul filo. **Gli stessi nomi che l'asset scrive** (D333)."""
        return {
            "id": self.id,
            "routeFields": list(self.route_fields),
            "activityFields": list(self.activity_fields),
            "skillFields": list(self.skill_fields),
            # **`none` e non l'assenza**: una disciplina che non dichiara una
            # stima chiede il rientro a mano, e dirlo esplicitamente e' quel
            # che impedisce di ereditare i minuti di un'altra (D335).
            "estimate": dict(self.estimate) if self.estimate else {"kind": "none"},
        }


def _estimate(raw: str) -> dict[str, object] | None:
    """`pitches;minPerPitchLeader;minPerPitchSecond` → l'oggetto della stima.

    **Una stima che non si legge diventa `none`**, non sparisce: chi non
    dichiara non eredita (D335), e `none` e' l'unica risposta sicura.
    """
    parts = [part.strip() for part in raw.split(";") if part.strip()]
    if not parts:
        return None
    kind = parts[0]
    if kind not in ("pitches", "distance", "none"):
        return None
    return {"kind": kind, **{flag: True for flag in parts[1:]}}


def _fields_entry(chunk: str) -> DisciplineFields | None:
    """Legge una riga dei campi, o `None` se non si sta in piedi.

    **Salta invece di sollevare**, come `_entry`: una riga storta non deve
    impedire al server di partire.
    """
    parts = [part.strip() for part in chunk.split("|")]
    if len(parts) < 2:
        return None

    id_ = parts[0]
    if not ID.match(id_) or id_ in CORE:
        return None

    def names(at: int) -> tuple[str, ...]:
        if len(parts) <= at:
            return ()
        return tuple(n.strip() for n in parts[at].split(";") if n.strip())

    return DisciplineFields(
        id=id_,
        route_fields=names(1),
        activity_fields=names(2),
        skill_fields=names(3),
        estimate=_estimate(parts[4]) if len(parts) > 4 else None,
    )


def seed_fields_from_env(env: Mapping[str, str] | None = None) -> list[DisciplineFields]:
    """Il seme dei campi, letto **una volta sola** (D404)."""
    source = {**read_env_file(Path.cwd() / ENV_FILE), **os.environ} if env is None else env

    found: dict[str, DisciplineFields] = {}
    for chunk in source.get(_FIELDS_ENV, "").split(","):
        entry = _fields_entry(chunk)
        if entry is not None:
            found[entry.id] = entry
    return list(found.values())


def seed_fields(store: Store, now: datetime, env: Mapping[str, str] | None = None) -> int:
    """Semina i campi se la tabella e' vuota (D403)."""
    return store.seed_discipline_fields(
        [
            {
                "id": f.id,
                "route_fields": f.route_fields,
                "activity_fields": f.activity_fields,
                "skill_fields": f.skill_fields,
                "estimate": f.estimate,
            }
            for f in seed_fields_from_env(env)
        ],
        now,
    )


def fields_of(discipline_id: str, store: Store) -> DisciplineFields | None:
    """I campi di una disciplina, o `None` se non ne dichiara.

    **`None` non e' « nessun campo »**: e' « questa disciplina non ha un
    pacchetto », e chi chiama risponde 404 invece di consegnare un pacchetto
    vuoto — che il device installerebbe, ottenendo esattamente il guscio senza
    caselle che D346 chiude.
    """
    row = store.discipline_fields(discipline_id)
    if row is None:
        return None
    return DisciplineFields(
        id=str(row["id"]),
        route_fields=tuple(row["route_fields"]),  # type: ignore[arg-type]
        activity_fields=tuple(row["activity_fields"]),  # type: ignore[arg-type]
        skill_fields=tuple(row["skill_fields"]),  # type: ignore[arg-type]
        estimate=row["estimate"],  # type: ignore[arg-type]
    )
