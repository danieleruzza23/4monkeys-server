"""I `@rifTag` registrati in anticipo, e chi puo' rivendicarli (D196).

**Un rifugio non si dichiara da solo.** Chiunque puo' scegliere `@rifugio` come
tag e passare per un rifugio che non e': il tag non e' una prova. Qui sta
l'elenco di quali tag sono di un rifugio e di quale casella di posta li puo'
rivendicare — l'unica cosa che il server confronta quando qualcuno chiede uno
di quei tag.

**Non e' un ruolo con dei poteri** (D196): un rifugio non puo' fare niente agli
altri. Serve a impedire che qualcuno si spacci per il Rifugio Brioschi, non a
dargli permessi — l'autorizzazione vera resta su ogni singola richiesta (S1).

L'elenco lo compila l'amministratore, **e da D403 sta nel database**: e' il
giorno previsto da D196, e come previsto il resto non e' cambiato — `registry()`
ha la stessa firma e restituisce la stessa cosa, solo da un'altra parte.

**L'ambiente e' rimasto come seme, non come fonte.** `FOUR_MONKEYS_REFUGES` si
legge **una volta**, al primo avvio con la tabella vuota (`seed()`), e da li' in
poi non lo guarda piu' nessuno: leggerlo a ogni avvio rimetterebbe in piedi i
rifugi tolti dalla console, e **una revoca che si annulla da sola al riavvio e'
peggio di non avere la revoca** — nel frattempo l'Admin ha creduto di averla
fatta.

Chi chiama passa un [Store]. **Non c'e' un ripiego a `None`**: una funzione che
sapesse rispondere senza database tornerebbe a leggere l'ambiente, cioe' la
seconda verita' che D403 toglie di mezzo.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING

from .config import ENV_FILE, read_env_file
from .tags import tag_key

if TYPE_CHECKING:  # pragma: no cover - solo per i tipi
    from .store import Store

#: Il seme dei rifugi, letto **una volta sola** al primo avvio (D403).
#:
#: `FOUR_MONKEYS_REFUGES=tag:posta@dominio,altrotag:altra@posta`. ⚠️ **Dal
#: secondo avvio non si legge piu'**: aggiungere una riga qui non aggiunge
#: nessun rifugio, e il server lo dice nel log invece di lasciarlo scoprire —
#: e' lo stesso guasto di D327, una variabile che pare funzionare e non fa
#: niente. I rifugi si gestiscono dalla console (`refuge_verify`).
_ENV = "FOUR_MONKEYS_REFUGES"


def _parse(raw: str) -> dict[str, str]:
    """Legge `tag:posta,tag:posta`, saltando quel che non ha senso.

    Salta invece di sollevare: una riga storta nell'elenco non deve impedire
    al server di partire — gli altri rifugi sono buoni, e un server fermo e'
    peggio di un rifugio in meno.
    """
    registry: dict[str, str] = {}
    for chunk in raw.split(","):
        tag, _, email = chunk.partition(":")
        tag = tag_key(tag)
        email = email.strip().lower()
        if not tag or not email:
            continue
        registry[tag] = email
    return registry


def seed_from_env(env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Il seme: quel che dice l'ambiente, e nient'altro.

    **Nessun rifugio scritto nel codice** (D919): il codice e' pubblico, e un
    rifugio incorporato varrebbe su ogni server terzo. Quello delle prove sta
    nel `.env` di chi sviluppa. **Si legge una volta sola**, da `seed()`. Il `.env` vale anche qui come per
    il listino dei pacchetti: una variabile che si puo' scrivere in due posti e
    ne funziona uno solo non da' errore (D327).
    """
    source = {**read_env_file(Path.cwd() / ENV_FILE), **os.environ} if env is None else env
    return _parse(source.get(_ENV, ""))


def seed(store: Store, now: datetime, env: Mapping[str, str] | None = None) -> int:
    """Semina il registro se e' vuoto, e torna quante righe ha scritto.

    Si chiama all'avvio. **A tabella piena non fa niente e non e' un errore**:
    e' il caso normale dal secondo avvio in poi.
    """
    return store.seed_refuge_registry(seed_from_env(env), now)


def registry(store: Store) -> dict[str, str]:
    """Quali tag sono di un rifugio, e di chi.

    Le chiavi sono i tag senza chiocciola, i valori l'indirizzo che li puo'
    rivendicare. Entrambi minuscoli: chi scrive `@RifProva` da un telefono con
    la maiuscola automatica sta chiedendo lo stesso tag.
    """
    return store.refuge_registry()


def is_refuge_tag(tag: str, store: Store) -> bool:
    """Se questo tag e' riservato a un rifugio."""
    return tag_key(tag) in registry(store)


def is_refuge_email(email: str, store: Store) -> bool:
    """Se questa casella e' un rifugio del registro (D210, D532d)."""
    return tag_for_email(email, store) is not None


def tag_for_email(email: str, store: Store) -> str | None:
    """Il `@rifTag` intestato a questa casella, se ce n'e' uno (D210).

    E' il registro letto **dall'altro capo**: `may_claim` risponde a "questa
    casella puo' prendersi questo tag", questa a "questa casella e' un
    rifugio, e quale". Serve all'accesso, dove il tag non si sa ancora — chi
    entra dichiara solo di essere se stesso, e che tipo di account gli spetti
    lo decide il server guardando qui (S1).

    Con la stessa casella intestataria di piu' tag vince il primo in ordine
    alfabetico, cosi' la risposta non dipende da come e' scritto l'ambiente.
    Non e' un caso previsto — un rifugio, una casella — ma sceglierne uno per
    sempre e' meglio che sceglierne uno a caso.
    """
    wanted = email.strip().lower()
    matches = sorted(tag for tag, owner in registry(store).items() if owner == wanted)
    return matches[0] if matches else None


def may_claim(tag: str, email: str, store: Store) -> bool:
    """Se [email] e' la casella che puo' rivendicare [tag].

    Falso anche quando il tag **non** e' di un rifugio: chi chiama vuole sapere
    se questa persona puo' prendersi questo tag, e per un tag qualsiasi la
    domanda non si pone — la si fa solo dopo `is_refuge_tag`.
    """
    wanted = tag_key(tag)
    return registry(store).get(wanted) == email.strip().lower()
