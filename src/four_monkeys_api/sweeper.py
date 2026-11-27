"""Chi passa a raccogliere, e ogni quanto (D202, ADR 0002).

D202 dice **quando** un canale ha finito il suo mestiere. Questo dice **chi
passa a chiuderlo**, che era la meta' mancante: `purge_expired`,
`purge_expired_tokens` e `purge_delivered` esistevano, erano provate, e non le
chiamava nessuno — "il canale dimentica" era scritto e non eseguito.

**Un colpo di scopa a ogni richiesta, ma non piu' di uno ogni tanto.** Non un
ciclo in background, e la ragione e' che questo server e' fatto per girare
dove i processi si spengono: un `asyncio` che dorme un'ora non gira mai su un
host che scala a zero fra una richiesta e l'altra, e l'unico posto dove
funzionerebbe e' una macchina sempre accesa — cioe' l'unico caso in cui non
serve. Legandolo alle richieste, la pulizia avviene ovunque il server sia vivo,
che e' esattamente quando puo' avvenire.

Il prezzo, e va detto: **un server che nessuno usa non dimentica**. Se le
richieste smettono, le righe scadute restano finche' qualcuno non ne fa una. E'
accettabile perche' un server che nessuno interroga non sta consegnando niente
a nessuno; non lo sarebbe se la cancellazione fosse una promessa di privacy con
una scadenza garantita, e non lo e' — la garanzia vera e' che i dati sensibili
sul server non ci salgono affatto (V7).
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from .store import Store

log = logging.getLogger("4monkeys.api")

#: Quanto si aspetta fra due passate.
#:
#: Un quarto d'ora e non a ogni richiesta: le tre `purge_*` fanno una scansione
#: per tabella, e farle a ogni `GET` del log vorrebbe dire pagare la pulizia
#: dell'intero database a ogni sincronizzazione di ogni telefono. Nessuna delle
#: scadenze in gioco si misura in minuti — trenta giorni, sette giorni, due
#: giorni — quindi un quarto d'ora di ritardo non cambia niente per nessuno.
SWEEP_EVERY = timedelta(minutes=15)


@dataclass(frozen=True, slots=True)
class Swept:
    """Cosa se n'e' andato in una passata. Per poterlo **dire**, non dedurre."""

    delivered: int
    expired: int
    tokens: int
    enquiries: int
    notices: int
    plans: int

    #: I like che nessuno e' passato a prendere entro `LIKE_TTL` (D246).
    likes: int

    #: Le buste della sessione web scadute (D28, D270). **Sono le piu' pesanti
    #: che il server tenga**: dentro c'e' tutto quel che di una persona sta sul
    #: telefono, e per un'ora sta anche qui.
    snapshots: int

    #: Gli avvisi di carta cambiata che nessuno ha ritirato (D578).
    refreshes: int = 0

    #: Le consegne che nessuno ha confermato entro 48 ore (D693).
    unconfirmed: int = 0

    #: Le chiavi delle riservate cifrate per qualcuno che non le ha ritirate
    #: (D633): scadono coi like.
    photo_keys: int = 0

    #: I link della console scaduti e mai riscattati (ADR 0002).
    admin_links: int = 0

    #: Piani e Target condivisi via server e scaduti (ADR 0002).
    shared_items: int = 0

    #: Le pulizie che hanno sollevato in questa passata (R100, D616): contano
    #: zero, e le altre sono girate lo stesso.
    failed: tuple[str, ...] = ()

    @property
    def total(self) -> int:
        return (
            self.delivered
            + self.expired
            + self.tokens
            + self.enquiries
            + self.notices
            + self.plans
            + self.likes
            + self.snapshots
            + self.refreshes
            + self.unconfirmed
            + self.photo_keys
            + self.admin_links
            + self.shared_items
        )


class Sweeper:
    """Tiene il tempo dell'ultima passata e decide se rifarla.

    Lo stato e' un istante e basta, quindi niente lock: due richieste
    simultanee possono al massimo spazzare due volte, e spazzare due volte non
    fa danno — le `DELETE` sono idempotenti e la seconda non trova niente.
    Serializzarle costerebbe un lock su ogni richiesta per proteggere da un
    caso che non produce nessun errore.
    """

    def __init__(self, store: Store, *, every: timedelta = SWEEP_EVERY) -> None:
        self._store = store
        self._every = every

        #: Nulla e non "adesso": la **prima** richiesta dopo l'avvio spazza.
        #: Un server che riparte lo fa spesso dopo essere stato fermo, ed e'
        #: precisamente il momento in cui c'e' piu' roba scaduta da buttare.
        self._last: datetime | None = None

    def due(self, now: datetime) -> bool:
        return self._last is None or now - self._last >= self._every

    def maybe_sweep(self, now: datetime) -> Swept | None:
        """Spazza se e' ora. None se non lo era.

        L'istante si segna **prima** di lavorare: ritentare la pulizia a ogni
        richiesta dopo un guasto trasformerebbe un errore in una scansione
        continua del database.
        """
        if not self.due(now):
            return None

        self._last = now
        return self.sweep(now)

    def sweep(self, now: datetime) -> Swept:
        """Una passata, senza guardare l'orologio dell'ultima.

        Pubblica perche' la usano i test e — un giorno — un comando di
        manutenzione: "spazza adesso" e' una cosa che si deve poter chiedere
        senza aspettare il quarto d'ora.

        **`purge_delivered` per prima**: e' quella che chiude i canali che
        hanno finito, e le altre due lavorano su meno righe se gira lei prima.

        **Una pulizia che fallisce non salta le altre** (R100, D616, come D372):
        ognuna nel suo `try`, il guasto nel log col suo nome e in `failed`.
        Un errore sui dati si ripeterebbe a ogni passata, e con un solo `try`
        token, buste web, piani e like non scadrebbero piu'.
        """
        failed: list[str] = []

        def run(name: str, purge: Callable[[datetime], int]) -> int:
            try:
                return purge(now)
            except Exception:
                log.exception("la pulizia %s e' fallita", name)
                failed.append(name)
                return 0

        store = self._store
        return Swept(
            delivered=run("delivered", store.purge_delivered),
            expired=run("expired", store.purge_expired),
            tokens=run("tokens", store.purge_expired_tokens),
            enquiries=run("enquiries", store.purge_expired_enquiries),
            notices=run("notices", store.purge_old_notices),
            plans=run("plans", store.purge_old_plans),
            likes=run("likes", store.purge_undelivered_likes),
            snapshots=run("snapshots", store.purge_expired_snapshots),
            refreshes=run("refreshes", store.purge_card_refreshes),
            unconfirmed=run("unconfirmed", store.purge_unconfirmed_deliveries),
            photo_keys=run("photo_keys", store.purge_photo_keys),
            admin_links=run("admin_links", store.purge_admin_links),
            shared_items=run("shared_items", store.purge_expired_shared_items),
            failed=tuple(failed),
        )
