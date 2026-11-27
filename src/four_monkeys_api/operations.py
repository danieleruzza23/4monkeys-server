"""The shared activity's operation log (D70, ADR 0003 decisione 3).

Two devices converge by replaying an append-only list of operations whose order
the **server** assigns. Not last-write-wins on device clocks: the DoD of F3 says
"without loss of data", and two skewed clocks drop an edit *in silence*, which
is the worst way to lose one.

What keeps the log small enough to work is not the algorithm but a rule of
authorship:

    **Only the author of an activity may change its plan.** Everybody else may
    add or remove themselves and declare their own status, nothing more.

Una sola eccezione, ritagliata e scritta (D144): **il rientro dell'attivita' lo
puo' dichiarare qualunque membro**. Non e' una decisione ma un fatto, e serve
proprio quando il telefono di chi ha organizzato e' spento.

With that rule, two concurrent edits of the same field stop being a case to
resolve and become a case that does not arise. It is the same rule as D16 on the
route catalogue — anyone proposes, only the author applies — and using it twice
makes the product easier to explain.

Nothing here talks to a database or to HTTP. The rules of who may write what,
and the chain that makes tampering visible, are the part worth testing on its
own.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

# Prefisso di dominio nell'impronta: due input di tipo diverso non devono poter
# produrre lo stesso digest solo perche' concatenati uguali.
_CHAIN_DOMAIN = "4monkeys/operation-log/v1"


class OperationKind(StrEnum):
    """What an operation says. Closed set: the server refuses anything else.

    Un elenco chiuso e non una stringa libera perche' e' su questo che si decide
    chi puo' scrivere cosa: un tipo sconosciuto sarebbe un'operazione senza
    regola di autorizzazione, cioe' un buco.
    """

    #: L'autore apre il canale: da qui l'attivita' esiste anche per gli altri.
    activity_shared = "activity_shared"

    #: L'autore cambia il piano: obiettivo, ripiego, data, appoggio, rientro.
    plan_updated = "plan_updated"

    #: L'autore muove la macchina a stati (avviata, rientrata, annullata).
    activity_status_set = "activity_status_set"

    #: L'autore invita un @userTag.
    member_invited = "member_invited"

    #: L'autore notifica un @userTag: quello legge il piano e non tocca niente.
    #:
    #: Non e' un invito senza conferma. Un invitato entra in cordata e da quel
    #: momento **scrive** — dichiara il proprio stato, esce. Un notificato non
    #: scrive mai: e' un avviso, e il server lo tiene fuori dalla `POST` sul
    #: log invece di fidarsi che l'app non gliela offra (S1).
    member_notified = "member_notified"

    #: L'autore chiude il canale. Il server smette di accettare operazioni.
    activity_revoked = "activity_revoked"

    #: Un invitato aggiunge se stesso alla cordata.
    member_joined = "member_joined"

    #: Un membro toglie se stesso.
    member_left = "member_left"

    #: Un membro dichiara il proprio stato.
    member_status_set = "member_status_set"

    #: L'autore toglie qualcuno dalla cordata (D139).
    #:
    #: L'unica operazione che agisce **su un altro**, ed e' dell'autore: la
    #: cordata la compone lui pianificando, e disfarla e' lo stesso gesto.
    #: Prima l'unica strada era revocare l'intera condivisione, cioe' cacciare
    #: tutti per togliere uno.
    member_revoked = "member_revoked"

    #: Dove l'autore era allo scadere del rientro limite, col Check GPS (D207).
    #:
    #: L'unico dato di posizione che sale su questo server, e sale **solo** se
    #: l'autore ha acceso il Check su quell'uscita. Dell'autore soltanto: sul
    #: telefono di un compagno il ritardo scatta lo stesso, ma la posizione
    #: sarebbe la sua, e chi guarda l'ha chiesta di chi e' partito.
    #:
    #: Se ne va con il canale, come tutto il resto (D202, D104): questa riga
    #: e' il pezzo di log piu' sensibile che il server tenga (S10), e non ha
    #: nessuna scadenza propria perche' non deve sopravvivere al canale.
    position_reported = "position_reported"

    #: Un membro dà le sue stelle all'uscita conclusa (D240, D242).
    #:
    #: **Su se stesso soltanto**, come ogni voto: le stelle sono di chi le dà,
    #: e nessuno vota al posto di un altro. Il server non tiene i voti — li
    #: **passa**, come ogni altra operazione, e se ne vanno col canale (D104):
    #: la media la ricalcola ogni telefono dalle righe della propria cordata,
    #: che è quel che D242 chiede.
    activity_rated = "activity_rated"


#: Le operazioni che toccano il piano: le puo' emettere solo l'autore (D70).
AUTHOR_ONLY: frozenset[OperationKind] = frozenset(
    {
        OperationKind.activity_shared,
        OperationKind.plan_updated,
        OperationKind.activity_status_set,
        OperationKind.member_invited,
        OperationKind.member_notified,
        OperationKind.activity_revoked,
        OperationKind.member_revoked,
        OperationKind.position_reported,
    }
)

#: Gli stati dell'attivita' che un membro della cordata puo' dichiarare
#: (D144, allargato da D254).
#:
#: **Partenza e rientro sono fatti, non decisioni**, ed e' il confine: chiunque
#: fosse in cordata li ha visti, e li dichiara col proprio telefono — serve
#: proprio quando chi ha organizzato ha la batteria scarica, cioe' nello
#: scenario per cui esiste la catena di sicurezza (F4).
#:
#: Restano dell'autore `cancelled` e il piano: quelle **sono** decisioni, e due
#: decisioni concorrenti sullo stesso campo sono il caso che D70 esiste per non
#: far esistere. `overdue` non e' di nessuno — lo calcola ogni device da se'
#: (D19, D134) — e non passa mai di qui.
MEMBER_STATUS: frozenset[str] = frozenset({"started", "returned"})

#: Ogni stato che `activity_status_set` puo' portare, **anche per l'autore**
#: (D158): i `wireName` di `ActivityStatus` nell'app. Nessuno dopo `overdue`;
#: uno scritto male (`Started`) spegneva il watchdog, che cerca `'started'`.
ACTIVITY_STATUS: frozenset[str] = frozenset(
    {"planned", "started", "returned", "overdue", "cancelled"}
)

#: Il rifiuto di un invito, sul filo (D375).
#:
#: **Lo stesso nome di `MemberAnswer.declined` nell'app**: e' quel che arriva
#: dentro `member_status_set`, e da qui il server scrive `declined_at` per
#: smettere di chiamare in sospeso un invito a cui e' stato detto di no.
#: Cambiarne uno solo dei due vuol dire l'invito che torna per sempre, che e'
#: esattamente il guasto che D375 chiude — `check_wire_names.py` li allinea.
DECLINED: str = "declined"

#: Le operazioni che un membro puo' emettere **su se stesso** e su nessun altro.
#: L'autore non fa eccezione: per togliere qualcuno ha `member_revoked`, che e'
#: sua e agisce su un altro (D139). Nessuno **entra** al posto di qualcun
#: altro, e nessun membro ne caccia un altro.
SELF_ONLY: frozenset[OperationKind] = frozenset(
    {
        OperationKind.member_joined,
        OperationKind.member_left,
        OperationKind.member_status_set,
        OperationKind.activity_rated,
    }
)


class Malformed(ValueError):
    """Raised when a payload carries a value the server cannot read (422)."""


def require_well_formed(kind: OperationKind, payload: Mapping[str, object]) -> None:
    """Rifiuta lo stato fuori vocabolario e l'ora di rientro illeggibile.

    **Prima si rifiutava in silenzio**: un `return_deadline` illeggibile
    diventava nessuna ora, cioe' 201 e watchdog spento senza che il telefono
    lo sapesse.
    """
    if kind is OperationKind.activity_status_set:
        status = payload.get("status")
        if not isinstance(status, str) or status not in ACTIVITY_STATUS:
            raise Malformed("status")
    elif kind in (OperationKind.activity_shared, OperationKind.plan_updated):
        plan = payload.get("plan")
        declared = plan.get("return_deadline") if isinstance(plan, dict) else None
        if declared is None:
            return
        if not isinstance(declared, str):
            raise Malformed("return_deadline")
        try:
            datetime.fromisoformat(declared)
        except ValueError as error:
            raise Malformed("return_deadline") from error


class Unauthorised(Exception):
    """Raised when somebody asks for an operation the rule of D70 forbids."""

    def __init__(self, kind: OperationKind, actor_id: str) -> None:
        super().__init__(f"{actor_id} may not emit {kind.value}")
        self.kind = kind
        self.actor_id = actor_id


def may_emit(
    kind: OperationKind,
    *,
    actor_id: str,
    author_id: str,
    subject_id: str | None = None,
    payload: Mapping[str, object] | None = None,
) -> bool:
    """Whether [actor_id] is allowed to append this operation.

    Deciso qui e non in un endpoint: S1 vuole l'autorizzazione lato server a
    ogni richiesta, e una regola che vive in un solo posto e' una regola che si
    puo' verificare. Un tipo nuovo che nessuno classifica fa fallire il test di
    completezza invece di passare permissivo.
    """
    # Il rientro dichiarato da un compagno (D144). Prima di AUTHOR_ONLY perche'
    # e' un ritaglio dentro `activity_status_set`, non un tipo nuovo: il
    # vocabolario resta quello, e chi legge il log non deve imparare niente.
    if kind is OperationKind.activity_status_set and actor_id != author_id:
        return str((payload or {}).get("status", "")) in MEMBER_STATUS
    if kind in AUTHOR_ONLY:
        return actor_id == author_id
    if kind in SELF_ONLY:
        # Senza soggetto l'operazione non dice su chi agisce: non e' "su me
        # stesso per definizione", e' un'operazione incompleta.
        return subject_id is not None and actor_id == subject_id
    return False


def require_may_emit(
    kind: OperationKind,
    *,
    actor_id: str,
    author_id: str,
    subject_id: str | None = None,
    payload: Mapping[str, object] | None = None,
) -> None:
    """Same rule, as a guard. Raises [Unauthorised] instead of returning False."""
    if not may_emit(
        kind,
        actor_id=actor_id,
        author_id=author_id,
        subject_id=subject_id,
        payload=payload,
    ):
        raise Unauthorised(kind, actor_id)


@dataclass(frozen=True, slots=True)
class Operation:
    """One entry of the log, as the server stores it.

    [seq] is assigned by the server and is the only ordering anybody trusts.
    [op_id] comes from the client and exists for idempotency: a push retried
    over a flaky link must not append the same operation twice — "no duplicates"
    is in the DoD of F3 as explicitly as "no loss".
    """

    seq: int
    op_id: str
    activity_id: str
    actor_id: str
    kind: OperationKind
    payload: dict[str, object]
    created_at: datetime

    #: L'impronta della riga precedente, o None per la prima.
    prev_hash: str | None

    #: L'impronta di questa riga, che include [prev_hash].
    entry_hash: str


def entry_digest(
    *,
    seq: int,
    op_id: str,
    activity_id: str,
    actor_id: str,
    kind: OperationKind,
    payload: dict[str, object],
    created_at: datetime,
    prev_hash: str | None,
) -> str:
    """The hash of one entry, chained to the previous one (S4).

    Serializzazione canonica — chiavi ordinate, niente spazi, date in ISO — cosi'
    che la stessa operazione dia sempre la stessa impronta: un digest che dipende
    dall'ordine in cui un dizionario e' stato costruito non e' una prova di
    niente.

    Va detto cosa questa catena fa e cosa non fa. **Rende visibile una modifica
    o una cancellazione a meta' log**, perche' ogni riga sigilla la precedente.
    **Non** impedisce a chi controlla il server di riscrivere il log da capo: per
    quello servirebbe una firma del client, che e' un'altra decisione e non e'
    stata presa. Chiamarla piu' di quel che e' sarebbe peggio che non averla.
    """
    body = json.dumps(
        {
            "seq": seq,
            "op_id": op_id,
            "activity_id": activity_id,
            "actor_id": actor_id,
            "kind": kind.value,
            "payload": payload,
            "created_at": created_at.isoformat(),
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256(f"{_CHAIN_DOMAIN}\n{body}".encode()).hexdigest()


def verify_chain(operations: list[Operation]) -> int | None:
    """Returns the index of the first entry that does not add up, or None.

    L'indice e non un booleano: sapere *dove* si rompe la catena e' la
    differenza fra un log da buttare e un log di cui si sa fin dove fidarsi.
    """
    expected_prev: str | None = None
    expected_seq: int | None = None

    for index, operation in enumerate(operations):
        if operation.prev_hash != expected_prev:
            return index

        # La sequenza e' del server ed e' densa: un buco vuol dire una riga
        # tolta, che e' esattamente cio' che questa catena esiste per mostrare.
        if expected_seq is not None and operation.seq != expected_seq:
            return index

        recomputed = entry_digest(
            seq=operation.seq,
            op_id=operation.op_id,
            activity_id=operation.activity_id,
            actor_id=operation.actor_id,
            kind=operation.kind,
            payload=operation.payload,
            created_at=operation.created_at,
            prev_hash=operation.prev_hash,
        )
        if recomputed != operation.entry_hash:
            return index

        expected_prev = operation.entry_hash
        expected_seq = operation.seq + 1

    return None
