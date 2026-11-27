"""Il log di cio' che Admin e Moderator fanno (S4, D363).

**Non e' il log delle operazioni.** `operations.py` tiene il canale di una
cordata: ha una scadenza, se ne va col canale (D202), e a scriverlo sono gli
utenti. Questo registro e' l'opposto in ogni riga — non scade, non si cancella,
e a scriverlo sono le persone che sulla piattaforma hanno potere. Sono due cose
che si somigliano solo nella tecnica, e tenerle nello stesso posto vorrebbe
dire che la potatura di una passa sull'altra.

La catena e' la stessa idea di `entry_digest` e per lo stesso motivo (rendere
**visibile** una modifica a meta' log), con un dominio suo: due impronte di
registri diversi non devono poter coincidere, o una riga si potrebbe spostare
da un log all'altro. E vale la stessa avvertenza, che non si smette di
ripetere: **la catena non impedisce a chi controlla il server di riscrivere
tutto da capo**. Per quello servirebbe una firma fuori da qui, che e' un'altra
decisione e non e' stata presa. Un log manomettibile che si crede immutabile e'
peggio di nessun log, quindi si dice cosa fa.

Tre regole che questo modulo tiene, e senza le quali S4 sarebbe una parola.

*(a)* **Si scrive prima, si agisce dopo.** Un'azione registrata solo se riesce
lascia fuori dal log proprio i tentativi — cioe' l'unica traccia di chi stava
provando ad andare dove non doveva. Qui si annota **anche il rifiuto**.

*(b)* **Nessun dato dell'utente dentro il registro.** Un audit che copia cio'
che l'Admin ha guardato diventa una seconda copia di quel dato, permanente,
in un posto dove nessuna scadenza arriva. Si annota **su chi** si e' agito, mai
**cosa c'era scritto**.

*(c)* **Append-only e basta.** Non c'e' nessuna funzione per correggere o
togliere una riga, e non e' una dimenticanza da colmare: la riga sbagliata si
corregge **aggiungendone** un'altra.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime

from .admin import AdminRole, Power

#: Prefisso di dominio, diverso da quello del log delle cordate: la stessa
#: riga in due registri non deve dare la stessa impronta.
_CHAIN_DOMAIN = "4monkeys/audit-log/v1"


@dataclass(frozen=True, slots=True)
class AuditEntry:
    """Una riga del registro.

    Cinque fatti e un esito: chi, con che ruolo, cosa ha provato a fare, su chi,
    perche', ed **e' passata o no**.
    """

    seq: int
    operator_id: str
    role: AdminRole
    power: Power

    #: Su chi o su cosa si e' agito. `None` per le azioni che non hanno un
    #: bersaglio (leggere il registro, configurare un parametro).
    subject_id: str | None

    #: Il motivo, per i poteri che lo pretendono (S7). Testo dell'operatore.
    reason: str | None

    #: `False` quando la guardia ha rifiutato. **Il rifiuto si registra**: e' il
    #: primo segno che un account e' in mano a qualcun altro.
    allowed: bool

    created_at: datetime
    prev_hash: str | None
    entry_hash: str


def entry_digest(
    *,
    seq: int,
    operator_id: str,
    role: AdminRole,
    power: Power,
    subject_id: str | None,
    reason: str | None,
    allowed: bool,
    created_at: datetime,
    prev_hash: str | None,
) -> str:
    """L'impronta di una riga, incatenata alla precedente (S4).

    Serializzazione canonica — chiavi ordinate, niente spazi, date in ISO — per
    la stessa ragione dell'altro log: un digest che dipende dall'ordine in cui
    un dizionario e' stato costruito non prova niente.
    """
    body = json.dumps(
        {
            "seq": seq,
            "operator_id": operator_id,
            "role": role.value,
            "power": power.value,
            "subject_id": subject_id,
            "reason": reason,
            "allowed": allowed,
            "created_at": created_at.isoformat(),
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256(f"{_CHAIN_DOMAIN}\n{body}".encode()).hexdigest()


def verify_chain(entries: list[AuditEntry]) -> int | None:
    """L'indice della prima riga che non torna, o None.

    L'indice e non un booleano: sapere **dove** si rompe e' la differenza fra un
    registro da buttare e un registro di cui si sa fin dove fidarsi.
    """
    expected_prev: str | None = None
    expected_seq: int | None = None

    for index, entry in enumerate(entries):
        if entry.prev_hash != expected_prev:
            return index

        # La sequenza e' densa: un buco vuol dire una riga tolta, che e'
        # esattamente cio' che questa catena esiste per mostrare.
        if expected_seq is not None and entry.seq != expected_seq:
            return index

        recomputed = entry_digest(
            seq=entry.seq,
            operator_id=entry.operator_id,
            role=entry.role,
            power=entry.power,
            subject_id=entry.subject_id,
            reason=entry.reason,
            allowed=entry.allowed,
            created_at=entry.created_at,
            prev_hash=entry.prev_hash,
        )
        if recomputed != entry.entry_hash:
            return index

        expected_prev = entry.entry_hash
        expected_seq = entry.seq + 1

    return None
