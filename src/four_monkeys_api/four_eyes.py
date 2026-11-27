"""Quel che nessuno fa da solo (D368, attua S6).

Due azioni non hanno un ritorno: cancellare un account **distrugge**, assegnare
un ruolo **fabbrica chi puo' distruggere**. Un Admin compromesso che se ne fa un
secondo ha vinto due volte, e finora `FOUR_EYES` era un elenco che nessuno
consultava — un vincolo dichiarato e non applicato, cioe' il tipo di riga che
fa credere di essere protetti.

Il flusso e' a due tempi: uno **propone** con un motivo, un altro **approva**, e
solo allora l'azione si puo' fare. Nessuno dei due gesti esegue: chi esegue e'
il codice che ritira l'approvazione, e lo fa **una volta sola**.

Sei scelte che vale la pena non lasciare implicite.

*(a)* **Chi propone non approva.** E' l'intera ragione per cui questo modulo
esiste. Vale anche quando chi propone potrebbe farlo — un Admin con tutti i
poteri resta **una persona sola**, e S6 non conta i poteri, conta le teste.
**Unica eccezione (D564): nessun altro operatore in servizio.** Allora chi
propone approva, e il registro lo scrive col segno [ALONE_MARK]; col primo
collega insediato l'eccezione si richiude da sola.

*(b)* **Anche chi approva deve avere il potere.** Un secondo paio d'occhi che
non saprebbe fare l'azione da se' non e' un controllo: e' una firma. Se un
Moderator potesse approvare la cancellazione di un account, i quattro occhi
diventerebbero due piu' un passante.

*(c)* **La proposta e' su un bersaglio preciso e non si puo' spostare.** Il
soggetto entra al momento della proposta e **fa parte di cio' che si approva**:
altrimenti si farebbe approvare la cancellazione di un account di prova per poi
spendere l'approvazione su un altro.

*(d)* **Si consuma all'uso, e una volta sola.** Un'autorizzazione che resta
valida dopo essere stata spesa e' un lasciapassare: chi ne ottiene una per
cancellare un account potrebbe cancellarne dieci.

*(e)* **Scade.** Un'approvazione data la settimana scorsa non e' un consenso di
oggi: le circostanze che l'hanno motivata possono non esserci piu', e nessuno la
riesamina.

*(f)* **Ogni passo entra nel registro** (S4), rifiuti compresi. Una proposta che
nessuno approva e' un fatto che vale la pena vedere: e' come si presenta un
Admin compromesso che tenta e non trova il secondo.
"""

from __future__ import annotations

import re
import secrets
from datetime import datetime, timedelta

from .admin import (
    FOUR_EYES,
    AdminRole,
    NotAuthorised,
    Operator,
    Power,
    Proposal,
    ReasonRequired,
    authorise,
)
from .admin_auth import SecondFactor
from .step_up import StepUpRequired, belongs_to, require_step_up
from .store import Store

#: Quanto vive una proposta non ancora approvata.
#:
#: **Un'ora**: e' il tempo di chiamare un collega e spiegargli cosa si sta per
#: fare, non quello di lasciare una richiesta aperta finche' qualcuno passa e
#: la firma senza ricordare di cosa si tratti.
PROPOSAL_TTL = timedelta(hours=1)

#: In testa al motivo della riga di audit di un'approvazione **da soli** (D564).
#:
#: Nel motivo e non in una colonna: la catena di S4 calcola l'impronta sulle
#: colonne che ci sono, e una nuova la cambierebbe per tutte le righe future.
#: Letto a posteriori, dice che quel gesto un secondo non l'ha avuto.
ALONE_MARK = "[senza secondo operatore] "

#: Il gesto di un `roles_assign` (R93, D615a): un ruolo da dare, o la revoca.
#: **Dentro la proposta e confrontato alla spesa**, come il bersaglio *(c)*:
#: altrimenti un'approvazione per «declassa X» pagava «X diventa Admin».
REVOKE = "revoke"


def role_action(role: AdminRole) -> str:
    return f"role:{role.value}"


#: **Insediare un operatore nuovo** (D717): il bersaglio e' il recapito
#: normalizzato, perche' l'`operator_id` non esiste ancora, e il ruolo sta nel
#: gesto — un'approvazione per «moderator» non insedia un Admin.
INSTALL_PREFIX = "install:"


def install_action(role: AdminRole) -> str:
    return f"{INSTALL_PREFIX}{role.value}"


#: Il gesto di un `announcement_publish` (D725): l'impronta del contenuto.
#: **Dentro la proposta e riconfrontato alla spesa** *(c)*: approvato un testo,
#: non se ne pubblica un altro.
ANNOUNCEMENT_PREFIX = "sha256:"


def announcement_action(content_sha256: str) -> str:
    return f"{ANNOUNCEMENT_PREFIX}{content_sha256}"


_ANNOUNCEMENT_ACTION = re.compile(r"sha256:[0-9a-f]{64}")


ROLE_ACTIONS: frozenset[str] = frozenset(
    {REVOKE, *(role_action(r) for r in AdminRole), *(install_action(r) for r in AdminRole)}
)


def _with_action(action: str | None, reason: str, *, spent: bool = False) -> str:
    """Il motivo con davanti il gesto, nel registro (D615a): nel motivo e non
    in una colonna, come `ALONE_MARK`."""
    tags = [t for t in ("spesa" if spent else None, action) if t]
    return f"[{' '.join(tags)}] {reason}" if tags else reason


#: Quanto vale un'approvazione prima di scadere sta in `admin.py`
#: (`APPROVAL_TTL`), accanto a `Proposal.is_approved` che la applica: la
#: freschezza e' una proprieta' della proposta, non di chi la ritira.


class FourEyesError(Exception):
    """Il secondo paio d'occhi manca, o non e' un secondo.

    Un tipo solo, come altrove: distinguere «non esiste» da «l'hai proposta tu»
    da «e' scaduta» direbbe a chi prova quale pezzo aggiustare.
    """


class FourEyes:
    """Il registro delle proposte. Il deposito e' [Store]."""

    def __init__(self, store: Store) -> None:
        self._store = store

    def propose(
        self,
        operator: Operator,
        power: Power,
        *,
        subject_id: str,
        reason: str,
        proof: SecondFactor | None,
        now: datetime,
        action: str | None = None,
    ) -> Proposal:
        """Chiede il secondo paio d'occhi.

        **Chi propone deve poter fare l'azione** (`authorise`): proporre non e'
        un modo di aggirare il ruolo, e un Moderator che proponesse una
        cancellazione otterrebbe che un Admin distratto gliela approvi.

        Il motivo passa dalla stessa guardia di S7, quindi vuoto o fatto di
        spazi non e' un motivo. E **si ritocca la chiave** (D369): una console
        lasciata aperta non deve poter aprire una cerimonia a nome di chi se
        n'e' andato.
        """
        if power not in FOUR_EYES:
            # Chiamare questo modulo per un potere che non lo richiede vuol dire
            # che qualcuno ha cambiato `FOUR_EYES` senza guardare qui, o che sta
            # costruendo una cerimonia dove non serve. In tutt'e due i casi e'
            # un errore di programmazione, non un rifiuto da registrare.
            raise ValueError(f"{power.value} non richiede quattro occhi")

        authorise(operator, power, reason=reason)
        self._step_up(operator, power, proof, now)

        if not subject_id.strip():
            # Un bersaglio vuoto renderebbe l'approvazione spendibile su
            # chiunque: e' *(c)* letto al contrario.
            raise ValueError("una proposta senza bersaglio non e' approvabile")

        # *(c)* vale anche per il gesto (D615a): un ruolo senza dire quale e'
        # una firma in bianco sul bersaglio.
        if power is Power.roles_assign and action not in ROLE_ACTIONS:
            raise ValueError("un roles_assign dice quale ruolo, o la revoca")
        if power is Power.announcement_publish and not self._is_current_draft(subject_id, action):
            # Si propone **la bozza di oggi** (C1): un'impronta vecchia o
            # inventata chiederebbe di approvare un testo che non c'e'.
            raise ValueError("un avviso si approva per l'impronta della bozza di oggi")
        if power not in (Power.roles_assign, Power.announcement_publish) and action is not None:
            raise ValueError(f"{power.value} non ha un gesto da scegliere")

        proposal = self._store.create_proposal(
            proposal_id=secrets.token_urlsafe(16),
            power=power,
            subject_id=subject_id,
            reason=reason.strip(),
            proposed_by=operator.operator_id,
            now=now,
            expires_at=now + PROPOSAL_TTL,
            action=action,
        )
        self._record(
            operator, power, subject_id, _with_action(action, reason), allowed=True, now=now
        )
        return proposal

    def approve(
        self,
        operator: Operator,
        proposal_id: str,
        *,
        proof: SecondFactor | None,
        now: datetime,
    ) -> Proposal:
        """Il secondo paio d'occhi.

        Tre rifiuti, e nessuno dei tre si distingue dall'altro nella risposta:
        la proposta non esiste o e' scaduta; **l'ha fatta chi sta approvando**;
        chi approva non ha il potere.

        **Anche qui si ritocca la chiave** (D369), ed e' il punto in cui conta
        di piu': senza, i quattro occhi sarebbero due persone **e una console
        aperta** — l'approvazione e' proprio il gesto che qualcuno potrebbe dare
        passando davanti a uno schermo di un collega.
        """
        proposal = self._store.proposal(proposal_id)
        if proposal is not None and proposal.used_at is not None:
            # Spesa o spenta da una modifica (D725): il rifiuto si legge (S4).
            self._record(
                operator,
                proposal.power,
                proposal.subject_id,
                _with_action(proposal.action, proposal.reason),
                allowed=False,
                now=now,
            )
            raise FourEyesError("proposta non valida")
        if proposal is None or proposal.expires_at <= now:
            raise FourEyesError("proposta non valida")

        alone = proposal.proposed_by == operator.operator_id
        # Gli avvisi contano solo gli Admin (D725, scelta dell'utente 5.11): un
        # Moderator non ha il potere, e senza questa riga un solo Admin con un
        # Moderator in servizio non pubblicherebbe mai. Gli altri poteri: D564.
        sole = (
            self._store.is_sole_admin(operator.operator_id)
            if proposal.power is Power.announcement_publish
            else self._store.is_sole_operator(operator.operator_id)
        )
        if alone and not sole:
            # *(a)*: un Admin con tutti i poteri resta **una persona sola**.
            # L'eccezione di D564 vale solo se un secondo non esiste.
            self._record(
                operator,
                proposal.power,
                proposal.subject_id,
                proposal.reason,
                allowed=False,
                now=now,
            )
            raise FourEyesError("proposta non valida")

        if proposal.power is Power.announcement_publish and not self._is_current_draft(
            proposal.subject_id, proposal.action
        ):
            # La bozza e' cambiata, o non e' piu' una bozza (C1). Il controllo
            # qui **registra** il rifiuto; a garantirlo e' la `WHERE`.
            self._record(
                operator,
                proposal.power,
                proposal.subject_id,
                _with_action(proposal.action, proposal.reason),
                allowed=False,
                now=now,
            )
            raise FourEyesError("proposta non valida")

        try:
            # *(b)*: chi approva deve saper fare l'azione, o non e' un secondo
            # paio d'occhi ma una firma. Il motivo e' quello della proposta —
            # chi approva approva **quello**, non uno suo.
            authorise(operator, proposal.power, reason=proposal.reason)
            self._step_up(operator, proposal.power, proof, now)
        except (NotAuthorised, ReasonRequired, StepUpRequired) as error:
            self._record(
                operator,
                proposal.power,
                proposal.subject_id,
                proposal.reason,
                allowed=False,
                now=now,
            )
            raise FourEyesError("proposta non valida") from error

        approved = self._store.approve_proposal(
            proposal_id=proposal_id,
            approved_by=operator.operator_id,
            now=now,
            only_admins_count=proposal.power is Power.announcement_publish,
        )
        if approved is None:
            # Due approvazioni simultanee, o la riga cambiata sotto: a decidere
            # e' la `WHERE` del database, non i controlli qui sopra — quelli
            # servono a **registrare** il motivo del rifiuto, non a garantirlo.
            raise FourEyesError("proposta non valida")

        self._record(
            operator,
            proposal.power,
            proposal.subject_id,
            (ALONE_MARK if approved.alone else "") + _with_action(proposal.action, proposal.reason),
            allowed=True,
            now=now,
        )
        return approved

    def spend(
        self,
        operator: Operator,
        proposal_id: str,
        power: Power,
        *,
        subject_id: str,
        now: datetime,
        action: str | None = None,
    ) -> Proposal:
        """Ritira l'autorizzazione **una volta sola**, o solleva.

        Si chiama **subito prima** di fare l'azione, e le si dice cosa si sta
        per fare: potere e bersaglio si confrontano con quelli approvati, o
        un'approvazione ottenuta per una cosa ne pagherebbe un'altra.

        Chi spende **non deve** essere chi ha proposto: puo' esserlo — e' il
        caso normale, chi propone poi esegue — e puo' essere il secondo. Quel
        che S6 chiede e' che le teste siano due, e a quel punto lo sono gia'.

        **Anche il rifiuto entra nel registro** (D615a, *(f)*): una spesa su un
        altro gesto o un altro bersaglio e' come si presenta chi prova a far
        pagare un'approvazione per un'altra cosa.
        """
        try:
            return self._spend(
                operator, proposal_id, power, subject_id=subject_id, now=now, action=action
            )
        except (FourEyesError, NotAuthorised, ReasonRequired):
            self._record(
                operator,
                power,
                subject_id,
                _with_action(action, f"proposta {proposal_id}", spent=True),
                allowed=False,
                now=now,
            )
            raise

    def _spend(
        self,
        operator: Operator,
        proposal_id: str,
        power: Power,
        *,
        subject_id: str,
        now: datetime,
        action: str | None,
    ) -> Proposal:
        proposal = self._store.proposal(proposal_id)
        if proposal is None or not proposal.is_approved(now):
            raise FourEyesError("nessuna autorizzazione valida")

        if (
            proposal.power is not power
            or proposal.subject_id != subject_id
            or proposal.action != action
        ):
            # *(c)*: l'approvazione vale per **quel** gesto su **quel**
            # bersaglio. Senza questo confronto si farebbe approvare la
            # cancellazione di un account di prova per spenderla su un altro.
            raise FourEyesError("nessuna autorizzazione valida")

        authorise(operator, power, reason=proposal.reason)

        spent = self._store.spend_proposal(proposal_id=proposal_id, now=now)
        if spent is None:
            # Due esecuzioni **simultanee**: la seconda trova la riga gia' spesa.
            #
            # Non e' un doppione di `is_approved()` sopra, e la differenza vale
            # la riga: quello ferma chi rispende **in sequenza**, questo ferma
            # chi rispende **nello stesso istante** — fra il `SELECT` e
            # l'`UPDATE` ci starebbe la finestra, e un'azione irreversibile e'
            # esattamente cio' che non deve passarci due volte. Tolto uno dei
            # due, un test cade; sono due difese di due cose diverse.
            raise FourEyesError("nessuna autorizzazione valida")

        # **Anche la spesa entra nel registro** (R93, D615a): proposta e
        # approvazione c'erano, il ritiro no. «Spesa» e non «eseguita»: si
        # spende prima di agire (D400), e il gesto puo' ancora fallire.
        self._record(
            operator,
            power,
            subject_id,
            _with_action(proposal.action, proposal.reason, spent=True),
            allowed=True,
            now=now,
        )
        return spent

    def _is_current_draft(self, announcement_id: str, action: str | None) -> bool:
        """L'avviso e' una bozza e `action` e' la sua impronta di adesso."""
        if action is None or _ANNOUNCEMENT_ACTION.fullmatch(action) is None:
            return False
        row = self._store.announcement(announcement_id)
        return (
            row is not None
            and row["state"] == "draft"
            and announcement_action(row["content_sha256"]) == action
        )

    def _step_up(
        self, operator: Operator, power: Power, proof: SecondFactor | None, now: datetime
    ) -> None:
        """La presenza, e che sia **di chi agisce** (D369).

        Due controlli e non uno: la prova e' fresca, e la credenziale che l'ha
        prodotta e' sua. Senza il secondo, due operatori nella stessa stanza
        sarebbero una persona sola travestita da due — e i quattro occhi
        cadrebbero proprio dal lato che difendono.
        """
        require_step_up(operator, power, proof, now)
        if proof is not None and not belongs_to(self._store, proof, operator):
            raise StepUpRequired(f"la prova non e' di chi agisce: {power.value}")

    def _record(
        self,
        operator: Operator,
        power: Power,
        subject_id: str,
        reason: str,
        *,
        allowed: bool,
        now: datetime,
    ) -> None:
        """Ogni passo entra nel registro (S4), rifiuti compresi.

        **Una proposta che nessuno approva e' un fatto che vale la pena
        vedere**: e' come si presenta un Admin compromesso che tenta e non
        trova il secondo.
        """
        self._store.append_audit(
            operator_id=operator.operator_id,
            role=operator.role,
            power=power,
            subject_id=subject_id,
            reason=reason,
            allowed=allowed,
            now=now,
        )
