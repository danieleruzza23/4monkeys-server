"""Chi e' Admin, chi e' Moderator, e cosa ciascuno puo' fare (D55, D56, D363).

Questo modulo e' **la guardia, non la console**. Non c'e' nessun endpoint qui
dentro e nessuna schermata da nessuna parte: prima esiste cio' che autorizza,
poi cio' che va autorizzato. Al contrario si costruirebbe un pulsante che
nasconde invece di un server che rifiuta, e S1 dice che nascondere un pulsante
non e' sicurezza.

Tre scelte che vale la pena non lasciare implicite.

*(a)* **I poteri sono un elenco chiuso, non una stringa.** Un potere sconosciuto
sarebbe un'azione senza regola di autorizzazione, cioe' un buco — la stessa
ragione per cui `OperationKind` e' chiuso. E la mappa ruolo -> poteri e'
**esplicita in tutt'e due i sensi**: il Moderator non e' "l'Admin meno
qualcosa", perche' un potere aggiunto domani entrerebbe da solo nel ruolo
sbagliato. D56 elenca anche i **non puo'**, e qui sono verificabili.

*(b)* **L'identita' Admin non e' l'identita' Utente.** `users` e' l'anagrafica
di chi va in montagna; un privilegio appeso a una sua colonna finirebbe per
essere letto — e prima o poi scritto — dagli stessi endpoint che servono
l'app. Una tabella separata rende **impossibile per costruzione** che una
richiesta dell'app trovi un ruolo da guardare.

*(c)* **Nessun Admin si crea da solo** (S3). Chi non ha ancora un Admin non ne
ottiene uno da questo codice: il primo si insedia fuori, con lo stesso gesto
con cui si insedia un database. Un `POST /admins` raggiungibile senza esserlo
gia' e' la scala che chi attacca cerca per prima.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum

#: Quanto dura una sessione di console.
#:
#: **Trenta minuti contro i trenta giorni dell'app** (S7), e la differenza e'
#: tutta nel bersaglio: la sessione di un utente vale i suoi dati, quella di un
#: Admin vale la piattaforma (R17). Chi lascia la console aperta e va a
#: prendere un caffe' non deve lasciare aperta anche la piattaforma.
ADMIN_SESSION_TTL = timedelta(minutes=30)


class AdminRole(StrEnum):
    """I due ruoli, disgiunti (D56).

    Non una gerarchia: l'Admin **non e'** un Moderator con qualcosa in piu'.
    Chi amministra la piattaforma non modera i contenuti, e questo e' il punto
    del minimo privilegio — non un residuo di come sono venuti i poteri.
    """

    #: Quotidiano, alto volume, azioni reversibili.
    moderator = "moderator"

    #: Raro, istituzionale, irreversibile.
    admin = "admin"


class Power(StrEnum):
    """Cosa si puo' fare. Elenco chiuso: quel che non e' qui non e' concesso."""

    # --- del Moderator (D56): contenuti ---------------------------------

    #: Applica o rifiuta le proposte di modifica alle vie (D16).
    route_edits_review = "route_edits_review"

    #: Nasconde o rimuove foto e bio segnalate (R14).
    reports_handle = "reports_handle"

    #: Sospende temporaneamente un utente dalla Community.
    community_suspend = "community_suspend"

    #: Marca e unisce i quasi-doppioni del catalogo (D16).
    catalogue_merge = "catalogue_merge"

    # --- dell'Admin (D56): piattaforma ----------------------------------

    #: Verifica e abilita gli account Rifugio.
    refuge_verify = "refuge_verify"

    #: Verifica e abilita gli account Azienda (D454a).
    #:
    #: **Separato da `refuge_verify` e non lo stesso potere**: i due registri
    #: hanno la stessa forma ma non la stessa portata. Un rifugio si mostra a
    #: chi lo cerca; un'azienda parla a ogni telefono, perche' quel che
    #: pubblica finisce nell'indice pubblico della Vetrina che scaricano tutti
    #: (D454b). Un solo potere per entrambi darebbe la seconda cosa a chi ha
    #: ricevuto la prima.
    company_verify = "company_verify"

    #: Assegna e revoca ruoli, Moderator compresi.
    roles_assign = "roles_assign"

    #: Cancella account e gestisce le richieste GDPR.
    account_delete = "account_delete"

    #: Configura i parametri di piattaforma: elenco chiuso in `parameters.py`
    #: (D614; il primo e' il tetto globale dei magic link).
    platform_configure = "platform_configure"

    #: Legge il log di audit.
    audit_read = "audit_read"

    #: Registra e revoca una disciplina (D333, D341, chiude il buco di R43).
    disciplines_register = "disciplines_register"

    #: Pubblica un pacchetto nel listino dei cataloghi (D272, D303).
    catalogs_publish = "catalogs_publish"

    #: Pubblica e ritira le voci della Vetrina (D440, attua D412).
    #:
    #: **Dell'Admin e non del Moderator** (D56): una vetrina e' un rapporto
    #: commerciale della piattaforma, non contenuto di un utente da moderare.
    showcase_publish = "showcase_publish"

    #: Accende e spegne le cinque vetrine di « Altro » (D586).
    #:
    #: **Dell'Admin** (D56), come `showcase_publish`: cosa mostra la piattaforma
    #: non e' contenuto di un utente. **Separato** dal pubblicare: spegnere una
    #: vetrina intera non e' ritirare una voce, e nel registro devono leggersi
    #: come due gesti.
    screen_switch = "screen_switch"

    #: Pubblica e ritira gli avvisi della piattaforma (D725).
    #:
    #: **Dell'Admin** (D56): un avviso parla a ogni telefono, come la Vetrina.
    #: **A quattro occhi**: un Admin compromesso da solo raggiungerebbe tutti
    #: con un link (R148). Si approva l'impronta del contenuto, nel gesto.
    announcement_publish = "announcement_publish"

    #: Elenca e toglie le chiusure permanenti dell'accesso per email (D702).
    #:
    #: **Dell'Admin** (D56): l'accesso e' piattaforma, come ruoli e
    #: cancellazioni. Lo sblocco azzera la scala delle chiusure.
    login_unlock = "login_unlock"

    #: Cerca una persona e ne legge il foglio (D439).
    #:
    #: **Sta di fianco ad `account_delete` e `roles_assign`, non dentro**: quei
    #: due agiscono su uno `user_id` che fin qui bisognava sapere gia'. Separarlo
    #: tiene vero il minimo privilegio — leggere non e' cancellare — e rende
    #: dicibile nel registro **che qualcuno ha guardato**, che e' un gesto suo.
    users_read = "users_read"

    #: Rende Pro o rimette Base un account dalla console (D884).
    #:
    #: **Dell'Admin** (D56): il piano e' piattaforma. Tocca solo i Pro dati da
    #: qui: un Pro pagato allo store non si toglie dalla console.
    plan_grant = "plan_grant"

    # --- di nessuno dei due: entrare -------------------------------------

    #: Aprire una sessione di console (D409).
    #:
    #: **Non e' un potere che un ruolo concede**, ed e' l'unica voce fuori da
    #: `POWERS`: sta qui perche' il registro parla di poteri, e l'accesso e' la
    #: riga che il registro deve avere piu' di ogni altra — un tentativo
    #: rifiutato non lascerebbe traccia da nessun'altra parte. Chiederla ad
    #: `authorise()` darebbe sempre di no, e sarebbe giusto: si entra prima di
    #: avere un ruolo da esercitare.
    session_open = "session_open"

    #: Una passkey aggiunta a un operatore (D637). **Non si concede**: e' la
    #: riga che dice quale chiave entra a nome di chi — dopo un `recover`,
    #: chi ha la casella e non la chiave potrebbe iscrivere la propria, e
    #: senza questa riga le sue sessioni sembrerebbero quelle vere.
    passkey_register = "passkey_register"


#: Cosa puo' un Moderator. **Scritto**, non dedotto per sottrazione.
_MODERATOR_POWERS: frozenset[Power] = frozenset(
    {
        Power.route_edits_review,
        Power.reports_handle,
        Power.community_suspend,
        Power.catalogue_merge,
    }
)

#: Cosa puo' un Admin. **Nessuna intersezione col Moderator** — un test lo
#: verifica, perche' e' la riga che rende vero "poteri disgiunti" (D56).
_ADMIN_POWERS: frozenset[Power] = frozenset(
    {
        Power.refuge_verify,
        Power.company_verify,
        Power.roles_assign,
        Power.account_delete,
        Power.platform_configure,
        Power.audit_read,
        Power.disciplines_register,
        Power.catalogs_publish,
        Power.users_read,
        Power.showcase_publish,
        Power.screen_switch,
        Power.announcement_publish,
        Power.login_unlock,
        Power.plan_grant,
    }
)

POWERS: dict[AdminRole, frozenset[Power]] = {
    AdminRole.moderator: _MODERATOR_POWERS,
    AdminRole.admin: _ADMIN_POWERS,
}

#: Le voci che **nessun ruolo concede**, e che percio' non sono in `POWERS`.
#:
#: Una sola, l'accesso: si entra **prima** di avere un ruolo da esercitare, e
#: `authorise(operator, Power.session_open)` darebbe sempre di no. Esiste
#: perche' il registro parla di poteri e l'accesso e' la riga che il registro
#: deve avere piu' di ogni altra. **L'elenco e' chiuso e un test lo confronta
#: con `Power`**: una voce nuova finisce in un ruolo o qui, mai in nessuno dei
#: due per distrazione.
UNGRANTED: frozenset[Power] = frozenset({Power.session_open, Power.passkey_register})

#: I poteri che nessuno esercita da solo (S6).
#:
#: Cancellare un account e assegnare un ruolo sono le due azioni da cui non si
#: torna indietro: la prima distrugge, la seconda **fabbrica chi puo'
#: distruggere**. Un Admin compromesso che se ne fa un secondo ha vinto due
#: volte, e questo elenco e' l'unica cosa che glielo impedisce.
FOUR_EYES: frozenset[Power] = frozenset(
    {Power.account_delete, Power.roles_assign, Power.announcement_publish}
)

#: I poteri che pretendono un motivo scritto (S7).
#:
#: Tutto cio' che tocca il contenuto o l'account di qualcuno. **Il motivo non
#: e' burocrazia**: e' l'unica parte del log che dice *perche'*, e senza di
#: essa un audit racconta una sequenza di gesti senza poter distinguere quello
#: legittimo da quello no.
REASON_REQUIRED: frozenset[Power] = FOUR_EYES | {
    Power.reports_handle,
    Power.community_suspend,
    Power.refuge_verify,
    Power.company_verify,
    Power.screen_switch,
    Power.login_unlock,
    Power.plan_grant,
    # Un tetto sbagliato ferma l'accesso di tutti o apre la posta a chiunque
    # (D614): il motivo dice perche' e' cambiato, lo step-up chi l'ha fatto.
    Power.platform_configure,
}


class NotAuthorised(Exception):
    """Chi chiede non ha questo potere, o non ha nessun ruolo.

    Un tipo solo per tutt'e due i casi: chi prova non deve poter distinguere
    "non sei niente" da "sei Moderator e questo e' dell'Admin". Distinguere
    dice a chi bussa quanto e' vicino.
    """

    def __init__(self, power: Power) -> None:
        super().__init__(f"non autorizzato: {power.value}")
        self.power = power


class ReasonRequired(Exception):
    """L'azione pretende un motivo, e non e' arrivato (S7)."""

    def __init__(self, power: Power) -> None:
        super().__init__(f"serve un motivo per: {power.value}")
        self.power = power


@dataclass(frozen=True, slots=True)
class Operator:
    """Chi sta usando la console.

    Deliberatamente **senza email e senza nome**: al server serve sapere chi
    autorizza e chi firma il log, non chi e'. Il recapito di un operatore sta
    dove sta quello di chiunque altro, e non passa da ogni richiesta.
    """

    operator_id: str
    role: AdminRole
    created_at: datetime

    #: Quando gli e' stato tolto il ruolo (D401), o `None` se e' in servizio.
    #:
    #: **Si revoca, non si cancella**: `audit_log` nomina `operator_id`, e una
    #: riga sparita toglierebbe dal registro il nome di chi ha agito. Chi e'
    #: revocato **non entra e non esercita niente**: `is_active` lo dice, e la
    #: guardia lo chiede prima del ruolo — un revocato con un gettone ancora
    #: fresco sarebbe un ruolo tolto che continua a valere trenta minuti.
    revoked_at: datetime | None = None

    @property
    def is_active(self) -> bool:
        return self.revoked_at is None

    @property
    def powers(self) -> frozenset[Power]:
        return POWERS[self.role]

    def can(self, power: Power) -> bool:
        return power in self.powers


@dataclass(frozen=True, slots=True)
class Credential:
    """Una passkey registrata da un operatore (D366).

    Sta qui e non in `passkeys.py` perche' `Store` la deve costruire, e
    `passkeys.py` dipende da `Store`: tenerla nel modulo base e' quel che
    impedisce il ciclo. **La chiave e' pubblica e non e' un segreto**: chi la
    legge non puo' firmare, e il segreto non esce mai dall'authenticator.
    """

    credential_id: bytes
    operator_id: str
    public_key: bytes

    #: L'ultimo contatore visto. Cresce a ogni firma, se l'authenticator lo usa.
    sign_count: int

    #: `single_device` o `multi_device` (D367). Una credenziale sincronizzata
    #: non tiene il contatore per costruzione: e' copiata apposta, e la console
    #: la rifiuta. Si conserva per **confrontarla a ogni accesso**: una chiave
    #: che cambia natura e' stata esportata.
    #:
    #: **Non c'e' un `backed_up` accanto**, e non e' una dimenticanza: la
    #: console accetta solo `single_device`, che per definizione non e' copiata
    #: altrove — la colonna varrebbe sempre lo stesso, cioe' rumore che finge
    #: di essere un dato.
    device_type: str

    created_at: datetime
    last_used_at: datetime | None


#: Quanto vale un'approvazione prima di dover essere richiesta di nuovo (D368).
#:
#: **Quindici minuti dal momento in cui il secondo ha approvato.** Piu' corta
#: della proposta perche' da qui in poi l'azione **si puo' fare**: e' la
#: finestra in cui una console lasciata aperta cancella un account.
APPROVAL_TTL = timedelta(minutes=15)


@dataclass(frozen=True, slots=True)
class Proposal:
    """Un'azione irreversibile in attesa del secondo paio d'occhi (D368, S6).

    Sta qui e non in `four_eyes.py` per la stessa ragione di [Credential]:
    `Store` la deve costruire, e `four_eyes` dipende da `Store`.

    Porta **tutto cio' che si approva**: chi, cosa, su chi, perche'. Se il
    bersaglio non stesse qui dentro, approvare vorrebbe dire firmare in bianco.
    """

    proposal_id: str
    power: Power
    subject_id: str
    reason: str

    #: **Quale gesto** sul bersaglio (R93, D615a): per `roles_assign`
    #: `role:<ruolo>` o `revoke`, altrimenti None. Senza, «declassa X» si
    #: spendeva su «X diventa Admin».
    action: str | None

    proposed_by: str
    proposed_at: datetime
    expires_at: datetime

    #: Chi ha approvato, e quando. `None` finche' nessuno l'ha fatto.
    approved_by: str | None
    approved_at: datetime | None

    #: Quando e' stata spesa. Una spesa non torna disponibile.
    used_at: datetime | None

    @property
    def alone(self) -> bool:
        """Approvata da chi l'ha proposta: l'operatore era l'unico (D564)."""
        return self.approved_by is not None and self.approved_by == self.proposed_by

    def is_approved(self, now: datetime) -> bool:
        """Approvata, non ancora spesa, e ancora fresca."""
        if self.approved_by is None or self.approved_at is None or self.used_at is not None:
            return False
        return now - self.approved_at <= APPROVAL_TTL


def authorise(
    operator: Operator | None,
    power: Power,
    *,
    reason: str | None = None,
    reading: bool = False,
) -> None:
    """La guardia. Passa in silenzio, o solleva.

    Chiamata a **ogni** richiesta e non una volta all'accesso (S1): un
    controllo fatto al login autorizza il resto della sessione, che e'
    esattamente cio' che un gettone rubato sfrutta.

    `operator=None` — nessun ruolo — cade nello stesso errore di un ruolo
    sbagliato, e non in uno suo: e' l'unico modo perche' un endpoint scritto
    male fallisca chiuso invece che aperto.

    **Un revocato cade qui, insieme agli altri due** (D401): la revoca vale
    subito e su ogni potere, e questo e' il solo punto da cui passano tutti —
    scritta altrove sarebbe una riga da ricordare a ogni endpoint nuovo. Il
    gettone puo' essere ancora fresco: un ruolo tolto che valesse fino alla
    scadenza sarebbe mezz'ora di poteri dopo la revoca.
    """
    if operator is None or not operator.is_active or not operator.can(power):
        raise NotAuthorised(power)

    # **`reading` salta il motivo, non il ruolo** (D403). Un potere che
    # scrivendo tocca l'account di qualcuno sta in `REASON_REQUIRED`, ma
    # *guardare* l'elenco che quel potere governa non e' il gesto che il motivo
    # descrive: chiederlo a ogni consultazione lo farebbe scrivere a caso, ed e'
    # lo stesso ragionamento per cui leggere il registro non chiede lo step-up
    # (D369d). **Chi legge passa comunque da qui**, o il controllo del ruolo
    # finirebbe scritto a mano in un endpoint — che e' la riga che D401 ha messo
    # in un posto solo apposta.
    if reading:
        return

    if power in REASON_REQUIRED and not (reason or "").strip():
        raise ReasonRequired(power)
