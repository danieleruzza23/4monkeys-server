"""Gli endpoint della console (D370). **Un'applicazione a parte, non un router.**

D55 chiede deploy e host separati. Montare queste rotte dentro `app.py`
darebbe la stessa forma con un `prefix` diverso — e la separazione diventerebbe
una convenzione di percorso invece di un confine: basterebbe un reverse proxy
distratto perche' `/admin/...` risponda dal dominio dell'app.

Qui c'e' un `FastAPI` suo, che si serve da un processo suo. Il costo e' una
riga di configurazione in piu' nel deploy; il guadagno e' che **l'API
dell'utente non ha nessuna rotta di amministrazione da esporre per sbaglio**,
qualunque cosa faccia chi la mette online.

Quattro scelte che vale la pena non lasciare implicite.

*(a)* **Nessun CORS.** L'app dell'utente lo monta per il web (D276); qui non
c'e', e non e' una dimenticanza: la console si serve **dalla stessa origine**
del suo browser, e un elenco di origini ammesse sarebbe un elenco di posti da
cui una pagina puo' provare a parlare con la piattaforma.

*(b)* **Ogni rotta risolve l'operatore dal gettone** (S1). Nessun corpo dice
chi sta agendo: quel che il client manda e' un gettone, chi sia lo dice il
server. E il gettone della console vive in una tabella diversa da quello
dell'app — non c'e' modo di entrare qui con una sessione dell'app.

*(c)* **La prova del secondo fattore viaggia in un header, non nel corpo.**
Sta accanto alla credenziale perche' *e'* una credenziale: nel corpo finirebbe
nei log di chi registra i payload, e un `SecondFactor` catturato vale due
minuti — pochi, ma non zero.

*(d)* **Le risposte non dicono quale controllo ha fallito.** Un solo 403 per
ruolo sbagliato, motivo mancante e prova stantia sarebbe pero' un errore
opposto: chi ha diritto non saprebbe cosa fare. La riga di confine e' **403 per
tutto cio' che riguarda i permessi** (e non dice quale), **401 quando serve
ritoccare la chiave** — perche' quello non e' un permesso mancante ma una
credenziale da rinnovare, e chi ha diritto deve sapere che tocca la chiave.
"""

from __future__ import annotations

import logging
import secrets
import sqlite3
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Annotated, Literal
from uuid import uuid4

from fastapi import (
    BackgroundTasks,
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Request,
    Response,
    status,
)
from pydantic import BaseModel, Field, field_validator, model_validator

from . import c2c_scan, catalogs, disciplines, parameters, plans, showcase
from .access_gate import AccessGate, AccessVerifier
from .admin import (
    ADMIN_SESSION_TTL,
    AdminRole,
    NotAuthorised,
    Operator,
    Power,
    ReasonRequired,
    authorise,
)
from .admin_auth import AdminAuth, AdminAuthError, SecondFactor, SecondFactorMissing
from .announcement_image import BadImage, reencode
from .announcement_markdown import parse as parse_announcement
from .announcements import problems_for
from .audit import AuditEntry, verify_chain
from .auth import (
    LOGIN_CODE_FAILURES_SEED,
    LOGIN_CODE_FORMAT_SEED,
    new_token,
    normalise_email,
    token_hash,
)
from .body_limit import BodyLimit
from .c2c_client import C2CClient, urllib_fetch
from .c2c_scan import Scanner, ScanRunning, load_areas
from .config import Settings, settings_from_env
from .crowding import PARTY_MAX
from .four_eyes import (
    INSTALL_PREFIX,
    REVOKE,
    FourEyes,
    FourEyesError,
    announcement_action,
    install_action,
    role_action,
)
from .genesi import Genesi, GenesiError
from .passkeys import PasskeyError, Passkeys
from .step_up import (
    STEP_UP_FRESHNESS,
    STEP_UP_REQUIRED,
    StepUpRequired,
    belongs_to,
    require_step_up,
)
from .store import SHARES_PER_DAY, LastAdmin, Registry, Store
from .tags import tag_key

Clock = Callable[[], datetime]

#: Quante chiavi tiene un operatore (D847c): PC, telefono, una di scorta e margine.
PASSKEYS_PER_OPERATOR = 5


class SessionIn(BaseModel):
    """La risposta WebAuthn del browser.

    Il **primo** fattore non sta qui ma nell'header `link-token`: e' una
    credenziale, e le credenziali non viaggiano nel corpo — quello finisce nei
    log di chi registra i payload.
    """

    # **Opzionale nel corpo, mai nell'accesso**: un corpo senza `response` cade
    # su `_unauthorised()` come una firma sbagliata, invece di un 422 che dica
    # quale campo manca. Il ponteggio che entrava senza chiave e' tolto (D677).
    response: str | None = Field(default=None, min_length=1, max_length=20000)


class EnrolIn(BaseModel):
    """La risposta del browser che ha appena **creato** una passkey.

    Stessa forma di `SessionIn` e per la stessa ragione: il primo fattore sta
    nell'header, qui c'e' solo cio' che l'authenticator ha firmato.
    """

    response: str = Field(min_length=1, max_length=20000)


class ProposeIn(BaseModel):
    """Cosa si propone.

    **Nessun campo dice chi propone**: lo dice il gettone (S1). Un
    `proposed_by` nel corpo sarebbe un modo di agire a nome di un altro.
    """

    power: Power
    subject_id: str = Field(min_length=1, max_length=200)
    reason: str = Field(min_length=1, max_length=1000)
    #: Per `roles_assign`: `role:<ruolo>` o `revoke` (R93, D615a); per gli avvisi
    #: `sha256:<impronta>` (D725, 71 caratteri).
    action: str | None = Field(default=None, max_length=80)


class RoleIn(BaseModel):
    """Il ruolo nuovo. **Nessun campo dice chi lo assegna**: lo dice il gettone."""

    role: AdminRole


class InstallIn(BaseModel):
    """Chi si insedia: recapito e ruolo. **Nessun campo dice chi lo insedia**."""

    email: str = Field(min_length=3, max_length=320)
    role: AdminRole

    @field_validator("email")
    @classmethod
    def _looks_like_an_email(cls, value: str) -> str:
        if "@" not in value.strip():
            raise ValueError("recapito non valido")
        return value


class OperatorOut(BaseModel):
    """Un operatore come lo vede la console.

    **Senza email** (R17, e come `Operator` lato server): un elenco di recapiti
    di amministratori e' quel che serve a chi prepara un phishing.
    """

    operator_id: str
    role: AdminRole
    revoked_at: datetime | None


class RefugeIn(BaseModel):
    """Un `@rifTag` e la casella che lo puo' rivendicare (D403)."""

    tag: str = Field(min_length=1, max_length=64)
    email: str = Field(min_length=3, max_length=320)
    #: Perche'. `refuge_verify` sta in `REASON_REQUIRED` (S7): tocca l'account
    #: di qualcuno, e senza il motivo l'audit direbbe *cosa* senza *perche'*.
    reason: str = Field(min_length=1, max_length=1000)
    #: «Anche Utente» (spec ruoli). **Assente = invariato**.
    user_role: bool | None = None


class CompanyIn(BaseModel):
    """Un tag d'azienda, la casella intestataria e il nome esteso (D454a).

    **Tre campi e non due come `RefugeIn`**: il nome compare sotto quel che
    l'azienda pubblica, e `company_name` non ricade su nessun ripiego — un
    nome inventato direbbe a chi legge una vetrina che a pubblicare e' stato
    qualcuno che non esiste.
    """

    tag: str = Field(min_length=1, max_length=64)
    email: str = Field(min_length=3, max_length=320)
    name: str = Field(min_length=1, max_length=200)
    #: Perche'. `company_verify` sta in `REASON_REQUIRED` (S7), per la stessa
    #: ragione di `refuge_verify`: tocca l'account di qualcuno.
    reason: str = Field(min_length=1, max_length=1000)
    #: Le vetrine in cui puo' pubblicare dall'app (D832e). **Assente = come
    #: prima**: il caricamento da file (D632) non le porta.
    kinds: list[str] | None = None
    #: «Anche Utente» (spec ruoli). **Assente = invariato**.
    user_role: bool | None = None

    @field_validator("kinds")
    @classmethod
    def _known_kinds(cls, value: list[str] | None) -> list[str] | None:
        if value is not None and any(kind not in showcase.KINDS for kind in value):
            raise ValueError("unknown_kind")
        return value


class ReasonIn(BaseModel):
    """Il motivo di un `DELETE`, **nel corpo e non nella query** (S7).

    In query finiva nei log d'accesso di ogni proxy davanti alla console: il
    motivo di un'azione su una persona e' una riga del registro (S4), non
    dell'URL. Vuoto passa: lo rifiuta `authorise` (S7), come prima.
    """

    reason: str = Field(max_length=1000)


class SuspensionIn(BaseModel):
    """Perche' si sospende (D397). Il bersaglio sta nel percorso."""

    reason: str = Field(min_length=1, max_length=1000)


class LoginLockoutOut(BaseModel):
    """Una chiusura permanente dell'accesso (D702). L'email c'e' solo qui."""

    email: str
    locked_at: str


class ProAccountOut(BaseModel):
    """Un account Pro o in Prova valido (D879). L'email c'e' (D879d)."""

    user_tag: str
    email: str
    plan: str
    expires_at: str
    store: str


class ProAccountsOut(BaseModel):
    """L'elenco col totale in cima (D879c): il totale e' quante righe."""

    total: int
    accounts: list[ProAccountOut]


class LoginUnlockIn(BaseModel):
    """Chi si sblocca e perche'. **L'email nel corpo, non nel percorso** (S7)."""

    email: str = Field(max_length=320)
    reason: str = Field(max_length=1000)


class ReporterOut(BaseModel):
    """Chi ha segnalato un contenuto, e perche' (D408).

    **Il Moderator lo vede**: serve a pesare la segnalazione — dieci persone
    diverse non sono una che insiste — e a riconoscere chi ne manda a raffica.
    **Non esce mai verso l'app**: nessuna rotta dell'utente legge questa
    tabella, e chi e' segnalato non sa da chi.
    """

    reporter_id: str
    reason: str
    reported_at: str


class ReportOut(BaseModel):
    """Una voce della coda: **un contenuto segnalato**, non una segnalazione.

    Aggregata per bersaglio e contenuto, con **quante** persone l'hanno
    segnalato: una coda che non lo dicesse costringerebbe a contare a occhio.
    """

    subject_id: str
    what: str
    reports: int
    last_at: str
    reporters: list[ReporterOut]


class ReportedRouteNoteOut(BaseModel):
    """Un'annotazione segnalata (D891): il testo, la via e quante segnalazioni.
    Chi l'ha scritta non c'e': l'annotazione e' anonima."""

    note_id: str
    route: str
    wall: str
    day: str
    body: str
    reports: int
    last_at: str


class TakedownIn(BaseModel):
    """Cosa si toglie, e perche' (D407)."""

    #: `photo` o `bio`. **Elenco chiuso, come lato database**: un valore
    #: sconosciuto sarebbe una rimozione che nessuna lettura applica — cioe' un
    #: 204 che non toglie niente.
    what: Literal["photo", "bio"]
    reason: str = Field(min_length=1, max_length=1000)


class TakedownOut(BaseModel):
    """Una rimozione come la vede la console.

    **Porta lo `user_id` e non il tag**, come `SuspensionOut`: il tag cambia
    (D400a), e chi rilegge l'elenco lo confronta con quel che il registro ha
    scritto.
    """

    user_id: str
    what: str
    reason: str
    removed_by: str
    removed_at: str


class SuspensionOut(BaseModel):
    """Una sospensione come la vede la console.

    **Porta lo `user_id` e non il tag**: il tag cambia (D400a), e chi legge
    l'elenco lo confronta con quel che il registro ha scritto.
    """

    user_id: str
    reason: str
    suspended_by: str
    suspended_at: str


# Sigla di zona: `global` o ISO 3166-2 (`IT-25`, `SI-009`, `FR-ARA`).
ZONE_PATTERN = r"^(global|[A-Z]{2}-[A-Z0-9]{1,3})$"


class PackageIn(BaseModel):
    """Una voce del listino (D404).

    **L'impronta e' obbligatoria**: senza, il device non potrebbe verificare
    niente, e l'unica difesa di D272c diventerebbe facoltativa. La forma la
    controlla il `pattern`, che il contenuto sia giusto lo dice solo il device
    scaricando.
    """

    # **Un segmento solo** (D631): il telefono ne fa un percorso, e `../..`
    # gli faceva cancellare la cartella del database. Stessa forma di
    # `isZoneCode` nell'app.
    zone: str = Field(pattern=ZONE_PATTERN)
    kind: str = Field(min_length=1, max_length=32)
    detail: str | None = Field(default=None, max_length=64)
    version: str = Field(min_length=1, max_length=32)
    url: str = Field(min_length=8, max_length=2000)
    sha256: str = Field(pattern=r"^[0-9a-fA-F]{64}$")
    bytes_: int | None = Field(default=None, ge=0, alias="bytes")
    reason: str = Field(min_length=1, max_length=1000)


class C2CDecisionIn(BaseModel):
    """Solo id c2c: la via a cui collegare la decide il server dal salvato (S1)."""

    ids: list[str] = Field(default_factory=list, max_length=500)
    reason: str = Field(min_length=1, max_length=500)
    link: list[str] = Field(default_factory=list, max_length=500)

    @model_validator(mode="after")
    def _at_least_one(self) -> C2CDecisionIn:
        if not self.ids and not self.link:
            raise ValueError("ids o link: almeno uno")
        return self


class C2CScanIn(BaseModel):
    reason: str = Field(min_length=1, max_length=500)


class CandidateOut(BaseModel):
    c2c_id: str
    zone: str
    discipline: str
    title: str
    route_type: str | None = None
    state: str
    reason: str | None = None
    found_at: str
    decided_at: str | None = None
    commit_sha: str | None = None
    match_kind: str | None = None
    match_route_id: str | None = None
    match_label: str | None = None


class PackageOut(BaseModel):
    """Una voce del listino come la vede la console.

    **I byte ci sono**: si ripubblicano insieme all'impronta (D323c), e una
    console che non li mostra fa riscrivere l'impronta lasciando indietro il
    peso.
    """

    zone: str
    kind: str
    detail: str | None
    version: str
    url: str
    sha256: str
    bytes_: int | None = Field(default=None, serialization_alias="bytes")


class DisciplineIn(BaseModel):
    """Una disciplina da registrare (D404, attua D341a).

    **Nessun campo `enabled`**: registrare accende, e a spegnere e' il `DELETE`.
    Un interruttore nel corpo darebbe due modi di fare la stessa cosa, e uno dei
    due finirebbe per non passare dal registro.
    """

    id: str = Field(min_length=2, max_length=30)
    name: str = Field(min_length=1, max_length=64)
    colour: str = Field(pattern=r"^#[0-9a-fA-F]{6}$")
    icon: str = Field(min_length=1, max_length=64)
    position: int = Field(default=0, ge=0, le=999)
    reason: str = Field(min_length=1, max_length=1000)


class DisciplineOut(BaseModel):
    """Una disciplina come la vede la console. **Spente comprese** (D383)."""

    id: str
    name: str
    colour: str
    icon: str
    enabled: bool
    position: int


class ShowcaseCategoryIn(BaseModel):
    """Una pastiglia di vetrina (D412b)."""

    id: str = Field(min_length=1, max_length=64)
    kind: str = Field(min_length=1, max_length=32)
    label: str = Field(min_length=1, max_length=120)
    logo: str | None = Field(default=None, max_length=120)
    enabled: bool = True
    position: int = 0

    @field_validator("kind")
    @classmethod
    def _known_kind(cls, value: str) -> str:
        # **Le cinque sono un elenco chiuso**: una vetrina che il device non ha
        # sarebbe contenuto pubblicato dove nessuno lo guarda.
        if value not in showcase.KINDS:
            raise ValueError("unknown_kind")
        return value


class ScreenSwitchIn(BaseModel):
    """Accende o spegne una vetrina di « Altro » (D586)."""

    enabled: bool
    #: **Obbligatorio** (S7): spegnere una vetrina toglie qualcosa a ogni
    #: telefono, e il registro deve poter dire perche'.
    reason: str = Field(min_length=1, max_length=500)


class ScreenSwitchOut(BaseModel):
    kind: str
    enabled: bool
    reason: str | None = None
    changed_at: str | None = None


class AuditChainOut(BaseModel):
    """L'esito del ricalcolo della catena: dove si rompe, o `None`."""

    entries: int
    broken_at_seq: int | None


class ParameterIn(BaseModel):
    """Il nuovo valore di un parametro di piattaforma (D614)."""

    value: int
    #: **Obbligatorio** (S7): il registro deve dire perche' un tetto e' cambiato.
    reason: str = Field(min_length=1, max_length=500)


class ParameterOut(BaseModel):
    key: str
    value: int
    #: `console` se un Admin l'ha scritto, `seed` se vale ancora l'ambiente.
    source: Literal["console", "seed"]
    seed: int
    minimum: int
    maximum: int
    #: Per un parametro che e' una scelta (D687): valore -> nome, che la
    #: console traduce. `None` per una misura.
    choices: dict[int, str] | None = None
    reason: str | None = None
    changed_by: str | None = None
    changed_at: str | None = None


class ShowcaseItemIn(BaseModel):
    """Una voce in vetrina. **Rimanda, non racconta** (D412c)."""

    id: str = Field(min_length=1, max_length=64)
    kind: str = Field(min_length=1, max_length=32)
    category_id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=200)
    link: str = Field(min_length=1, max_length=2000)
    subtitle: str | None = Field(default=None, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    image: str | None = Field(default=None, max_length=200)
    author: str | None = Field(default=None, max_length=200)
    year: int | None = None
    published_on: str | None = Field(default=None, max_length=40)
    #: **In centesimi** (D440d), mai un decimale.
    price: int | None = Field(default=None, ge=0)
    seats: int | None = Field(default=None, ge=0)
    taken_seats: int | None = Field(default=None, ge=0)
    starts_at: str | None = Field(default=None, max_length=40)
    ends_at: str | None = Field(default=None, max_length=40)
    places: list[str] = Field(default_factory=list)
    enabled: bool = True
    position: int = 0

    @field_validator("kind")
    @classmethod
    def _known_kind(cls, value: str) -> str:
        if value not in showcase.KINDS:
            raise ValueError("unknown_kind")
        return value

    @field_validator("link")
    @classmethod
    def _openable(cls, value: str) -> str:
        """**Il link si valida scrivendo** (D440b)."""
        try:
            return showcase.check_link(value)
        except showcase.BadLink as error:
            raise ValueError(str(error)) from error

    @field_validator("places")
    @classmethod
    def _no_separator(cls, value: list[str]) -> list[str]:
        # I luoghi viaggiano separati da `;` (D300): uno che lo contenesse si
        # spaccherebbe in due rileggendolo, e nessun test se ne accorgerebbe.
        if any(";" in place for place in value):
            raise ValueError("semicolon_in_place")
        return value


class ShowcaseCategoryOut(ShowcaseCategoryIn):
    """Come la rilegge la console: con chi e quando."""

    published_by: str | None = None
    published_at: str


class ShowcaseItemOut(ShowcaseItemIn):
    published_by: str | None = None
    published_at: str


class PersonFound(BaseModel):
    """Una persona trovata cercando (D439).

    **Quel poco che serve a riconoscerla e ad aprirne il foglio**: chi cerca sta
    scegliendo, non ancora guardando.
    """

    user_id: str
    user_tag: str
    email: str
    created_at: str


class PersonSuspension(BaseModel):
    """La sospensione, se c'e'."""

    reason: str
    suspended_by: str
    suspended_at: str


class PersonPlan(BaseModel):
    """Il Pro o la Prova che vale adesso (D884). Assente = Base."""

    plan: str
    expires_at: str
    #: `console` se l'ha dato un Admin, altrimenti lo store che l'ha venduto.
    source: str


class PersonPlanIn(BaseModel):
    """Rendi Pro (D884). `expires_at` `None` = permanente."""

    expires_at: datetime | None = None
    reason: str = Field(max_length=1000)


class PersonSheet(BaseModel):
    """Il foglio di una persona: **l'elenco positivo di D439a**.

    Ogni campo che esce e' scritto qui. **La posizione di D207 non c'e'**, e non
    per un filtro: la query non la nomina (S5). **Delle attivita' condivise c'e'
    il numero, mai le righe** (D439c) — leggere i piani vorrebbe dire sapere
    dove sono le persone.

    **Versione dell'app e stato della sincronizzazione non ci sono perche' il
    server non li ha** (D439b): mostrarli vuoti direbbe che esistono e che quel
    telefono non li manda.
    """

    user_id: str
    user_tag: str
    email: str
    created_at: str
    #: Ricavato da `sessions`, non conservato su `users`.
    last_seen_at: str | None
    live_sessions: int
    in_community: bool
    is_refuge: bool
    shared_activities: int
    suspension: PersonSuspension | None
    plan: PersonPlan | None = None


class CompanyOut(BaseModel):
    """Un'azienda nel registro. L'email c'e' per la ragione di `RefugeOut`."""

    tag: str
    email: str
    name: str
    kinds: list[str] = []
    user_role: bool = False


class RefugeOut(BaseModel):
    """Un rifugio nel registro.

    **L'email c'e', al contrario di `OperatorOut`**, e la differenza e' quale
    recapito sia: quello di un operatore apre la piattaforma (R17), questo e'
    il contatto pubblico di un rifugio — l'Admin lo deve rileggere per
    accorgersi di un errore di battitura, che qui vuol dire un tag intestato
    alla casella sbagliata.
    """

    tag: str
    email: str
    user_role: bool = False


class ProposalOut(BaseModel):
    """Una proposta come la vede la console.

    **Non porta la chiave pubblica di nessuno ne' l'email di chi ha proposto**:
    gli identificatori bastano a mostrare la cerimonia, e un elenco di recapiti
    di amministratori e' quel che serve a chi prepara un phishing (R17).
    """

    proposal_id: str
    power: Power
    subject_id: str
    reason: str
    proposed_by: str
    approved_by: str | None
    expires_at: datetime
    #: Il gesto approvato (D615a): chi approva deve vedere **quale** ruolo.
    action: str | None = None

    #: Approvata da chi l'ha proposta, perche' era l'unico operatore (D564):
    #: la console lo dice invece di mostrarla come un'approvazione qualsiasi.
    alone: bool = False


class AuditOut(BaseModel):
    """Una riga del registro."""

    seq: int
    operator_id: str
    role: str
    power: str
    subject_id: str | None
    reason: str | None
    allowed: bool
    created_at: datetime
    entry_hash: str


class AnnouncementBodyIn(BaseModel):
    body_md: str = Field(max_length=20_000)


class AnnouncementWithdrawIn(BaseModel):
    reason: str = Field(max_length=1000)


class AnnouncementOut(BaseModel):
    id: str
    state: str
    body_md: str | None
    image_sha256: str | None
    content_sha256: str | None
    created_at: str
    published_at: str | None
    withdrawn_at: str | None
    problems: list[str]
    blocks: list[dict]

    @classmethod
    def of(cls, row: dict) -> AnnouncementOut:
        body = row["body_md"]
        return cls(
            id=row["id"],
            state=row["state"],
            body_md=body,
            image_sha256=row["image_sha256"],
            content_sha256=row["content_sha256"],
            created_at=row["created_at"],
            published_at=row["published_at"],
            withdrawn_at=row["withdrawn_at"],
            problems=problems_for(body, has_image=row["image_sha256"] is not None)
            if body is not None
            else [],
            blocks=parse_announcement(body).blocks if body is not None else [],
        )


class AnnouncementPreviewOut(BaseModel):
    blocks: list[dict]
    problems: list[str]


def create_admin_app(
    *,
    settings: Settings | None = None,
    store: Store | None = None,
    now: Clock | None = None,
    access: AccessVerifier | None = None,
    c2c: Scanner | None = None,
) -> FastAPI:
    """Costruisce la console. Dipendenze iniettabili, come per l'app utente."""
    from .app import _deliver, utc_now

    resolved = settings or settings_from_env()
    resolved.verify()
    clock: Clock = now or utc_now
    database = store if store is not None else Store(resolved.database_path)

    genesi = (
        Genesi(
            Path(resolved.genesi_path),
            Path(resolved.genesi_ssh_key) if resolved.genesi_ssh_key else None,
        )
        if resolved.genesi_path
        else None
    )
    scanner = c2c or (
        Scanner(database, C2CClient(urllib_fetch), genesi, load_areas(), clock) if genesi else None
    )

    admin_auth = AdminAuth(database)
    four_eyes = FourEyes(database)

    # **Senza RP ID e origine la console non ha un secondo fattore**, quindi non
    # apre sessioni: `Settings.verify()` garantisce che i due ci siano o manchino
    # insieme (D366), e qui il `None` diventa «spenta» invece di «aperta».
    passkeys = (
        Passkeys(database, rp_id=resolved.admin_rp_id, origin=resolved.admin_origin)
        if resolved.admin_rp_id
        else None
    )

    # **Console accesa fuori da `dev_mode` = Access verificato qui** (D651).
    # Senza, la console risponde a chi va dritto all'IP: il server non parte.
    if access is None and resolved.admin_access_team_domain:
        access = AccessVerifier(
            team_domain=resolved.admin_access_team_domain, aud=resolved.admin_access_aud
        )
    if access is None and resolved.admin_rp_id:
        if not resolved.dev_mode:
            raise ValueError(
                "console accesa senza FOUR_MONKEYS_ADMIN_ACCESS_TEAM_DOMAIN e "
                "FOUR_MONKEYS_ADMIN_ACCESS_AUD: chi salta Cloudflare Access "
                "arriverebbe alla console (D651, R123)."
            )
        logging.getLogger("uvicorn.error").warning(
            "DEV (D651): la console non verifica Cloudflare Access."
        )

    app = FastAPI(
        title="4Monkeys — console",
        summary="Admin e Moderator, su un host separato dall'app (D55).",
    )
    app.add_middleware(BodyLimit)

    @app.middleware("http")
    async def _c2c_weekly(request, call_next):
        # Come la scopa (D203): a ogni richiesta, al piu' un giro a settimana.
        # Un guasto qui non rompe la richiesta, ma resta nel log (D372).
        if scanner is not None:
            try:
                if scanner.due():
                    scanner.start_in_background()
            except Exception:
                logging.getLogger(__name__).exception("giro c2c: innesco fallito")
        return await call_next(request)

    if access is not None:
        # Aggiunto per ultimo = il piu' esterno: si rifiuta prima di leggere il corpo.
        app.add_middleware(AccessGate, verifier=access)

    def current_operator(
        authorization: Annotated[str | None, Header()] = None,
    ) -> Operator:
        """Chi sta usando la console, a **ogni** richiesta (S1).

        La sessione dura trenta minuti: la stessa chiamata, mezz'ora dopo,
        risponde 401 (S7).
        """
        if authorization is None or not authorization.startswith("Bearer "):
            raise _unauthorised()
        try:
            return admin_auth.operator_for(authorization.removeprefix("Bearer "), clock())
        except AdminAuthError as error:
            raise _unauthorised() from error

    operator_dep = Depends(current_operator)

    def step_up_proof(
        operator: Operator = operator_dep,
        x_step_up: Annotated[str | None, Header()] = None,
    ) -> SecondFactor | None:
        """La prova del secondo fattore, dall'header, **spesa qui**.

        **L'header porta il gettone opaco che `/step-up` ha emesso** (D532a), non
        un testo da interpretare: chi e quando li dice la riga del server. Una
        prova sconosciuta, gia' spesa o di un altro operatore diventa `None`,
        cioe' «nessuna prova» — **non un 422**, o la forma dell'header direbbe
        a chi prova se ha indovinato il campo.
        """
        if not x_step_up:
            return None
        redeemed = database.redeem_step_up(
            token_hash=token_hash(x_step_up), operator_id=operator.operator_id, now=clock()
        )
        if redeemed is None:
            return None
        credential_id, verified_at = redeemed
        return SecondFactor(credential_id=credential_id, verified_at=verified_at)

    proof_dep = Depends(step_up_proof)

    @app.get("/health")
    def health() -> dict[str, str]:
        """L'unica rotta anonima, e non dice niente della console.

        Nemmeno se ci sia un operatore: un `/health` che rispondesse
        diversamente a console vuota o popolata sarebbe un modo di sapere se la
        piattaforma ha gia' un amministratore.
        """
        return {"status": "ok"}

    # -- accesso ----------------------------------------------------------

    @app.post("/session/link", status_code=status.HTTP_202_ACCEPTED)
    def request_link(
        email: Annotated[str, Header()], request: Request, background: BackgroundTasks
    ) -> dict[str, str]:
        """Chiede il primo fattore.

        **Risponde uguale che l'indirizzo sia di un operatore o no** (D409): la
        domanda «questo indirizzo e' un Admin?» vale un elenco di bersagli
        (R17). Il gettone, quando c'e', si recapita per email e **non esce da
        qui** — restituirlo nella risposta renderebbe l'endpoint un modo di
        entrare invece che di chiedere di entrare.

        **Il recapito e' `_deliver`, lo stesso dell'app** (D521): fuori da
        `dev_mode` mandava a vuoto — nessuna chiamata SMTP esisteva qui, il
        gettone si scriveva nel database e restava li'. Nessun operatore ha
        mai potuto ricevere un link in produzione prima di questa riga.
        """
        token = admin_auth.request_link(email, clock())
        if token is not None:
            # **Dopo la risposta** (D639): un recapito dentro la richiesta
            # faceva del tempo di risposta la domanda «e' un operatore?».
            background.add_task(
                _deliver,
                resolved,
                email,
                token,
                request,
                subject="Il tuo accesso alla console 4Monkeys",
                field_hint="il campo di questa pagina",
                ttl_minutes=5,
            )
        return {"status": "se l'indirizzo e' noto, il link e' partito"}

    @app.post("/enrolment")
    def begin_enrolment(link_token: Annotated[str, Header()]) -> dict[str, str]:
        """Le opzioni per **creare** la prima passkey di un operatore.

        Fin qui `begin_registration` esisteva senza che nessuna rotta la
        chiamasse: un operatore insediato non poteva registrare la chiave,
        quindi non poteva entrare **mai**. La porta c'era e non aveva maniglia.

        Tre scelte che la rendono una porta e non un varco.

        *(a)* **Ci si arriva col magic link, non col gettone di sessione.** Il
        gettone lo ha chi e' gia' dentro, e chi e' gia' dentro non ha bisogno
        di registrare la prima chiave: il caso vero e' l'opposto — un operatore
        appena insediato che non puo' ancora aprire nulla. Il link e' il solo
        fattore che possieda.

        *(b)* **Solo chi non ha ancora nessuna chiave.** E' quel che impedisce
        al primo fattore di diventare il modo per aggiungersene una: chi ha la
        posta di un operatore con la passkey gia' registrata non se ne
        aggiunge una seconda passando di qui. La chiave in piu' — quella di
        scorta, quella del collega — e' un'azione da **dentro** la console, e
        oggi non esiste: `POWERS` non ha un potere che la conceda, e inventarne
        uno qui sarebbe scriverlo dove nessuno lo cerca.

        *(c)* **Il link non si consuma.** `redeem_link` lo brucerebbe, e fra le
        opzioni e la risposta dell'authenticator ci sono due chiamate: chi
        tocca la chiave si troverebbe senza primo fattore per la seconda.
        Serve il **nome** dell'operatore, non il permesso di entrare — e la
        sfida, che scade da se', e' cio' che lega le due meta'.
        """
        if passkeys is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="console senza secondo fattore configurato",
            )
        try:
            operator = admin_auth.peek_link(link_token, clock())
        except AdminAuthError as error:
            raise _unauthorised() from error

        if database.passkeys_of(operator.operator_id):
            # **401 e non 409**: dire «ne hai gia' una» a chi ha in mano un
            # link direbbe che quell'indirizzo e' di un operatore con la
            # console gia' in uso, che e' l'elenco di bersagli di *(b)* in
            # `admin_auth`. Chi ha diritto non finisce qui: ha gia' la chiave.
            raise _unauthorised()

        return {"options": passkeys.begin_registration(operator, clock())}

    @app.post("/enrolment/credential", status_code=status.HTTP_201_CREATED)
    def finish_enrolment(body: EnrolIn, link_token: Annotated[str, Header()]) -> dict[str, str]:
        """Registra la passkey creata dal browser.

        **Consuma il link**: qui l'insediamento e' finito, e il gettone che ha
        portato fin qui non deve valere una seconda volta. Chi vuole entrare
        adesso ne chiede un altro e passa da `/session`, cioe' dalla chiave che
        ha appena registrato — **registrare non fa entrare**, o sarebbe un
        accesso a un fattore solo scritto in due rotte.

        Il controllo di *(b)* si rifa' **dopo** aver consumato il link: fra le
        due chiamate ci sta la finestra in cui due registrazioni simultanee
        passerebbero tutt'e due.
        """
        if passkeys is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="console senza secondo fattore configurato",
            )
        try:
            operator = admin_auth.redeem_link(link_token, clock())
            if database.passkeys_of(operator.operator_id):
                raise _unauthorised()
            credential = passkeys.finish_registration(operator, body.response, clock())
        except (AdminAuthError, PasskeyError) as error:
            raise _unauthorised() from error
        admin_auth.record_passkey(operator, credential.credential_id, clock())
        return {"status": "registrata"}

    @app.post("/session/challenge")
    def session_challenge(link_token: Annotated[str, Header()]) -> dict[str, str]:
        """La sfida con cui il browser **usa** la passkey per entrare.

        Come `/enrolment`, e per la stessa ragione: `begin_authentication`
        esisteva senza rotta, e un browser non aveva modo di ottenere una
        sfida. I test la prendevano chiamando la libreria — che e' il modo di
        provare tutto tranne quel che serve a un utente vero.

        **Il link non si consuma** (`peek_link`): fra la sfida e la risposta
        dell'authenticator c'e' `/session`, che vuole ancora il primo fattore.
        A limitare i tentativi non e' questa rotta ma il tetto sui link
        (`ADMIN_LINK_MAX`) e la scadenza della sfida.

        **Chi non ha ancora una chiave riceve 401, non una sfida vuota**:
        `allow_credentials` vuoto vorrebbe dire «usa una chiave qualunque», che
        e' l'opposto di quel che serve qui — e manderebbe chi si e' appena
        insediato a toccare una chiave che il server non riconoscerebbe.
        """
        if passkeys is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="console senza secondo fattore configurato",
            )
        try:
            operator = admin_auth.peek_link(link_token, clock())
        except AdminAuthError as error:
            raise _unauthorised() from error

        if not database.passkeys_of(operator.operator_id):
            raise _unauthorised()

        return {"options": passkeys.begin_authentication(operator, clock())}

    @app.post("/step-up/challenge")
    def step_up_challenge(operator: Operator = operator_dep) -> dict[str, str]:
        """La sfida per **ritoccare la chiave** prima di un'azione (D369).

        Qui la credenziale e' il gettone di sessione, non il link: chi chiede
        di riprovare di essere se stesso e' gia' dentro. E' l'altra meta' di
        `x-step-up`, che senza questa rotta nessun browser potrebbe comporre.

        **Non dice se il potere che si sta per esercitare esista o sia
        concesso**: la sfida e' la stessa per chiunque abbia una sessione, e
        chiedere qui il potere renderebbe questa rotta un modo di sapere cosa
        si puo' fare senza provarci. A rifiutare e' l'azione, dove `authorise`
        e `require_step_up` guardano insieme (D369).
        """
        if passkeys is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="console senza secondo fattore configurato",
            )
        if not database.passkeys_of(operator.operator_id):
            raise _unauthorised()
        return {"options": passkeys.begin_authentication(operator, clock())}

    @app.post("/step-up")
    def step_up(body: SessionIn, operator: Operator = operator_dep) -> dict[str, str]:
        """Verifica la chiave e restituisce **la prova da mettere in header**.

        Non apre niente e non allunga la sessione: produce un `SecondFactor`
        fresco, che vale due minuti (`SECOND_FACTOR_FRESHNESS`) e che il client
        rimanda come `x-step-up` sull'azione vera.

        **La prova che torna e' un gettone opaco e monouso** (D532a): il server
        ne tiene l'impronta con operatore, credenziale e ora. Un testo
        «credenziale:ora» si scriveva senza toccare la chiave — l'id della
        credenziale lo dice `/step-up/challenge` a chiunque abbia la sessione.
        """
        if passkeys is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="console senza secondo fattore configurato",
            )
        try:
            proof = passkeys.verify(operator, body.response, clock())
        except PasskeyError as error:
            admin_auth.record_refused(operator, clock(), reason="[step-up]")
            raise _unauthorised() from error
        token = new_token()
        database.issue_step_up(
            token_hash=token_hash(token),
            operator_id=operator.operator_id,
            credential_id=proof.credential_id,
            verified_at=proof.verified_at,
            stale_before=clock() - STEP_UP_FRESHNESS,
        )
        return {"proof": token}

    # -- una chiave in piu', da dentro (D847) --------------------------------

    def _own_key_guard(operator: Operator, proof: SecondFactor | None) -> None:
        """Sessione **e** chiave ritoccata adesso, di chi agisce (D847b).

        `require_step_up` guarda solo i poteri di `STEP_UP_REQUIRED`, e
        `passkey_register` non ci sta (e' in `UNGRANTED`): qui la presenza si
        pretende sempre. **Il rifiuto si registra** (S4): una sessione rubata
        che prova ad aggiungersi una chiave e' il segnale da non perdere.
        """
        now = clock()
        fresh = proof is not None and timedelta(0) <= now - proof.verified_at <= STEP_UP_FRESHNESS
        if proof is None or not fresh or not belongs_to(database, proof, operator):
            database.append_audit(
                operator_id=operator.operator_id,
                role=operator.role,
                power=Power.passkey_register,
                subject_id=operator.operator_id,
                reason="[passkey: manca la chiave ritoccata]",
                allowed=False,
                now=now,
            )
            raise _step_up_needed()

    def _below_key_cap(operator: Operator) -> None:
        if len(database.passkeys_of(operator.operator_id)) >= PASSKEYS_PER_OPERATOR:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="too_many_keys")

    @app.post("/passkeys/challenge")
    def passkey_challenge(
        operator: Operator = operator_dep, proof: SecondFactor | None = proof_dep
    ) -> dict[str, str]:
        """Le opzioni per **creare** una chiave in piu' (D847).

        La sfida e' quella di `/enrolment` (scopo `registration`, monouso, di
        questo operatore): a cambiare e' chi puo' chiederla — qui chi e' dentro
        **e** ha appena toccato una delle sue chiavi.
        """
        if passkeys is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="console senza secondo fattore configurato",
            )
        _own_key_guard(operator, proof)
        _below_key_cap(operator)
        return {"options": passkeys.begin_registration(operator, clock())}

    @app.post("/passkeys", status_code=status.HTTP_201_CREATED)
    def add_passkey(body: EnrolIn, operator: Operator = operator_dep) -> dict[str, str]:
        """Registra la chiave creata dal browser.

        **Niente seconda prova**: la sfida l'ha emessa solo `/passkeys/challenge`
        dopo lo step-up, e' di questo operatore e si spende qui. Il tetto si
        riguarda: fra le due chiamate ne puo' essere entrata un'altra.
        """
        if passkeys is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="console senza secondo fattore configurato",
            )
        _below_key_cap(operator)
        try:
            credential = passkeys.finish_registration(operator, body.response, clock())
        except PasskeyError as error:
            raise _unauthorised() from error
        except sqlite3.IntegrityError as error:
            # La stessa chiave due volte (`exclude_credentials` l'avrebbe
            # evitata, ma un client puo' ignorarlo): 409, il contatore resta.
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT, detail="key_already_registered"
            ) from error
        admin_auth.record_passkey(operator, credential.credential_id, clock())
        return {"status": "registrata"}

    @app.post("/session")
    def open_session(body: SessionIn, link_token: Annotated[str, Header()]) -> dict[str, str]:
        """Apre la sessione: primo fattore **piu'** passkey (D409, D366).

        I due arrivano insieme e non in due chiamate: una sessione aperta a
        meta' non esiste, e tenere uno stato «primo fattore fatto» sarebbe un
        terzo posto in cui qualcosa vale come credenziale.
        """
        if passkeys is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="console senza secondo fattore configurato",
            )
        # Un corpo senza `response` e' un tentativo di entrare a un fattore
        # solo: cade come una firma sbagliata, e **non** con un 422 che
        # spiegherebbe quale campo manca.
        if body.response is None:
            raise _unauthorised()
        try:
            operator = admin_auth.redeem_link(link_token, clock())
        except AdminAuthError as error:
            raise _unauthorised() from error
        try:
            proof = passkeys.verify(operator, body.response, clock())
        except PasskeyError as error:
            admin_auth.record_refused(operator, clock())
            raise _unauthorised() from error
        try:
            token = admin_auth.open_session(operator, proof, clock())
        except (AdminAuthError, SecondFactorMissing) as error:
            raise _unauthorised() from error
        # **Ruolo e scadenza escono con il gettone**, e non da una rotta «chi
        # sono»: sono quel che la console gia' sa di chi e' appena entrato, e
        # una rotta in piu' sarebbe un posto in piu' da autorizzare. Servono a
        # mostrare le azioni giuste e a non lasciare a schermo una pagina viva
        # su una sessione morta — **non a concedere niente**: a ogni richiesta
        # il ruolo lo ridecide il server dal gettone (S1).
        #
        # **Non esce l'email** (D370): un recapito di amministratore e' quel
        # che serve a chi prepara un phishing (R17).
        return {
            "token": token,
            "operator_id": operator.operator_id,
            "role": operator.role.value,
            "expires_at": (clock() + ADMIN_SESSION_TTL).isoformat(),
        }

    @app.delete("/session", status_code=status.HTTP_204_NO_CONTENT)
    def close_session(authorization: Annotated[str | None, Header()] = None) -> None:
        """Chiude la sessione.

        **Non pretende che sia valida**: chi esce esce, e rispondere 401 a un
        logout lascerebbe in giro un gettone che qualcuno credeva revocato.
        """
        if authorization and authorization.startswith("Bearer "):
            admin_auth.close_session(authorization.removeprefix("Bearer "))

    # -- la cerimonia (D368, D369) ----------------------------------------

    @app.post("/proposals", response_model=ProposalOut, status_code=status.HTTP_201_CREATED)
    def propose(
        body: ProposeIn,
        operator: Operator = operator_dep,
        proof: SecondFactor | None = proof_dep,
    ) -> ProposalOut:
        """Apre la cerimonia per un'azione irreversibile."""
        subject_id = body.subject_id
        if body.action is not None and body.action.startswith(INSTALL_PREFIX):
            # Il bersaglio e' un recapito (D717): normalizzato qui, o la
            # spesa non combacerebbe con quel che la rotta ricalcola.
            subject_id = normalise_email(subject_id)
            # **Il ruolo prima del bersaglio** (D642, Codex c13-M7): senza, il
            # 409 qui sotto diceva a un Moderator chi e' operatore.
            _may(operator, body.power, subject_id)
            if database.operator_by_email(subject_id) is not None:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT, detail="already_an_operator"
                )
        try:
            proposal = four_eyes.propose(
                operator,
                body.power,
                subject_id=subject_id,
                reason=body.reason,
                proof=proof,
                now=clock(),
                action=body.action,
            )
        except StepUpRequired as error:
            raise _step_up_needed() from error
        except (NotAuthorised, ReasonRequired) as error:
            raise _forbidden() from error
        except ValueError as error:
            # Potere che non richiede quattro occhi, o bersaglio vuoto: e' il
            # client che ha chiesto una cosa che non ha senso, non un rifiuto.
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(error)
            ) from error
        return _to_out(proposal)

    @app.post("/proposals/{proposal_id}/approval", response_model=ProposalOut)
    def approve(
        proposal_id: str,
        operator: Operator = operator_dep,
        proof: SecondFactor | None = proof_dep,
    ) -> ProposalOut:
        """Il secondo paio d'occhi.

        **Un solo 403 per ogni rifiuto**: proposta inesistente, scaduta, tua, o
        di un potere che non hai. Distinguerli direbbe a chi prova quale pezzo
        gli manca — e qui il pezzo che manca e' «un'altra persona».
        """
        try:
            approved = four_eyes.approve(operator, proposal_id, proof=proof, now=clock())
        except FourEyesError as error:
            raise _forbidden() from error
        return _to_out(approved)

    # -- cio' che la cerimonia autorizza (D400) ----------------------------

    def _may(operator: Operator, power: Power, subject_id: str | None) -> None:
        """Il ruolo **prima** di guardare il bersaglio, o 403 registrato (D642).

        Anche per le letture senza bersaglio (`subject_id` None): non si
        registra chi consulta, ma chi prova un elenco che non puo' leggere si'
        (D363) — un registro dei soli successi direbbe che nessuno ci ha
        provato.

        Senza, un 404 o un 409 diceva a chiunque avesse una sessione se un
        account o un operatore esiste, e se e' l'ultimo Admin — senza riga nel
        registro. Non spende niente e non chiede il motivo: quelli restano a
        `_spend` e `_guard`.
        """
        try:
            authorise(operator, power, reading=True)
        except NotAuthorised as error:
            database.append_audit(
                operator_id=operator.operator_id,
                role=operator.role,
                power=power,
                subject_id=subject_id,
                reason=None,
                allowed=False,
                now=clock(),
            )
            raise _forbidden() from error

    def _spend(
        operator: Operator,
        proposal_id: str,
        subject_id: str,
        *,
        power: Power = Power.roles_assign,
        action: str | None = None,
    ) -> None:
        """Ritira l'autorizzazione, o 403 — **e si chiama prima di eseguire**.

        L'ordine e' la decisione (D400): se l'esecuzione fallisse dopo,
        l'autorizzazione e' bruciata e il gesto non e' avvenuto — si rifa' la
        cerimonia, che costa due persone. All'inverso, un guasto fra
        l'esecuzione e la spesa lascerebbe un'approvazione **ancora valida su
        un gesto gia' fatto**, cioe' ripetibile.
        """
        try:
            four_eyes.spend(
                operator, proposal_id, power, subject_id=subject_id, now=clock(), action=action
            )
        except (FourEyesError, NotAuthorised, ReasonRequired) as error:
            raise _forbidden() from error

    @app.delete("/users/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
    def delete_user(
        user_id: str,
        proposal_id: str,
        operator: Operator = operator_dep,
    ) -> Response:
        """Cancella l'account di qualcun altro, **spendendo un'approvazione**.

        E' la prima azione irreversibile che chiama la cerimonia: fino a qui
        `FourEyes` esisteva e **niente le obbediva** (il ⚠️ di D368 e D369).

        **`spend()` prima di `forget_user()`**, e l'ordine non e' un dettaglio:
        se l'esecuzione fallisse dopo, l'autorizzazione e' bruciata e l'account
        e' vivo — si rifa' la cerimonia, che costa due persone. All'inverso, un
        guasto fra l'esecuzione e la spesa lascerebbe **un'approvazione ancora
        valida su un account gia' cancellato**, cioe' un gesto irreversibile
        ripetibile. Fra bruciare un'autorizzazione e poter cancellare due
        volte, si brucia.

        **Il bersaglio e' lo `user_id`, non il tag** (D400a): il tag si cambia,
        e fra la proposta e la spesa cambierebbe cio' che era stato approvato —
        o, peggio, combacerebbe con quello di un altro. Chi propone risolve il
        tag prima; qui si confronta l'identificatore che non si muove.

        **404 se l'account non c'e'**, e non un 204 silenzioso: chi arriva qui
        ha gia' passato quattro occhi e step-up, quindi non e' un estraneo che
        sonda l'esistenza di un utente — e un identificatore sbagliato
        consumerebbe l'approvazione senza che nessuno se ne accorga. Si
        controlla **prima** di spendere.

        **Nessuno step-up qui**: e' gia' stato chiesto due volte, alla proposta
        e all'approvazione (D369), e la finestra di quindici minuti di D368e e'
        la difesa contro la console lasciata aperta. Chiederlo un terzo volta
        insegnerebbe a toccare la chiave per abitudine.
        """
        _may(operator, Power.account_delete, user_id)
        if database.user_by_id(user_id) is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown_subject")

        _spend(operator, proposal_id, user_id, power=Power.account_delete)

        database.forget_user(user_id, now=clock())
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.put("/operators/{operator_id}/role", response_model=OperatorOut)
    def set_role(
        operator_id: str,
        body: RoleIn,
        proposal_id: str,
        operator: Operator = operator_dep,
    ) -> OperatorOut:
        """Cambia il ruolo di un operatore, **spendendo un'approvazione**.

        Stessa forma di `delete_user` (D400), e per la stessa ragione: e'
        l'altro potere sotto quattro occhi. **Assegnare un ruolo fabbrica chi
        puo' distruggere**, ed e' il gesto con cui un Admin compromesso se ne
        fa un secondo — per questo `roles_assign` sta in `FOUR_EYES`.

        **Declassare l'ultimo Admin e' 409**, non 403: il permesso c'e' e la
        cerimonia pure — e' lo stato del sistema a non permetterlo. Chi lo
        riceve deve poter distinguere «non ti e' concesso» da «resteresti
        senza nessuno che possa rimediare», o riproverebbe la cosa sbagliata.
        """
        _may(operator, Power.roles_assign, operator_id)
        target = database.operator_by_id(operator_id)
        if target is None or not target.is_active:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown_operator")

        if (
            target.role is AdminRole.admin
            and body.role is not AdminRole.admin
            and database.active_admins(excluding=operator_id) == 0
        ):
            raise _last_admin()

        _spend(operator, proposal_id, operator_id, action=role_action(body.role))

        try:
            changed = database.set_operator_role(operator_id=operator_id, role=body.role)
        except LastAdmin as error:
            raise _last_admin() from error
        if changed is None:
            # Revocato fra il controllo e la scrittura: la `WHERE` ha l'ultima
            # parola, non il `SELECT` di sopra.
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown_operator")
        return _operator_out(changed)

    @app.post("/operators", response_model=OperatorOut, status_code=status.HTTP_201_CREATED)
    def install_operator(
        body: InstallIn,
        proposal_id: str,
        operator: Operator = operator_dep,
    ) -> OperatorOut:
        """Insedia un operatore nuovo, **spendendo un'approvazione** (D717).

        Il secondo in poi: il primo resta fuori da ogni endpoint (S3).
        **Il bersaglio e' il recapito normalizzato**, l'`operator_id` non c'e'
        ancora; ruolo e recapito sono dentro la proposta e `spend()` li
        riconfronta (D368c). **409 `already_an_operator`** anche per un
        revocato: la riga resta per sempre (D401) e riattivarla sarebbe
        un'assegnazione senza cerimonia.

        Nessuna passkey qui: l'insediato entra col magic link e la registra
        lui (D366), quindi chi insedia non possiede mai una chiave altrui.
        """
        email = normalise_email(body.email)
        _may(operator, Power.roles_assign, email)
        if database.operator_by_email(email) is not None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="already_an_operator")

        _spend(operator, proposal_id, email, action=install_action(body.role))

        try:
            created = database.create_operator(
                operator_id=str(uuid4()), email=email, role=body.role, now=clock()
            )
        except sqlite3.IntegrityError as error:
            # Un insediamento simultaneo dello stesso recapito: la UNIQUE decide.
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT, detail="already_an_operator"
            ) from error
        return _operator_out(created)

    @app.delete("/operators/{operator_id}", response_model=OperatorOut)
    def revoke_operator(
        operator_id: str,
        proposal_id: str,
        operator: Operator = operator_dep,
    ) -> OperatorOut:
        """Toglie il ruolo, **spendendo un'approvazione**.

        **Si revoca, non si cancella** (D401): `audit_log` nomina
        `operator_id`, e cancellare la riga toglierebbe dal registro il nome di
        chi ha agito — un append-only che perde i nomi non e' un registro.

        **Non ci si revoca da soli** (409): chi lo facesse per errore
        chiuderebbe fuori se stesso, e se fosse l'ultimo Admin nessuno potrebbe
        rimediare da dentro. Non e' paternalismo: e' l'unico gesto della console
        che **toglie la console a chi lo fa**, e i quattro occhi non aiutano —
        chi approva non e' chi resta fuori.

        **Ne' l'ultimo Admin** (409), per la stessa ragione: da li' si torna a
        `tools/insedia_operatore.py`, cioe' all'accesso alla macchina.
        """
        _may(operator, Power.roles_assign, operator_id)
        target = database.operator_by_id(operator_id)
        if target is None or not target.is_active:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown_operator")

        if operator_id == operator.operator_id:
            raise _last_admin("self_revocation")

        if target.role is AdminRole.admin and database.active_admins(excluding=operator_id) == 0:
            raise _last_admin()

        _spend(operator, proposal_id, operator_id, action=REVOKE)

        try:
            revoked = database.revoke_operator(operator_id=operator_id, now=clock())
        except LastAdmin as error:
            raise _last_admin() from error
        if revoked is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown_operator")
        return _operator_out(revoked)

    # -- i rifugi (D403) ---------------------------------------------------

    def _guard(
        operator: Operator,
        power: Power,
        subject_id: str,
        reason: str | None,
        proof: SecondFactor | None = None,
    ) -> None:
        """Autorizza **e registra**, rifiuti compresi (S1, S4).

        La cerimonia scriveva nel registro da se' (`FourEyes._record`), e le
        rotte che non ci passano non avevano nessuno che lo facesse: un potere
        esercitato **senza lasciare traccia** e' esattamente cio' che S4
        esclude, e il buco non si vedeva perche' fin qui nessuna rotta usciva
        dalla cerimonia.

        **Il rifiuto si registra prima di sollevare**: un tentativo respinto e'
        come si presenta chi prova poteri che non ha, e un registro dei soli
        successi direbbe che nessuno ci ha provato (D363).
        """
        try:
            authorise(operator, power, reason=reason)
        except (NotAuthorised, ReasonRequired) as error:
            database.append_audit(
                operator_id=operator.operator_id,
                role=operator.role,
                power=power,
                subject_id=subject_id,
                reason=reason,
                allowed=False,
                now=clock(),
            )
            raise _forbidden() from error

        # **Poi la presenza** (D369, D532a): i poteri di S7 la chiedono anche
        # fuori dalla cerimonia. Prima il ruolo, poi la chiave — l'ordine di
        # `require_step_up`.
        if power in STEP_UP_REQUIRED:
            try:
                require_step_up(operator, power, proof, clock())
                if proof is None or not belongs_to(database, proof, operator):
                    raise StepUpRequired(f"la prova non e' di chi agisce: {power.value}")
            except StepUpRequired as error:
                database.append_audit(
                    operator_id=operator.operator_id,
                    role=operator.role,
                    power=power,
                    subject_id=subject_id,
                    reason=reason,
                    allowed=False,
                    now=clock(),
                )
                raise _step_up_needed() from error

        database.append_audit(
            operator_id=operator.operator_id,
            role=operator.role,
            power=power,
            subject_id=subject_id,
            reason=reason,
            allowed=True,
            now=clock(),
        )

    # -- le vetrine (D440, attua D412) --------------------------------------

    @app.get("/showcase/categories", response_model=list[ShowcaseCategoryOut])
    def list_showcase_categories(
        operator: Operator = operator_dep,
    ) -> list[ShowcaseCategoryOut]:
        """Le pastiglie, **spente comprese**.

        Chi pubblica deve vedere anche cio' che ha spento, o non potrebbe
        riaccenderlo — e « spento » non e' « mai esistito » (D404).

        **Non si registra e non vuole un motivo**, come `/refuges`: e' un elenco
        di contenuti pubblici, non il dato di nessuno.
        """
        _may(operator, Power.showcase_publish, None)
        return [ShowcaseCategoryOut(**row) for row in database.showcase_categories()]

    @app.put("/showcase/categories/{category_id}", response_model=ShowcaseCategoryOut)
    def publish_showcase_category(
        category_id: str, body: ShowcaseCategoryIn, operator: Operator = operator_dep
    ) -> ShowcaseCategoryOut:
        """Pubblica una pastiglia. **Ripubblicare non e' un errore**: i prezzi,
        i posti e le date cambiano, e correggerli non puo' volere una
        pubblicazione manuale (D412).
        """
        if category_id != body.id:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="id_mismatch"
            )
        _guard(operator, Power.showcase_publish, subject_id=category_id, reason=None)

        database.publish_showcase_category(body.model_dump(), by=operator.operator_id, now=clock())
        rows = database.showcase_categories()
        found = next(row for row in rows if row["id"] == category_id)
        return ShowcaseCategoryOut(**found)

    @app.delete("/showcase/categories/{category_id}", status_code=status.HTTP_204_NO_CONTENT)
    def withdraw_showcase_category(category_id: str, operator: Operator = operator_dep) -> Response:
        """**Spegne una pastiglia e con lei le sue voci** (D440a).

        Non cancella: l'indice e' l'elenco intero, e una riga sparita non
        direbbe ai device che e' stata ritirata (D383).
        """
        _guard(operator, Power.showcase_publish, subject_id=category_id, reason=None)

        if not database.withdraw_showcase_category(category_id):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown_category")
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.get("/showcase/items", response_model=list[ShowcaseItemOut])
    def list_showcase_items(operator: Operator = operator_dep) -> list[ShowcaseItemOut]:
        """Quel che le vetrine espongono, spento compreso."""
        _may(operator, Power.showcase_publish, None)
        return [ShowcaseItemOut(**row) for row in database.showcase_items()]

    @app.put("/showcase/items/{item_id}", response_model=ShowcaseItemOut)
    def publish_showcase_item(
        item_id: str, body: ShowcaseItemIn, operator: Operator = operator_dep
    ) -> ShowcaseItemOut:
        """Pubblica una voce.

        **La categoria deve esistere e valere per questa vetrina**: la FK tiene
        la prima meta', non la seconda — una voce di « Corsi » appesa a una
        pastiglia delle « Notizie » starebbe in un filtro che non la mostra mai.
        """
        if item_id != body.id:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="id_mismatch"
            )
        _guard(operator, Power.showcase_publish, subject_id=item_id, reason=None)

        categories = database.showcase_categories()
        home = next((row for row in categories if row["id"] == body.category_id), None)
        if home is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="unknown_category"
            )
        if home["kind"] != body.kind:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="category_elsewhere"
            )

        database.publish_showcase_item(body.model_dump(), by=operator.operator_id, now=clock())
        found = next(row for row in database.showcase_items() if row["id"] == item_id)
        return ShowcaseItemOut(**found)

    @app.delete("/showcase/items/{item_id}", status_code=status.HTTP_204_NO_CONTENT)
    def withdraw_showcase_item(item_id: str, operator: Operator = operator_dep) -> Response:
        """**Spegne una voce**, non la cancella (D383)."""
        _guard(operator, Power.showcase_publish, subject_id=item_id, reason=None)

        if not database.withdraw_showcase_item(item_id):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown_item")
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    # -- le vetrine di « Altro » (D586) -------------------------------------

    @app.get("/screens", response_model=list[ScreenSwitchOut])
    def list_screens(operator: Operator = operator_dep) -> list[ScreenSwitchOut]:
        """Le cinque vetrine, **sempre tutte**: una mai toccata e' accesa."""
        _may(operator, Power.screen_switch, None)
        written = database.screen_switches()
        return [
            ScreenSwitchOut(
                kind=kind,
                enabled=bool(written.get(kind, {}).get("enabled", True)),
                reason=written.get(kind, {}).get("reason"),  # type: ignore[arg-type]
                changed_at=written.get(kind, {}).get("changed_at"),  # type: ignore[arg-type]
            )
            for kind in sorted(showcase.KINDS)
        ]

    @app.put("/screens/{kind}", response_model=ScreenSwitchOut)
    def switch_screen(
        kind: str,
        body: ScreenSwitchIn,
        operator: Operator = operator_dep,
        proof: SecondFactor | None = proof_dep,
    ) -> ScreenSwitchOut:
        """Accende o spegne una vetrina. **Elenco chiuso** (D586a): una chiave
        fuori dalle cinque e' 404, e nessun'altra schermata ha una riga.
        """
        if kind not in showcase.KINDS:
            # Si registra comunque il tentativo, prima di rispondere (D363).
            _guard(operator, Power.screen_switch, subject_id=kind, reason=body.reason, proof=proof)
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown_screen")
        _guard(operator, Power.screen_switch, subject_id=kind, reason=body.reason, proof=proof)

        now = clock()
        database.set_screen_switch(
            kind, enabled=body.enabled, reason=body.reason, by=operator.operator_id, now=now
        )
        return ScreenSwitchOut(
            kind=kind, enabled=body.enabled, reason=body.reason, changed_at=now.isoformat()
        )

    # -- gli avvisi della piattaforma (D725) ------------------------------

    def _announcement_or_404(announcement_id: str) -> dict:
        row = database.announcement(announcement_id)
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="no_announcement")
        return row

    @app.get("/announcements", response_model=list[AnnouncementOut])
    def list_announcements(operator: Operator = operator_dep) -> list[AnnouncementOut]:
        _may(operator, Power.announcement_publish, None)
        return [AnnouncementOut.of(row) for row in database.announcements_for_console()]

    @app.post("/announcements/preview", response_model=AnnouncementPreviewOut)
    def preview_announcement(
        body: AnnouncementBodyIn, operator: Operator = operator_dep
    ) -> AnnouncementPreviewOut:
        """L'anteprima **dal parser del server**: niente terza copia in TypeScript."""
        _may(operator, Power.announcement_publish, None)
        document = parse_announcement(body.body_md)
        return AnnouncementPreviewOut(blocks=document.blocks, problems=document.problems)

    @app.post("/announcements", response_model=AnnouncementOut, status_code=status.HTTP_201_CREATED)
    def create_announcement(
        body: AnnouncementBodyIn, operator: Operator = operator_dep
    ) -> AnnouncementOut:
        """Una bozza, **anche con problemi**: si corregge qui, si rifiuta alla pubblicazione."""
        _may(operator, Power.announcement_publish, None)
        row = database.create_announcement(
            announcement_id=secrets.token_urlsafe(12),
            body_md=body.body_md,
            by=operator.operator_id,
            now=clock(),
        )
        return AnnouncementOut.of(row)

    @app.put("/announcements/{announcement_id}", response_model=AnnouncementOut)
    def update_announcement(
        announcement_id: str, body: AnnouncementBodyIn, operator: Operator = operator_dep
    ) -> AnnouncementOut:
        _may(operator, Power.announcement_publish, announcement_id)
        _announcement_or_404(announcement_id)
        row = database.update_announcement(
            announcement_id, body_md=body.body_md, by=operator, now=clock()
        )
        if row is None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="not_a_draft")
        return AnnouncementOut.of(row)

    @app.put("/announcements/{announcement_id}/image", response_model=AnnouncementOut)
    async def set_announcement_image(
        announcement_id: str, request: Request, operator: Operator = operator_dep
    ) -> AnnouncementOut:
        _may(operator, Power.announcement_publish, announcement_id)
        _announcement_or_404(announcement_id)
        try:
            image = reencode(await request.body())
        except BadImage as error:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(error)
            ) from error
        row = database.set_announcement_image(
            announcement_id, image=image, by=operator, now=clock()
        )
        if row is None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="not_a_draft")
        return AnnouncementOut.of(row)

    @app.get("/announcements/{announcement_id}/image")
    def announcement_image(announcement_id: str, operator: Operator = operator_dep) -> Response:
        """L'immagine di un avviso **in ogni stato** (Codex c13-M5): chi approva
        la deve vedere prima che arrivi a ogni telefono."""
        _may(operator, Power.announcement_publish, announcement_id)
        image = database.announcement_image_of(announcement_id)
        if image is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="no_image")
        return Response(
            content=image, media_type="image/jpeg", headers={"Cache-Control": "no-store"}
        )

    @app.post("/announcements/{announcement_id}/publish", response_model=AnnouncementOut)
    def publish_announcement(
        announcement_id: str, proposal_id: str, operator: Operator = operator_dep
    ) -> AnnouncementOut:
        """**Prima i problemi, poi la spesa, poi la pubblicazione** (D400): un
        corpo che non passa non brucia l'approvazione."""
        _may(operator, Power.announcement_publish, announcement_id)
        row = _announcement_or_404(announcement_id)
        if row["state"] != "draft" or row["body_md"] is None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="not_a_draft")
        problems = problems_for(row["body_md"], has_image=row["image_sha256"] is not None)
        if problems:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail={"problems": problems},
            )
        _spend(
            operator,
            proposal_id,
            announcement_id,
            power=Power.announcement_publish,
            action=announcement_action(row["content_sha256"]),
        )
        published = database.publish_announcement(
            announcement_id, content_sha256=row["content_sha256"], now=clock()
        )
        if published is None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="content_changed")
        return AnnouncementOut.of(published)

    @app.post("/announcements/{announcement_id}/withdraw", response_model=AnnouncementOut)
    def withdraw_announcement(
        announcement_id: str,
        body: AnnouncementWithdrawIn,
        operator: Operator = operator_dep,
        proof: SecondFactor | None = proof_dep,
    ) -> AnnouncementOut:
        """**Da soli**: togliere non danneggia nessuno, ed e' la via d'uscita se
        un collega e' stato compromesso (D725b). Motivo e chiave si', secondo no."""
        _guard(operator, Power.announcement_publish, announcement_id, body.reason, proof)
        _announcement_or_404(announcement_id)
        row = database.withdraw_announcement(announcement_id, now=clock())
        if row is None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="not_published")
        return AnnouncementOut.of(row)

    # -- i parametri di piattaforma (D614) ----------------------------------

    #: Il valore dell'ambiente per ogni chiave: vale finche' la console tace.
    seeds = {
        parameters.MAGIC_LINK_GLOBAL_MAX: resolved.magic_link_global_max,
        parameters.CROWDING_PARTY_MAX: PARTY_MAX,
        parameters.SHARES_PER_DAY: SHARES_PER_DAY,
        parameters.LOGIN_CODE_FORMAT: LOGIN_CODE_FORMAT_SEED,
        parameters.LOGIN_CODE_FAILURES_MAX: LOGIN_CODE_FAILURES_SEED,
        parameters.IMPORT_FILE_MAX_MB: parameters.IMPORT_FILE_MAX_MB_SEED,
        parameters.MAP_ZONE_MAX_MB: parameters.MAP_ZONE_MAX_MB_SEED,
        parameters.PRO_PLAN_ENFORCED: parameters.PRO_PLAN_ENFORCED_SEED,
    }

    def _parameter_out(key: str, written: dict[str, object] | None) -> ParameterOut:
        low, high = parameters.BOUNDS[key]
        if written is None:
            return ParameterOut(
                key=key,
                value=seeds[key],
                source="seed",
                seed=seeds[key],
                minimum=low,
                maximum=high,
                choices=parameters.CHOICES.get(key),
            )
        return ParameterOut(
            key=key,
            value=int(written["value"]),  # type: ignore[call-overload]
            source="console",
            seed=seeds[key],
            minimum=low,
            maximum=high,
            choices=parameters.CHOICES.get(key),
            reason=str(written["reason"]),
            changed_by=str(written["changed_by"]),
            changed_at=str(written["changed_at"]),
        )

    @app.get("/parameters", response_model=list[ParameterOut])
    def list_parameters(operator: Operator = operator_dep) -> list[ParameterOut]:
        """Tutti i parametri dell'elenco chiuso, scritti o no."""
        _may(operator, Power.platform_configure, None)
        written = database.platform_parameters()
        return [_parameter_out(key, written.get(key)) for key in sorted(parameters.BOUNDS)]

    @app.put("/parameters/{key}", response_model=ParameterOut)
    def set_parameter(
        key: str,
        body: ParameterIn,
        operator: Operator = operator_dep,
        proof: SecondFactor | None = proof_dep,
    ) -> ParameterOut:
        """Scrive un parametro. Fuori elenco 404, fuori estremi 422.

        **Il valore sta nel soggetto del registro** (`chiave=valore`): una riga
        «platform_configure su magic_link_global_max» senza il numero non dice
        se il tetto si e' stretto o spento.
        """
        _guard(
            operator,
            Power.platform_configure,
            subject_id=f"{key}={body.value}"[:128],
            reason=body.reason,
            proof=proof,
        )
        if key not in parameters.BOUNDS:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown_parameter")
        low, high = parameters.BOUNDS[key]
        if not low <= body.value <= high:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="out_of_bounds"
            )
        database.set_platform_parameter(
            key, value=body.value, reason=body.reason, by=operator.operator_id, now=clock()
        )
        return _parameter_out(key, database.platform_parameters()[key])

    # -- chi cerca una persona (D439) ---------------------------------------

    @app.get("/people", response_model=list[PersonFound])
    def find_people(q: str, operator: Operator = operator_dep) -> list[PersonFound]:
        """Cerca per `@userTag` o email.

        **Cercare si registra** (D439d): a differenza di `/refuges`, qui non si
        guarda un elenco di caselle ma si va a cercare **una persona**, e
        guardare chi e' qualcuno e' un gesto — un registro che non lo dicesse
        lascerebbe l'unico potere esercitabile in silenzio.

        **Non chiede il motivo.** `users_read` non sta in `REASON_REQUIRED` per
        la ragione di D403c: un motivo preteso a ogni lettura si scrive a caso
        dalla ventesima volta in poi, e un campo compilato a caso vale meno di
        un campo assente. Il *chi* e *quando* bastano a chiedere conto.
        """
        # **Cosa si cercava non si scrive** (D638): spesso e' un'email, e il
        # registro e' append-only — `forget_user` non lo tocca, e l'indirizzo
        # sopravviverebbe all'account. Chi ha cercato e quando bastano.
        _guard(operator, Power.users_read, subject_id=None, reason=None)
        return [PersonFound(**found) for found in database.find_people(query=q)]

    @app.get("/people/{user_id}", response_model=PersonSheet)
    def read_person(user_id: str, operator: Operator = operator_dep) -> PersonSheet:
        """Il foglio di una persona (D439a).

        **Aprire un foglio si registra come cercarlo**, e col bersaglio dentro:
        `subject_id` e' lo `user_id`, quindi il registro dice *di chi* si e'
        letta la scheda e non solo che qualcuno ha letto.
        """
        _guard(operator, Power.users_read, subject_id=user_id, reason=None)

        sheet = database.person_sheet(user_id, clock())
        if sheet is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown_user")
        return PersonSheet(**sheet)

    @app.put("/people/{user_id}/plan", response_model=PersonSheet)
    def grant_pro(
        user_id: str,
        body: PersonPlanIn,
        operator: Operator = operator_dep,
        proof: SecondFactor | None = proof_dep,
    ) -> PersonSheet:
        """Rende Pro un account dalla console (D884): fino a una data o per sempre.

        **Un Pro pagato allo store non si sovrascrive** (409 `plan_paid`):
        rimetterlo Base poi lo cancellerebbe, e chi ha pagato perderebbe il
        piano fino alla ricevuta successiva.
        """
        _may(operator, Power.plan_grant, user_id)
        if database.user_by_id(user_id) is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown_user")
        _guard(operator, Power.plan_grant, subject_id=user_id, reason=body.reason, proof=proof)

        now_ = clock()
        until = plans.PERMANENT_UNTIL if body.expires_at is None else body.expires_at
        if until.tzinfo is None or until <= now_:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "expiry_not_future")
        held = database.account_plan(user_id)
        source = database.plan_source(user_id)
        if held.effective(now_) is not plans.Plan.BASE and source != plans.CONSOLE_SOURCE:
            raise HTTPException(status.HTTP_409_CONFLICT, "plan_paid")
        database.grant_console_pro(user_id, expires_at=until, now=now_)
        return PersonSheet(**database.person_sheet(user_id, now_))

    @app.delete("/people/{user_id}/plan", response_model=PersonSheet)
    def revoke_pro(
        user_id: str,
        body: ReasonIn,
        operator: Operator = operator_dep,
        proof: SecondFactor | None = proof_dep,
    ) -> PersonSheet:
        """Rimette Base un Pro **dato dalla console** (D884); quello pagato,
        409 `not_console_plan`."""
        _may(operator, Power.plan_grant, user_id)
        if database.user_by_id(user_id) is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown_user")
        _guard(operator, Power.plan_grant, subject_id=user_id, reason=body.reason, proof=proof)
        if not database.revoke_console_pro(user_id):
            raise HTTPException(status.HTTP_409_CONFLICT, "not_console_plan")
        return PersonSheet(**database.person_sheet(user_id, clock()))

    @app.get("/refuges", response_model=list[RefugeOut])
    def list_refuges(operator: Operator = operator_dep) -> list[RefugeOut]:
        """Il registro dei `@rifTag`, per chi puo' verificarli.

        **Elencare vuole lo stesso potere che scrive**: chi non puo' verificare
        un rifugio non ha ragione di sapere quali caselle sono intestate a
        quali tag — e' un elenco di recapiti, cioe' quel che serve a chi
        prepara un phishing (R17).

        **Ma non vuole il motivo, e non si registra.** `refuge_verify` sta in
        `REASON_REQUIRED` perche' *scriverlo* tocca l'account di qualcuno;
        pretendere un motivo per **guardare** l'elenco chiederebbe di
        giustificare una lettura, e chi lo scrive per la ventesima volta lo
        scrive a caso — e' lo stesso ragionamento per cui `/audit` non chiede
        lo step-up (D369d). Il ruolo si controlla, il motivo no.
        """
        _may(operator, Power.refuge_verify, None)
        return [
            RefugeOut(tag=tag, email=email, user_role=_also_user(Registry.refuge, tag))
            for tag, email in sorted(database.refuge_registry().items())
        ]

    def _also_user(table: Registry, tag: str) -> bool:
        """«Anche Utente» della riga [tag] (D842g): l'interruttore mostra quel
        che scrive. Che la mail sia Utente lo dice l'OR (`user_role_of`)."""
        return database.registry_user_role(table, tag)

    def _refuse_tag_of_a_person(tag: str, email: str, *, outgoing: str | None = None) -> None:
        """409 `tag_in_use` se [tag] e' lo `@usertag` di una persona che non ha
        [email]: il registro non sposta piu' chi lo occupa (D532d superata).

        Salvo [outgoing], la casella che il registro ha **ora** per quel tag:
        una gestione di prima di D842 lo porta ancora (D442), e il cambio di
        gestione le da' un tag di passaggio (D897, Codex c16-M2)."""
        holder = database.user_by_tag(tag)
        if holder is None:
            return
        held_by = holder.email.strip().lower()
        if held_by != email and held_by != outgoing:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="tag_in_use")

    @app.put("/refuges/{tag}", response_model=RefugeOut)
    def verify_refuge(
        tag: str,
        body: RefugeIn,
        operator: Operator = operator_dep,
        proof: SecondFactor | None = proof_dep,
    ) -> RefugeOut:
        """Verifica un rifugio: quel tag e' di quella casella (D196, D403).

        **Non passa dalla cerimonia**, e non e' una dimenticanza: `refuge_verify`
        non e' in `FOUR_EYES` perche' il gesto **si disfa** — si toglie il tag e
        il rifugio torna a essere una casella qualunque. I quattro occhi stanno
        su cio' da cui non si torna indietro (D368), e metterli qui
        insegnerebbe a cercare un collega per un gesto reversibile, cioe' a
        trattarli come una formalita'.

        **Vuole un motivo** (`REASON_REQUIRED`): tocca l'account di qualcuno, e
        senza il motivo l'audit direbbe *cosa* senza *perche'*.

        **Riassegnare non e' un errore**: un rifugio cambia gestione, e con lui
        la casella intestataria (D196).
        """
        wanted = tag_key(tag)
        if wanted != tag_key(body.tag):
            # Il tag sta nel percorso **e** nel corpo, e devono combaciare: due
            # valori diversi vorrebbero dire verificare un tag guardandone un
            # altro, che e' D368c applicato a un gesto senza cerimonia.
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="tag_mismatch"
            )
        _guard(operator, Power.refuge_verify, subject_id=wanted, reason=body.reason, proof=proof)

        email = body.email.strip().lower()
        _refuse_tag_of_a_person(wanted, email, outgoing=database.refuge_registry().get(wanted))

        database.verify_refuge(
            tag=wanted,
            email=email,
            verified_by=operator.operator_id,
            now=clock(),
            user_role=body.user_role,
        )
        return RefugeOut(tag=wanted, email=email, user_role=_also_user(Registry.refuge, wanted))

    @app.delete("/refuges/{tag}", status_code=status.HTTP_204_NO_CONTENT)
    def unverify_refuge(
        tag: str,
        body: ReasonIn,
        operator: Operator = operator_dep,
        proof: SecondFactor | None = proof_dep,
    ) -> Response:
        """Toglie un `@rifTag` dal registro.

        **Chi lo aveva torna una persona al prossimo accesso**: `_kind_of`
        rilegge il registro a ogni sessione (D210), quindi non resta un account
        rifugio senza registro dietro. Le sessioni gia' aperte restano — il tipo
        di account non e' un permesso, e nessuna rotta lo usa per autorizzare
        (D196: «non e' un ruolo con dei poteri»).
        """
        _guard(operator, Power.refuge_verify, subject_id=tag, reason=body.reason, proof=proof)

        if not database.unverify_refuge(tag):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown_refuge")
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    # -- il registro delle aziende (D454a) ---------------------------------

    @app.get("/companies", response_model=list[CompanyOut])
    def list_companies(operator: Operator = operator_dep) -> list[CompanyOut]:
        """Il registro delle aziende, per chi puo' verificarle.

        **Elencare vuole lo stesso potere che scrive**, e non vuole il motivo:
        vale parola per parola quel che dice `list_refuges`, ed e' lo stesso
        elenco di recapiti (R17).

        **Torna intero**: chi cerca filtra in console. Un parametro di ricerca
        qui vorrebbe un giro di rete per battuta, e con l'ordine di grandezza
        di questo registro l'elenco intero e' una risposta sola.
        """
        _may(operator, Power.company_verify, None)
        return [
            CompanyOut(
                tag=tag,
                email=email,
                name=database.company_name(tag) or "",
                kinds=sorted(database.company_kinds(tag)),
                user_role=_also_user(Registry.company, tag),
            )
            for tag, email in sorted(database.company_registry().items())
        ]

    @app.put("/companies/{tag}", response_model=CompanyOut)
    def verify_company(
        tag: str,
        body: CompanyIn,
        operator: Operator = operator_dep,
        proof: SecondFactor | None = proof_dep,
    ) -> CompanyOut:
        """Verifica un'azienda: quel tag e' di quella casella (D454a).

        **Non passa dalla cerimonia**, come `refuge_verify` e per la stessa
        ragione: il gesto si disfa — si toglie il tag e l'azienda torna una
        casella qualunque, senza che quel che ha pubblicato cambi. I quattro
        occhi stanno su cio' da cui non si torna indietro (D368).

        **Vuole un motivo** (`REASON_REQUIRED`): tocca l'account di qualcuno.

        **Riassegnare non e' un errore**: un marchio cambia di mano, e con lui
        la casella intestataria e il nome esteso.

        **Una casella puo' stare in due registri** (spec ruoli): non c'e' piu'
        un rifiuto per la casella gia' di un rifugio.

        **Rifiuta il tag che e' gia' lo `@usertag` di un'altra persona**
        (`tag_in_use`): senza, quella persona lo perderebbe senza saperlo.
        """
        wanted = tag_key(tag)
        if wanted != tag_key(body.tag):
            # Il tag sta nel percorso **e** nel corpo, e devono combaciare: due
            # valori diversi vorrebbero dire verificare un tag guardandone un
            # altro (D368c applicato a un gesto senza cerimonia).
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="tag_mismatch"
            )
        _guard(operator, Power.company_verify, subject_id=wanted, reason=body.reason, proof=proof)

        email = body.email.strip().lower()
        _refuse_tag_of_a_person(wanted, email)

        database.verify_company(
            tag=wanted,
            email=email,
            name=body.name,
            verified_by=operator.operator_id,
            now=clock(),
            kinds=body.kinds,
            user_role=body.user_role,
        )
        return CompanyOut(
            tag=wanted,
            email=email,
            name=body.name.strip(),
            kinds=sorted(database.company_kinds(wanted)),
            user_role=_also_user(Registry.company, wanted),
        )

    @app.delete("/companies/{tag}", status_code=status.HTTP_204_NO_CONTENT)
    def unverify_company(
        tag: str,
        body: ReasonIn,
        operator: Operator = operator_dep,
        proof: SecondFactor | None = proof_dep,
    ) -> Response:
        """Toglie il tag di un'azienda dal registro.

        **Chi lo aveva torna una persona al prossimo accesso** (`_kind_of`
        rilegge il registro a ogni sessione, D210), e **non pubblica piu' da
        subito**: `may_publish` interroga il registro a ogni pubblicazione, non
        solo all'accesso (S1).

        **Quel che ha gia' pubblicato resta**, e si ritira dal registro
        `showcase`: portano `company_tag` (D832f), e smette solo di pubblicarne
        di nuove.
        """
        _guard(operator, Power.company_verify, subject_id=tag, reason=body.reason, proof=proof)

        if not database.unverify_company(tag):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown_company")
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    # -- le sospensioni dalla Community (D397) -----------------------------

    @app.get("/suspensions", response_model=list[SuspensionOut])
    def list_suspensions(operator: Operator = operator_dep) -> list[SuspensionOut]:
        """Chi e' sospeso, per chi puo' sospendere.

        **E' l'elenco da cui si toglie una sospensione**: senza, chi revoca
        dovrebbe sapere a memoria chi ha sospeso, e una sospensione dimenticata
        e' perpetua — che e' proprio quel che «temporaneamente» (D56) esclude.
        """
        _may(operator, Power.community_suspend, None)
        return [
            SuspensionOut(
                user_id=row["user_id"],
                reason=row["reason"],
                suspended_by=row["suspended_by"],
                suspended_at=row["suspended_at"],
            )
            for row in database.community_suspensions()
        ]

    @app.put("/suspensions/{user_id}", response_model=SuspensionOut)
    def suspend(
        user_id: str,
        body: SuspensionIn,
        operator: Operator = operator_dep,
        proof: SecondFactor | None = proof_dep,
    ) -> SuspensionOut:
        """Chiude la Community a qualcuno (D397, attua D56).

        **E' del Moderator, non dell'Admin** (D56): sospendere e' contenuto, e
        i due elenchi di poteri non si intersecano.

        **Non passa dai quattro occhi**, come `refuge_verify` (D403c): si
        revoca, e i quattro occhi stanno su cio' da cui non si torna indietro.

        **Non cancella niente.** La carta resta scritta e smette di uscire:
        confondere sospendere con cancellare vorrebbe dire che una sospensione
        revocata restituisce una carta vuota. **Uscire dalla Community non
        toglie la sospensione** — sta in una tabella sua apposta, o uscire e
        rientrare sarebbe il modo di togliersela da soli.
        """
        _may(operator, Power.community_suspend, user_id)
        if database.user_by_id(user_id) is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown_subject")

        _guard(
            operator, Power.community_suspend, subject_id=user_id, reason=body.reason, proof=proof
        )

        database.suspend_from_community(
            user_id=user_id, reason=body.reason, by=operator.operator_id, now=clock()
        )
        return SuspensionOut(
            user_id=user_id,
            reason=body.reason.strip(),
            suspended_by=operator.operator_id,
            suspended_at=clock().isoformat(),
        )

    @app.delete("/suspensions/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
    def lift_suspension(
        user_id: str,
        body: ReasonIn,
        operator: Operator = operator_dep,
        proof: SecondFactor | None = proof_dep,
    ) -> Response:
        """Riapre la Community.

        **Vale subito**: la guardia legge il database a ogni richiesta, quindi
        chi ha l'app aperta torna a sfogliare senza rientrare.
        """
        _guard(
            operator, Power.community_suspend, subject_id=user_id, reason=body.reason, proof=proof
        )

        if not database.lift_community_suspension(user_id):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="not_suspended")
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    # -- gli accessi bloccati (D702) ---------------------------------------

    @app.get("/login-lockouts", response_model=list[LoginLockoutOut])
    def list_login_lockouts(operator: Operator = operator_dep) -> list[LoginLockoutOut]:
        """Le email chiuse per sempre dopo l'ultimo gradino: da qui si sbloccano."""
        _may(operator, Power.login_unlock, None)
        # **Email in chiaro: la lettura si registra** (Codex c11 L3-5, D439),
        # come quella del registro persone — senza motivo, ne' cosa si e' letto.
        database.append_audit(
            operator_id=operator.operator_id,
            role=operator.role,
            power=Power.users_read,
            subject_id=None,
            reason=None,
            allowed=True,
            now=clock(),
        )
        return [LoginLockoutOut(**row) for row in database.permanent_login_lockouts()]

    # -- gli account Pro (D879) --------------------------------------------

    @app.get("/pro-accounts", response_model=ProAccountsOut)
    def list_pro_accounts(operator: Operator = operator_dep) -> ProAccountsOut:
        """Pro e Prova con scadenza futura, col totale (D879).

        **Solo Admin** (D56) col potere di chi cerca una persona: e' lo stesso
        sguardo su chi e' chi. **Email in chiaro: la lettura si registra**
        (D879d), come quella degli accessi bloccati.
        """
        _guard(operator, Power.users_read, subject_id=None, reason=None)
        accounts = [ProAccountOut(**row) for row in database.pro_accounts(clock())]
        return ProAccountsOut(total=len(accounts), accounts=accounts)

    @app.delete("/login-lockouts", status_code=status.HTTP_204_NO_CONTENT)
    def unlock_login(
        body: LoginUnlockIn,
        operator: Operator = operator_dep,
        proof: SecondFactor | None = proof_dep,
    ) -> Response:
        """Riapre l'accesso e azzera la scala delle chiusure.

        **Nel registro l'impronta, non l'email** (D702f): il registro e'
        append-only, e un indirizzo scritto li' non si cancellerebbe piu'.
        """
        email = normalise_email(body.email)
        _guard(
            operator,
            Power.login_unlock,
            subject_id=database.login_lock_subject(email),
            reason=body.reason,
            proof=proof,
        )
        if not database.unlock_login(email):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="not_locked")
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    # -- il listino e le discipline (D404) ---------------------------------

    @app.get("/reports", response_model=list[ReportOut])
    def list_reports(operator: Operator = operator_dep) -> list[ReportOut]:
        """La coda: cosa e' stato segnalato, da quante persone e da chi (D408).

        **E' il terzo passo di R14**, e il primo che porta qualcosa *verso* un
        Moderator invece che *da* lui: senza, `reports_handle` sarebbe un gesto
        che nessuno puo' chiedere.

        **Ordinata per quante segnalazioni**, non per data: dieci persone
        diverse su una carta e' il caso che va guardato per primo, e una coda in
        ordine cronologico lo seppellirebbe sotto le ultime arrivate.
        """
        _may(operator, Power.reports_handle, None)
        return [
            ReportOut(
                subject_id=str(row["subject_id"]),
                what=str(row["what"]),
                reports=int(row["reports"]),
                last_at=str(row["last_at"]),
                reporters=[
                    ReporterOut(
                        reporter_id=chi["reporter_id"],
                        reason=chi["reason"],
                        reported_at=chi["reported_at"],
                    )
                    for chi in database.reporters_of(str(row["subject_id"]), str(row["what"]))
                ],
            )
            for row in database.community_reports()
        ]

    @app.delete("/reports/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
    def clear_reports(
        user_id: str,
        what: Literal["photo", "bio"],
        body: ReasonIn,
        operator: Operator = operator_dep,
        proof: SecondFactor | None = proof_dep,
    ) -> Response:
        """Svuota la coda per un contenuto: **il Moderator ha deciso**.

        Si chiama dopo aver rimosso (D407) **o** dopo aver guardato e lasciato
        stare: in tutti e due i casi la segnalazione ha avuto la sua risposta.
        Il motivo dice **quale delle due**, e per questo resta obbligatorio
        anche qui — «guardata, la foto va bene» e' esattamente la riga che serve
        il giorno che qualcuno chiede perche' non e' stato fatto niente.

        **Non toglie la rimozione** e non ne mette una: sono due gesti, e questo
        chiude la coda soltanto.
        """
        _guard(operator, Power.reports_handle, subject_id=user_id, reason=body.reason, proof=proof)
        if database.clear_reports(user_id, what) == 0:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown_subject")
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.get("/route-notes/reported", response_model=list[ReportedRouteNoteOut])
    def list_reported_route_notes(operator: Operator = operator_dep) -> list[ReportedRouteNoteOut]:
        """Le annotazioni delle vie segnalate, le piu' segnalate prima (D891)."""
        _may(operator, Power.reports_handle, None)
        return [
            ReportedRouteNoteOut(
                note_id=str(row["note_id"]),
                route=str(row["route"]),
                wall=str(row["wall"]),
                day=str(row["day"]),
                body=str(row["body"]),
                reports=int(row["reports"]),
                last_at=str(row["last_at"]),
            )
            for row in database.reported_route_notes()
        ]

    @app.delete("/route-notes/{note_id}", status_code=status.HTTP_204_NO_CONTENT)
    def delete_route_note(
        note_id: str,
        body: ReasonIn,
        operator: Operator = operator_dep,
        proof: SecondFactor | None = proof_dep,
    ) -> Response:
        """Toglie un'annotazione segnalata (D891). E' del Moderator (D56)."""
        _guard(operator, Power.reports_handle, subject_id=note_id, reason=body.reason, proof=proof)
        if not database.delete_route_note(note_id):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown_note")
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.delete("/route-notes/{note_id}/reports", status_code=status.HTTP_204_NO_CONTENT)
    def dismiss_route_note_reports(
        note_id: str,
        body: ReasonIn,
        operator: Operator = operator_dep,
        proof: SecondFactor | None = proof_dep,
    ) -> Response:
        """Guardata e lasciata: svuota la coda di quell'annotazione (D891)."""
        _guard(operator, Power.reports_handle, subject_id=note_id, reason=body.reason, proof=proof)
        if database.dismiss_route_note_reports(note_id) == 0:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown_note")
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.get("/takedowns", response_model=list[TakedownOut])
    def list_takedowns(operator: Operator = operator_dep) -> list[TakedownOut]:
        """Cosa e' stato tolto, per chi puo' rimettere.

        **E' l'elenco da cui si ripristina** (come D397a): la rimozione e'
        temporanea, e senza un posto da cui rileggerla una rimozione dimenticata
        resterebbe per sempre — cioe' definitiva, che e' l'opposto di quel che
        questa rotta esiste per fare.
        """
        _may(operator, Power.reports_handle, None)
        return [
            TakedownOut(
                user_id=row["user_id"],
                what=row["what"],
                reason=row["reason"],
                removed_by=row["removed_by"],
                removed_at=row["removed_at"],
            )
            for row in database.community_takedowns()
        ]

    @app.put("/takedowns/{user_id}", response_model=TakedownOut)
    def take_down(
        user_id: str,
        body: TakedownIn,
        operator: Operator = operator_dep,
        proof: SecondFactor | None = proof_dep,
    ) -> TakedownOut:
        """Toglie la foto o la bio dalla carta di qualcuno (D407, attua R14).

        **E' del Moderator** (D56): e' contenuto, non piattaforma.

        **Non cancella niente.** Il contenuto resta dov'e' e smette di uscire —
        due volte perche': la rimozione e' **temporanea**, e il device rimanda
        la sua carta a ogni sincronizzazione (ADR 0002), quindi un `DELETE`
        sarebbe disfatto dal primo `PUT /community/profile` senza che nessuno se
        ne accorga.

        **Non passa dalla cerimonia**: si disfa, e i quattro occhi stanno su cio'
        da cui non si torna indietro (D368).
        """
        _guard(operator, Power.reports_handle, subject_id=user_id, reason=body.reason, proof=proof)
        if database.user_by_id(user_id) is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown_subject")

        now = clock()
        database.take_down(
            user_id=user_id,
            what=body.what,
            reason=body.reason,
            by=operator.operator_id,
            now=now,
        )
        return TakedownOut(
            user_id=user_id,
            what=body.what,
            reason=body.reason.strip(),
            removed_by=operator.operator_id,
            removed_at=now.isoformat(),
        )

    @app.delete("/takedowns/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
    def restore(
        user_id: str,
        what: Literal["photo", "bio"],
        body: ReasonIn,
        operator: Operator = operator_dep,
        proof: SecondFactor | None = proof_dep,
    ) -> Response:
        """Rimette quel che era stato tolto.

        **Vale subito**: la carta si compone a ogni richiesta, quindi chi
        sfoglia rivede la foto senza che nessuno rifaccia niente.

        **Il `what` e' obbligatorio**: foto e bio sono due rimozioni distinte, e
        un ripristino che le togliesse entrambe rimetterebbe in vetrina anche
        quel che il Moderator voleva lasciare tolto.
        """
        _guard(operator, Power.reports_handle, subject_id=user_id, reason=body.reason, proof=proof)
        if not database.restore(user_id=user_id, what=what):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown_subject")
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.get("/catalogs", response_model=list[PackageOut])
    def list_packages(operator: Operator = operator_dep) -> list[PackageOut]:
        """Il listino, per chi lo pubblica.

        **`GET /catalogs` dell'app e' anonimo** (D272), questo no: la' si
        annuncia cosa c'e' da scaricare, qui si guarda cosa si sta per cambiare.
        Stessa parola, due superfici — ed e' il motivo per cui la console e'
        un'applicazione a parte (D370).
        """
        _may(operator, Power.catalogs_publish, None)
        return [
            PackageOut(
                zone=p.zone,
                kind=p.kind,
                detail=p.detail,
                version=p.version,
                url=p.url,
                sha256=p.sha256,
                bytes_=p.bytes_,
            )
            for p in catalogs.published(database)
        ]

    @app.put("/catalogs", response_model=PackageOut)
    def publish_package(body: PackageIn, operator: Operator = operator_dep) -> PackageOut:
        """Pubblica (o ripubblica) una voce del listino.

        **Non passa dalla cerimonia**, per la ragione di D403c: si ritira, e i
        quattro occhi stanno su cio' da cui non si torna indietro.

        **Il tipo si controlla qui e non solo nel modello**: `KINDS` e' quel che
        *questa* versione del server sa pubblicare, e un tipo che l'app non
        conosce sarebbe una voce che nessun device scarica mai — annunciarla
        vorrebbe dire un tasto che non fa niente sulla schermata Database.
        """
        if body.kind not in catalogs.KINDS:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="unknown_kind"
            )

        if not catalogs.style_shape_ok(body.zone, body.kind, body.detail):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="bad_style"
            )

        _guard(operator, Power.catalogs_publish, subject_id=body.zone, reason=body.reason)

        database.publish_package(
            {
                "zone": body.zone,
                "kind": body.kind,
                "detail": body.detail,
                "version": body.version,
                "url": body.url,
                "sha256": body.sha256,
                "bytes": body.bytes_,
            },
            by=operator.operator_id,
            now=clock(),
        )
        return PackageOut(
            zone=body.zone,
            kind=body.kind,
            detail=body.detail,
            version=body.version,
            url=body.url,
            sha256=body.sha256.lower(),
            bytes_=body.bytes_,
        )

    @app.get("/c2c/candidates", response_model=list[CandidateOut])
    def c2c_candidates(state: str | None = None, operator: Operator = operator_dep) -> list[dict]:
        _may(operator, Power.catalogs_publish, None)
        if state not in (None, "new", "discarded", "imported"):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="unknown_state"
            )
        return database.c2c_candidates(state)

    @app.get("/c2c/scan")
    def c2c_scan_state(operator: Operator = operator_dep) -> dict:
        _may(operator, Power.catalogs_publish, None)
        return {
            "last": database.last_c2c_scan(),
            "running": c2c_scan.is_running(),
            "import_ready": scanner is not None,
        }

    @app.post("/c2c/scan", status_code=202)
    def c2c_scan_now(body: C2CScanIn, operator: Operator = operator_dep) -> dict:
        _guard(operator, Power.catalogs_publish, subject_id="c2c", reason=body.reason)
        if scanner is None:
            raise HTTPException(status_code=503, detail="import_not_configured")
        return {"started": scanner.start_in_background()}

    @app.post("/c2c/discard")
    def c2c_discard(body: C2CDecisionIn, operator: Operator = operator_dep) -> dict:
        _guard(operator, Power.catalogs_publish, subject_id="c2c", reason=body.reason)
        return {
            "changed": database.decide_c2c(
                body.ids, state="discarded", by=operator.operator_id, now=clock()
            )
        }

    @app.post("/c2c/import")
    def c2c_import(body: C2CDecisionIn, operator: Operator = operator_dep) -> dict:
        _guard(operator, Power.catalogs_publish, subject_id="c2c", reason=body.reason)
        if scanner is None:
            raise HTTPException(status_code=503, detail="import_not_configured")
        try:
            return scanner.import_selected(
                body.ids, by=operator.operator_id, reason=body.reason, link=body.link
            )
        except ScanRunning as error:
            raise HTTPException(status_code=409, detail="scan_running") from error
        except GenesiError as error:
            raise HTTPException(status_code=502, detail=f"genesi_{error.reason}") from error

    @app.delete("/catalogs", status_code=status.HTTP_204_NO_CONTENT)
    def withdraw_package(
        zone: str,
        kind: str,
        body: ReasonIn,
        detail: str | None = None,
        operator: Operator = operator_dep,
    ) -> Response:
        """Ritira una voce dal listino.

        **Si cancella, al contrario di una disciplina**: un pacchetto ritirato
        non ha nessuno stato da annunciare — chi ce l'ha se lo tiene, e chi non
        ce l'ha non deve vederlo. Una disciplina invece si spegne (D383).
        """
        _guard(operator, Power.catalogs_publish, subject_id=zone, reason=body.reason)

        if not database.withdraw_package(zone=zone, kind=kind, detail=detail):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown_package")
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.get("/disciplines", response_model=list[DisciplineOut])
    def list_disciplines(operator: Operator = operator_dep) -> list[DisciplineOut]:
        """Il registro, **spente comprese** (D383)."""
        _may(operator, Power.disciplines_register, None)
        return [
            DisciplineOut(
                id=d.id,
                name=d.name,
                colour=d.colour,
                icon=d.icon,
                enabled=d.enabled,
                position=d.position,
            )
            for d in disciplines.published(database)
        ]

    @app.put("/disciplines/{discipline_id}", response_model=DisciplineOut)
    def register_discipline(
        discipline_id: str, body: DisciplineIn, operator: Operator = operator_dep
    ) -> DisciplineOut:
        """Registra (o riaccende) una disciplina.

        **Le quattro del nucleo non si toccano** (`CORE`): sono nel catalogo
        chiuso del device (D334), e registrarne una col loro id darebbe due
        sorgenti per la stessa disciplina — quella dell'app e questa, che si
        contraddirebbero senza che nessuno se ne accorga.
        """
        if discipline_id != body.id:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="id_mismatch"
            )
        if not disciplines.ID.match(discipline_id) or discipline_id in disciplines.CORE:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="reserved_or_malformed_id"
            )

        _guard(operator, Power.disciplines_register, subject_id=discipline_id, reason=body.reason)

        database.register_discipline(
            {
                "id": body.id,
                "name": body.name,
                "colour": body.colour.upper(),
                "icon": body.icon,
                "enabled": True,
                "position": body.position,
            },
            by=operator.operator_id,
            now=clock(),
        )
        return DisciplineOut(
            id=body.id,
            name=body.name,
            colour=body.colour.upper(),
            icon=body.icon,
            enabled=True,
            position=body.position,
        )

    @app.delete("/disciplines/{discipline_id}", status_code=status.HTTP_204_NO_CONTENT)
    def withdraw_discipline(
        discipline_id: str, body: ReasonIn, operator: Operator = operator_dep
    ) -> Response:
        """**Spegne** una disciplina, non la cancella (D383).

        L'indice e' **l'elenco intero**, e quel che il server non annuncia piu'
        si spegne sul device per differenza: una riga cancellata sparirebbe
        dall'indice, e i telefoni che quella disciplina ce l'hanno non saprebbero
        mai che e' stata ritirata — continuerebbero a disegnare le uscite che la
        nominano.
        """
        _guard(operator, Power.disciplines_register, subject_id=discipline_id, reason=body.reason)

        if not database.withdraw_discipline(discipline_id):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="unknown_or_already_off"
            )
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    # -- il registro -------------------------------------------------------

    @app.get("/audit", response_model=list[AuditOut])
    def read_audit(
        since_seq: int = 0,
        limit: int = 200,
        operator: Operator = operator_dep,
    ) -> list[AuditOut]:
        """Il registro, per chi puo' leggerlo (D56: solo Admin).

        **Non chiede lo step-up**: leggere non e' distruttivo, e pretendere la
        chiave per ogni consultazione insegnerebbe a toccarla per abitudine
        (D369).
        """
        _may(operator, Power.audit_read, None)

        return [
            AuditOut(
                seq=entry.seq,
                operator_id=entry.operator_id,
                role=entry.role.value,
                power=entry.power.value,
                subject_id=entry.subject_id,
                reason=entry.reason,
                allowed=entry.allowed,
                created_at=entry.created_at,
                entry_hash=entry.entry_hash,
            )
            for entry in database.audit_entries(since_seq=since_seq, limit=min(limit, 500))
        ]

    @app.get("/audit/chain", response_model=AuditChainOut)
    def check_audit_chain(operator: Operator = operator_dep) -> AuditChainOut:
        """La catena del registro, ricalcolata **tutta** dal principio (S4).

        Senza nessuno che la ricalcoli, l'impronta per riga e' una promessa:
        una riga tolta o riscritta resterebbe invisibile.
        """
        _may(operator, Power.audit_read, None)

        entries: list[AuditEntry] = []
        while True:
            after = entries[-1].seq if entries else 0
            page = database.audit_entries(since_seq=after, limit=500)
            if not page:
                break
            entries.extend(page)
        broken = verify_chain(entries)
        return AuditChainOut(
            entries=len(entries),
            broken_at_seq=None if broken is None else entries[broken].seq,
        )

    return app


def _operator_out(operator: Operator) -> OperatorOut:
    return OperatorOut(
        operator_id=operator.operator_id,
        role=operator.role,
        revoked_at=operator.revoked_at,
    )


def _last_admin(detail: str = "last_admin") -> HTTPException:
    """409 e non 403: il permesso c'e', e' lo stato del sistema a dire di no."""
    return HTTPException(status_code=status.HTTP_409_CONFLICT, detail=detail)


def _to_out(proposal) -> ProposalOut:  # type: ignore[no-untyped-def]
    return ProposalOut(
        proposal_id=proposal.proposal_id,
        power=proposal.power,
        subject_id=proposal.subject_id,
        reason=proposal.reason,
        proposed_by=proposal.proposed_by,
        approved_by=proposal.approved_by,
        expires_at=proposal.expires_at,
        action=proposal.action,
        alone=proposal.alone,
    )


def _unauthorised() -> HTTPException:
    """Un solo errore per ogni motivo di rifiuto, come per l'app."""
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="credenziale non valida",
        headers={"WWW-Authenticate": "Bearer"},
    )


def _forbidden() -> HTTPException:
    """403 per tutto cio' che riguarda i permessi, **senza dire quale**.

    Ruolo sbagliato, motivo mancante, proposta altrui: chi prova non deve poter
    distinguere quale pezzo gli manca.
    """
    return HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="non autorizzato")


def _step_up_needed() -> HTTPException:
    """401 e non 403, ed e' l'unica risposta della console che si spiega.

    Qui il permesso **c'e'** e manca la presenza: e' una credenziale da
    rinnovare, non un diritto che non si ha. Chi riceve questo deve sapere che
    tocca la chiave — dirglielo aiuta chi ha diritto, e a chi non ce l'ha non
    serve, perche' il 403 lo ha gia' fermato prima.
    """
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="serve ritoccare la chiave",
        headers={"WWW-Authenticate": 'Bearer error="step_up_required"'},
    )
