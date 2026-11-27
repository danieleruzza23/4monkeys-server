"""Lo strato HTTP: sottile per scelta.

Qui non c'e' nessuna regola. Chi puo' emettere un'operazione lo dice
`operations.py`, chi puo' leggere un canale lo dice `store.py`, chi sei lo dice
`auth.py`. Questo file traduce fra HTTP e quelle tre cose, e nient'altro —
perche' una regola scritta in un endpoint e' una regola che il secondo endpoint
dimentichera'.

Vale anche al contrario, ed e' il motivo per cui l'autorizzazione non sta in un
middleware che guarda il percorso: `Store.append` la applica da se', quindi una
via d'ingresso nuova non puo' aggirarla per distrazione.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import secrets
import smtplib
from base64 import b64decode, b64encode
from binascii import Error as BinasciiError
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import UTC, date, datetime, timedelta
from email.message import EmailMessage
from ipaddress import ip_address
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import (
    BackgroundTasks,
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    status,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel, Field, field_validator, model_validator

from . import catalogs, company_showcase, disciplines, parameters, plans, refuges, upgrades
from .auth import Auth, AuthError, LoginLocked, TooManyRequests, new_token
from .body_limit import BodyLimit
from .companies import company_tag_for_email
from .config import Settings, settings_from_env
from .crowding import DAY_SLOTS, attack_window, count_around, near_in_time, slot_of
from .google import GoogleVerifier, TokenInfoVerifier
from .medals import known_medals
from .operations import SELF_ONLY, Malformed, Operation, OperationKind, Unauthorised
from .refuge_view import for_refuge
from .refuges import is_refuge_email, is_refuge_tag, tag_for_email
from .roles import (
    ANY_ROLE_ROUTES,
    has_user_role,
    is_registry_tag,
    refuge_user,
    roles_of,
)
from .route_notes import NOTE_MAX_CHARS, NOTES_PER_DAY, NOTES_PER_ROUTE, clean_note
from .showcase import BadImageName, check_image_name
from .store import (
    CARD_REFRESH_MAX_RECIPIENTS,
    MAX_SHARE_DAYS,
    PUBLIC_PHOTO_POSITION,
    SHARED_ITEM_MAX_BYTES,
    SHARED_ITEM_TTL,
    TAG_REST,
    WEB_PAIRING_TTL,
    BadActivityId,
    CommunityPhoto,
    CommunityProfile,
    CommunitySkill,
    CrowdingNotice,
    DebugOverview,
    Enquiry,
    LikeSlot,
    NotShared,
    NotTheAuthor,
    OpIdTaken,
    PairingsFull,
    ReceiptClaimed,
    ReportQuotaReached,
    Revoked,
    RouteNoteQuotaReached,
    ShareQuotaReached,
    Store,
    TagTaken,
    User,
    WrappedPhotoKey,
    utc_now,
)
from .sweeper import Sweeper
from .tags import tag_key
from .weather import FORECAST_DAYS, WeatherUnavailable, forecast

log = logging.getLogger("4monkeys.api")

#: Gli `op_id` che scrive solo il server, per invito e avviso (D641).
INVITE_OP_PREFIX = "invite:"
NOTIFY_OP_PREFIX = "notify:"
SERVER_OP_PREFIXES = (INVITE_OP_PREFIX, NOTIFY_OP_PREFIX)

#: Da dove arriva l'ora. Iniettabile, perche' scadenze e tetti si provano solo
#: potendo spostare l'orologio.
Clock = Callable[[], datetime]

#: Controllo minimo sull'email: qualcosa, una chiocciola, qualcosa con un punto.
#: Deliberatamente permissivo — le regole vere degli indirizzi sono barocche, e
#: l'unica prova che un indirizzo funzioni e' che ci arrivi il link. Serve solo
#: a non accettare stringhe che non sono indirizzi.
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

#: Gli id di disciplina che salgono in `equipment_levels` (D679).
_DISCIPLINE_ID = re.compile(r"^[a-z][a-z_]{0,39}$")

#: I quattro livelli di equipaggiamento (D679), come li scrive il device.
EQUIPMENT_LEVELS = frozenset({"nullo", "semi-equipaggiato", "equipaggiato", "sovra-equipaggiato"})

#: Come il telefono legge un formato del codice (D687): che tastiera, che filtro.
_CODE_KINDS = {None: "token", parameters.DIGITS: "digits", parameters.ALNUM: "alnum"}


class GoogleSignIn(BaseModel):
    id_token: str = Field(min_length=1)


class MagicLinkRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)

    @field_validator("email")
    @classmethod
    def looks_like_an_address(cls, value: str) -> str:
        if not _EMAIL.match(value.strip()):
            raise ValueError("non sembra un indirizzo email")
        return value.strip()


class MagicLinkRedeem(BaseModel):
    """L'email e il codice a 6 cifre (D686): il codice da solo non apre."""

    email: str = Field(min_length=3, max_length=254)
    #: Fino al gettone da 43 caratteri (D687), con margine per spazi incollati.
    code: str = Field(min_length=1, max_length=64)


class RoleOut(BaseModel):
    role: str
    tag: str


class SessionOut(BaseModel):
    token: str
    user_id: str
    user_tag: str

    #: Che specie di account e' questo (D210).
    #:
    #: **Lo dice il server, non lo dichiara il client.** Il registro dei
    #: `@rifTag` e' qui (D196) ed e' l'unica prova che esista: un'app che si
    #: dichiarasse rifugio da sola sarebbe una cosa che si accende mentendo
    #: (S1). Chi entra con la casella di un rifugio registrato riceve
    #: `refuge`; tutti gli altri `user`.
    account_kind: str = "user"

    #: Il tag e' scelto, o del registro (D563): l'app lo adotta. Falso: e'
    #: quello inventato al primo accesso, e l'app ne chiede uno.
    tag_confirmed: bool = False

    #: I ruoli che spettano, dai registri (spec ruoli). `account_kind` resta
    #: per le app non aggiornate.
    roles: list[RoleOut] = []


class MeOut(BaseModel):
    user_id: str
    user_tag: str
    email: str
    account_kind: str = "user"

    #: Come in `SessionOut`: il tag e' scelto, o non c'e' da sceglierne uno.
    tag_confirmed: bool = False

    #: I ruoli che spettano, dai registri (spec ruoli). `account_kind` resta
    #: per le app non aggiornate.
    roles: list[RoleOut] = []


#: Lettere minuscole, cifre e trattino basso, da 3 a 15 (D145).
#:
#: Quindici e non venti: e' quel che un compagno digita per invitarti, spesso
#: con i guanti, e piu' e' lungo piu' e' facile sbagliarlo. Scritto anche in
#: `domain/user_tag.dart`, e i due devono coincidere — un tag che l'app accetta
#: e il server rifiuta e' un pulsante che non funziona.
_TAG = re.compile(r"[a-z0-9_]{3,15}")


class InstalledIn(BaseModel):
    """Una cosa che il device ha, con la versione che ne ha (D279)."""

    subject: str = Field(min_length=1, max_length=32)
    version: str = Field(min_length=1, max_length=64)
    zone: str | None = Field(default=None, max_length=16)
    detail: str | None = Field(default=None, max_length=64)


class UpgradeIn(BaseModel):
    # Un tetto, o una richiesta sola potrebbe portare diecimila voci e far
    # lavorare il server quanto un elenco vero. Ogni zona sono fino a quattro
    # pezzi di mappa piu' i suoi cataloghi (D647): trecento voci sono molte
    # piu' di quelle che un telefono puo' avere scaricate.
    installed: list[InstalledIn] = Field(default_factory=list, max_length=300)


class UpgradeOutItem(BaseModel):
    subject: str
    version: str
    zone: str | None = None
    detail: str | None = None
    bytes: int | None = None


class UpgradeOut(BaseModel):
    upgrades: list[UpgradeOutItem]


class CatalogPackageOut(BaseModel):
    """Un pacchetto pubblicato, come l'indice lo annuncia (D272)."""

    zone: str
    kind: str
    version: str
    url: str
    #: **L'impronta viaggia qui, non accanto al file** (D272c): il device la
    #: verifica prima di importare, e un'impronta spedita insieme ai byte che
    #: dovrebbe verificare non verificherebbe niente.
    sha256: str
    detail: str | None = None
    bytes: int | None = None


class DisciplineOut(BaseModel):
    """Una disciplina registrata (D341).

    **Nomi uguali a quelli dell'app** (D333): `materialIcon` e `order` non sono
    snake_case come il resto perche' sono le chiavi che `parseDisciplines` legge
    dall'asset, e due nomi per lo stesso campo sarebbero due forme da tenere
    allineate a mano.

    **Sta sopra `CatalogIndexOut` perche' quello la nomina** (D346): citarla
    come stringa costerebbe una forward reference, e un nome fra virgolette
    non lo controlla nessuno finche' non lo si risolve.
    """

    id: str
    name: str
    colour: str
    materialIcon: str
    enabled: bool
    order: int


class CatalogIndexOut(BaseModel):
    packages: list[CatalogPackageOut]
    #: **Le discipline annunciate viaggiano qui** (D346), accanto ai pacchetti
    #: e non dentro: una disciplina non e' un file da scaricare, e infilarla in
    #: `CatalogPackageOut` vorrebbe dire `url` e `sha256` finti.
    #:
    #: Perche' qui e non su `/disciplines`: quella rotta si chiedeva **a ogni
    #: ritorno in primo piano**, cioe' venti volte al giorno per un elenco che
    #: cambia forse una volta al mese. L'indice si chiede dove si guarda cosa
    #: scaricare, che e' dove vive il pannello delle discipline.
    disciplines: list[DisciplineOut] = []


class ShowcaseCategoryOut(BaseModel):
    """Una pastiglia di vetrina, come la riceve il device (D412b, D441)."""

    id: str
    kind: str
    label: str
    #: Il nome del disegno nel set scaricato (D305). **`None` non e' un
    #: ripiego**: senza disegno resta il nome, che e' il default.
    logo: str | None = None
    order: int = 0
    #: L'azienda che l'ha creata dall'app (D832f), `None` per l'Admin: l'app
    #: offre a un'azienda solo le pastiglie sue o dell'Admin.
    companyTag: str | None = None


class ShowcaseItemOut(BaseModel):
    """Una voce in vetrina. **Rimanda, non racconta** (D412c)."""

    id: str
    kind: str
    categoryId: str
    title: str
    link: str
    subtitle: str | None = None
    description: str | None = None
    image: str | None = None
    #: L'impronta dei byte di [image] (D455a).
    #:
    #: **Viaggia con l'indice apposta**: e' cosi' che il device sa *quali*
    #: immagini sono cambiate senza scaricarne nessuna, e riscarica la sola
    #: copertina che e' cambiata invece dell'archivio intero.
    imageSha256: str | None = None
    author: str | None = None
    year: int | None = None
    publishedAt: str | None = None
    #: **In centesimi** (D440d), mai un decimale.
    price: int | None = None
    seats: int | None = None
    takenSeats: int | None = None
    startsAt: str | None = None
    endsAt: str | None = None
    places: list[str] = []
    order: int = 0
    #: L'azienda che l'ha pubblicata dall'app (D832h), e il suo nome esteso:
    #: sotto la voce si legge di chi e'. `None` per quel che pubblica l'Admin.
    companyTag: str | None = None
    company: str | None = None


class ShowcaseIndexOut(BaseModel):
    """Pastiglie e voci **insieme** (D441a).

    Due rotte darebbero al device un istante in cui ha le une e non le altre,
    e una voce senza la sua pastiglia non e' filtrabile da nessuna schermata.
    """

    categories: list[ShowcaseCategoryOut]
    items: list[ShowcaseItemOut]
    #: Le vetrine spente dalla console (D586): **l'elenco intero delle spente**,
    #: non un'aggiunta. Vuoto = tutte accese, che e' anche cio' che vale per un
    #: server che non ne ha mai parlato.
    off: list[str] = []


class DisciplineIndexOut(BaseModel):
    disciplines: list[DisciplineOut]


class PlanOut(BaseModel):
    """Il piano dell'account come il server lo verifica (D745b).

    `plan` e' quello scritto, non quello che vale adesso: alla scadenza lo
    rifa' Base il telefono (D745e), anche offline.
    """

    plan: str
    expires_at: datetime | None
    verified_at: datetime | None


class ReceiptIn(BaseModel):
    """Una ricevuta dello store da verificare (D745b)."""

    store: plans.Store
    product_id: str = Field(min_length=1, max_length=100)
    receipt: str = Field(min_length=1, max_length=200_000)


class LimitsOut(BaseModel):
    """I tetti di dimensione dell'app, dalla console (D703 (14))."""

    import_file_max_mb: int
    map_zone_max_mb: int
    #: Se i limiti del piano Base valgono (D869): 0 o 1.
    pro_plan_enforced: int


class DisciplineFieldsOut(BaseModel):
    """I campi di una disciplina: il pacchetto che si installa (D346).

    **Nomi uguali a quelli dell'asset** (D333), come `DisciplineOut`: sono le
    chiavi che `parseDisciplines` gia' legge, e due nomi per lo stesso campo
    sarebbero due forme da tenere allineate a mano.

    **Il server non interpreta niente** (D300): trasporta nomi di campo, e
    quali esistano lo decide il device col suo catalogo chiuso (D334).
    """

    id: str
    routeFields: list[str]
    activityFields: list[str]
    skillFields: list[str]
    #: **Sempre presente, `{"kind": "none"}` quando non si dichiara**: una
    #: disciplina che non dichiara una stima non ne eredita una (D335), e
    #: l'assenza si leggerebbe come « non lo so », che e' un'altra cosa.
    estimate: dict[str, object]


class TagIn(BaseModel):
    #: Lo `@userTag` che si vuole. La chiocciola si tollera: e' come si legge.
    user_tag: str = Field(min_length=1, max_length=32)


class AccountDeletion(BaseModel):
    """La conferma di chi cancella l'account (L6).

    **Il proprio `@userTag`, riscritto a mano.** Un `DELETE` senza corpo si
    manda per sbaglio — un tasto premuto due volte, una richiesta ripetuta da
    un client che riprova da se' — e questa e' l'unica azione del prodotto che
    **non si annulla**: non c'e' cestino, non c'e' periodo di grazia, e chi si
    e' sbagliato non ha niente da chiedere indietro.

    Non e' sicurezza — quella e' il gettone, verificato dal server (S1) — ed e'
    il motivo per cui basta il proprio tag e non serve una password: **e' una
    seconda affermazione di volerlo**, e vale contro la propria distrazione,
    non contro un attaccante che il gettone ce l'ha gia'.
    """

    #: Il proprio `@userTag`. La chiocciola si tollera, come in `TagIn`.
    user_tag: str = Field(min_length=1, max_length=32)


#: I tetti di R92 (D613). Un piano reale (146 voci, spese, note) pesa ~30 KB.
OPERATION_PAYLOAD_MAX_BYTES = 256 * 1024
WEB_SNAPSHOT_MAX_CHARS = 4_000_000


def _token_print(token: str) -> str:
    """L'impronta di un gettone del browser: quel che il server conserva (D743)."""
    return hashlib.sha256(token.encode()).hexdigest()


class WebSnapshotIn(BaseModel):
    """La busta che il device posa (D270).

    **Tre campi opachi e nient'altro.** Il server non sa cosa siano, e non c'e'
    nessun campo in chiaro accanto: se ce ne fosse uno — anche solo «quante
    attivita'» — il server saprebbe di quella persona qualcosa che non deve
    sapere, e per un'ora sarebbe un archivio invece di un canale.

    Base64 perche' questo viaggia in JSON, che i byte grezzi non li porta.
    """

    #: Tetti per argine, non per misura (R92, D613): la busta e' solo testo,
    #: e 4 MB in base64 stanno ben sopra un catalogo intero.
    blob: str = Field(min_length=1, max_length=WEB_SNAPSHOT_MAX_CHARS)
    nonce: str = Field(min_length=1, max_length=128)
    mac: str = Field(min_length=1, max_length=128)

    #: L'appaiamento che il telefono ha inquadrato (D315). **Non e' un segreto**
    #: — sta nel QR — e non autorizza da solo: dice quale browser sta
    #: aspettando questa busta, non che chi la posa abbia diritto di farlo.
    #: Quello lo dice il gettone di sessione, come per ogni altra richiesta (S1).
    pairing_id: str = Field(min_length=1, max_length=64)

    #: La **pubblica** del telefono, meta' dello scambio ECDH (D315a). Passa dal
    #: server perche' e' l'unico filo fra i due, e passarci non le toglie
    #: niente: da sola non apre nessuna busta.
    device_pub: str = Field(min_length=1, max_length=256)

    #: `HMAC(segreto del QR, device_pub)` (D533a): il browser lo verifica prima
    #: di derivare. Il segreto il server non l'ha mai visto, quindi non puo'
    #: sigillare una pubblica sua.
    device_mac: str = Field(min_length=1, max_length=64)


class WebPairingIn(BaseModel):
    """Quel che il browser manda per farsi dare un appaiamento (D315a).

    **Una chiave pubblica e nient'altro.** Non c'e' un campo per l'identita' e
    non ci deve essere: chi apre il browser non e' autenticato (D24), e chiedere
    un appaiamento non e' un'azione su nessun account. L'identita' arriva dopo,
    col telefono che inquadra.
    """

    browser_pub: str = Field(min_length=1, max_length=256)

    #: `HMAC(segreto del QR, browser_pub)` (D533a): lo verifica il telefono,
    #: che il segreto lo legge dallo schermo.
    browser_mac: str = Field(min_length=1, max_length=64)


class WebDeviceIn(BaseModel):
    """La pubblica del telefono, annunciata prima della busta (D676)."""

    device_pub: str = Field(min_length=1, max_length=256)

    #: `HMAC(segreto del QR, device_pub)` (D533a): il browser lo verifica prima
    #: di mostrare il numero.
    device_mac: str = Field(min_length=1, max_length=64)


class WebPairingOpened(BaseModel):
    """L'appaiamento appena aperto: cosa il browser mette nel QR."""

    #: Va nel QR e si assume **noto a chiunque veda lo schermo** (D315b).
    pairing_id: str

    #: Quando l'attesa finisce: cinque minuti, il tempo di inquadrare.
    expires_at: str


class WebSnapshotOut(BaseModel):
    """La busta come la ritira il browser, con la sua scadenza."""

    blob: str
    nonce: str
    mac: str

    #: La pubblica del telefono: senza, il browser non deriva niente e la busta
    #: resta byte (D315a).
    device_pub: str

    #: Il sigillo di `device_pub` (D533a).
    device_mac: str

    #: Quando questa busta smette di esistere. Il browser la usa per sapere
    #: quanto gli resta, **non** per decidere se fidarsi: a decidere e' il
    #: server, che una busta scaduta non la serve affatto.
    expires_at: str

    #: **Il gettone del testimone** (D743): esce una volta, con l'unico ritiro.
    #: Il browser lo tiene in memoria e lo manda alle rotte del testimone; il
    #: server ne conserva solo l'impronta.
    session_token: str


#: Le modifiche che risalgono sono poche righe cifrate: 1 MB in base64 e'
#: argine, non misura (R92).
WEB_EDITS_MAX_CHARS = 1_000_000


class SealedEditsIn(BaseModel):
    """Le modifiche del browser, chiuse con la chiave della sessione (D416)."""

    blob: str = Field(min_length=1, max_length=WEB_EDITS_MAX_CHARS)
    nonce: str = Field(min_length=1, max_length=128)
    mac: str = Field(min_length=1, max_length=128)


class BrowserBatonOut(BaseModel):
    """Il testimone come lo legge il browser (`BatonAnswer` di `api.ts`).

    Rifiutato, scaduto il tempo e ripreso dal telefono sono per chi guarda la
    stessa cosa — prendi in mano il telefono. **`returned` no** (D809): le
    modifiche restituite aspettano il telefono, e chi le ha scritte deve sapere
    se sono arrivate prima che la busta scada. Non trattiene niente in piu':
    la riga vive fino a `expires_at`, come sempre (ADR 0002).
    """

    state: Literal["granted", "pending", "refused", "returned", "lost", "unsure"]


class SealedEditsOut(BaseModel):
    blob: str
    nonce: str
    mac: str


class DeviceBatonOut(BaseModel):
    """Il testimone come lo legge il telefono, con le modifiche se sono tornate."""

    state: Literal["device", "asked", "browser", "refused", "returned"]
    edits: SealedEditsOut | None = None


class BatonAnswerIn(BaseModel):
    """La risposta del telefono a una domanda aperta."""

    grant: bool


class WebSnapshotPosted(BaseModel):
    """Cosa torna al device che ha posato la busta (D315).

    **Solo la scadenza.** Prima tornava anche un gettone da mostrare a schermo
    accanto alla chiave (D273a): non esiste piu', e con esso il momento in cui
    un segreto passava da un display. Al telefono, ora, non serve sapere niente
    che non sappia gia' — ha inquadrato lui.
    """

    expires_at: str


class OperationIn(BaseModel):
    #: Generato dal client: e' quel che rende una push ritentata innocua.
    op_id: str = Field(min_length=1, max_length=64)
    kind: OperationKind
    payload: dict[str, object] = Field(default_factory=dict)
    subject_id: str | None = Field(default=None, max_length=64)

    @field_validator("payload")
    @classmethod
    def _payload_within_cap(cls, payload: dict[str, object]) -> dict[str, object]:
        # **In byte, non in chiavi** (R92, D613): il payload si rispedisce a
        # ogni membro a ogni pull, e `max_length` su un dict conta le chiavi.
        size = len(json.dumps(payload, ensure_ascii=False).encode())
        if size > OPERATION_PAYLOAD_MAX_BYTES:
            raise ValueError(f"payload di {size} byte, il tetto e' {OPERATION_PAYLOAD_MAX_BYTES}")
        return payload


class OperationOut(BaseModel):
    seq: int
    op_id: str
    actor_id: str
    kind: OperationKind
    payload: dict[str, object]
    created_at: datetime
    entry_hash: str

    @classmethod
    def of(cls, operation: Operation) -> OperationOut:
        return cls(
            seq=operation.seq,
            op_id=operation.op_id,
            actor_id=operation.actor_id,
            kind=operation.kind,
            payload=operation.payload,
            created_at=operation.created_at,
            entry_hash=operation.entry_hash,
        )


class SharedOut(BaseModel):
    activity_id: str
    author_id: str
    expires_at: datetime


class ShareIn(BaseModel):
    """Per quanto resta condivisa, in giorni (D104).

    Facoltativo: chi non dice niente prende il massimo, che e' il
    comportamento di prima. Il limite superiore lo tiene **il server** e non
    il client — una scadenza e' una promessa sui dati di qualcun altro
    (ADR 0002: il server e' un canale, non un archivio), e una promessa che si
    puo' allungare dal telefono non e' una promessa.
    """

    days: int = Field(default=MAX_SHARE_DAYS, ge=1, le=MAX_SHARE_DAYS)


class InvitationIn(BaseModel):
    #: Lo `@userTag` del compagno, senza chiocciola: e' quel che si digita.
    user_tag: str = Field(min_length=3, max_length=20)


class InvitationOut(BaseModel):
    activity_id: str
    author_tag: str
    invited_at: datetime

    #: Il piano dell'uscita, che viaggia **con** l'invito (D216).
    #:
    #: Assente su `/notifications`: chi e' stato avvisato e' gia' membro in
    #: sola lettura, quindi il piano gli scende dal canale come a tutti. Qui
    #: serve perche' chi non ha ancora risposto il canale non lo puo' leggere.
    plan: dict[str, object] | None = None


class AnnouncementOut(BaseModel):
    id: str
    seq: int
    state: str
    body_md: str | None
    image_sha256: str | None
    published_at: str | None


class EnquiryIn(BaseModel):
    """A quale rifugio si chiede: il suo `@rifTag` (D199)."""

    refuge_tag: str = Field(min_length=3, max_length=20)


class AnswerIn(BaseModel):
    """Cosa risponde il rifugio (D199).

    `open` da solo e' una risposta completa: un rifugio chiuso non ha posti
    letto ne' orari, e obbligarlo a riempire tre caselle vuote per dire "sono
    chiuso" e' il modo di non farglielo dire.
    """

    open: bool
    beds: int | None = Field(default=None, ge=0, le=999)
    hours: str | None = Field(default=None, max_length=120)
    note: str | None = Field(default=None, max_length=500)

    #: Acqua e locale invernale (D450a): due domande che si fanno sempre e che
    #: stavano dentro la nota a testo libero, dove nessuno poteva leggerle
    #: senza leggere una frase. `None` resta «non l'ha detto».
    water: bool | None = None
    winter_room: bool | None = None
    #: I posti del locale invernale (D709), con lo stesso tetto dei letti.
    winter_beds: int | None = Field(default=None, ge=0, le=999)

    #: Di quando sono i dati che il rifugio sta mandando (D450d). Lo manda
    #: **anche** la risposta scritta a mano: chi legge deve poter distinguere
    #: un « otto posti letto » di stasera da uno compilato a maggio.
    info_updated_at: datetime | None = None


class EnquiryOut(BaseModel):
    enquiry_id: str
    asker_tag: str
    refuge_tag: str
    asked_at: datetime

    answered_at: datetime | None
    open: bool | None
    beds: int | None
    hours: str | None
    note: str | None
    water: bool | None
    winter_room: bool | None
    winter_beds: int | None
    info_updated_at: datetime | None

    @classmethod
    def of(cls, enquiry: Enquiry) -> EnquiryOut:
        return cls(
            enquiry_id=enquiry.enquiry_id,
            asker_tag=enquiry.asker_tag,
            refuge_tag=enquiry.refuge_tag,
            asked_at=enquiry.asked_at,
            answered_at=enquiry.answered_at,
            open=enquiry.open,
            beds=enquiry.beds,
            hours=enquiry.hours,
            note=enquiry.note,
            water=enquiry.water,
            winter_room=enquiry.winter_room,
            winter_beds=enquiry.winter_beds,
            info_updated_at=enquiry.info_updated_at,
        )


class CrowdingWarningIn(BaseModel):
    """Quanta gente c'e' su una via, come lo manda un rifugio (D201)."""

    #: A chi: gli `@userTag` che stanno su quella via quel giorno.
    user_tags: list[str] = Field(min_length=1, max_length=50)

    route: str = Field(min_length=1, max_length=120)
    wall: str = Field(default="", max_length=120)
    day: datetime

    #: Le due cifre **separate** (D201). Sommarle qui perderebbe la
    #: distinzione proprio nel punto in cui viaggia.
    on_target: int = Field(ge=0, le=999)
    on_fallback: int = Field(ge=0, le=999)


class CrowdingNoticeOut(BaseModel):
    notice_id: str
    refuge_tag: str
    sent_at: datetime
    route: str
    wall: str
    day: datetime
    on_target: int
    on_fallback: int

    @classmethod
    def of(cls, notice: CrowdingNotice) -> CrowdingNoticeOut:
        return cls(
            notice_id=notice.notice_id,
            refuge_tag=notice.refuge_tag,
            sent_at=notice.sent_at,
            route=notice.route,
            wall=notice.wall,
            day=notice.day,
            on_target=notice.on_target,
            on_fallback=notice.on_fallback,
        )


class CrowdingNameIn(BaseModel):
    """«Pubblica nella Community»: se il nome accompagna il proprio piano.

    **Un booleano e nient'altro.** Il tag non si manda: lo mette il server da
    chi chiama, o questo endpoint diventerebbe il modo di scrivere il nome di
    qualcun altro sotto un'uscita che non e' sua (S1).
    """

    published: bool


class CrowdingDayOut(BaseModel):
    """Un giorno del calendario dell'affollamento (D263).

    **Senza nomi**: quanti, non chi — quello si scopre aprendo il giorno.
    """

    day: datetime
    on_target: int
    on_fallback: int
    participating: int


class CrowdingRouteOut(BaseModel):
    """Una via di una parete, con quanti ci vanno quel giorno (D280).

    **Due cifre e non una**: `groups` sono le cordate, `people` le persone. Tre
    cordate da quattro sono dodici persone in coda all'attacco, e la sola prima
    cifra direbbe tre.

    **Nessun nome qui.** L'elenco dice quali vie e quanti, e chi si scopre
    aprendo la via — mandare i tag di tutta la parete vorrebbe dire consegnare
    in un colpo chi frequenta quel posto.
    """

    #: Come si chiama la via, come e' arrivata sul filo (minuscola).
    route: str
    groups: int
    people: int
    on_target: int
    on_fallback: int


class WeatherDayOut(BaseModel):
    """Il meteo di un giorno su una parete (D281).

    **Ogni cifra puo' mancare**, e assente non e' zero: chi legge mostra un
    trattino, che e' un'altra cosa da "0 m".
    """

    day: date
    code: int | None = None
    temp_max: float | None = None
    temp_min: float | None = None
    precipitation_mm: float | None = None
    wind_kmh: float | None = None
    wind_direction: int | None = None
    freezing_level_m: float | None = None


class CrowdingSlotOut(BaseModel):
    """Una cordata su una via quel giorno: chi, e in che fascia (D263).

    **Il nome puo' mancare, la fascia no**: chi non ha acceso «Pubblica nella
    Community» c'e' lo stesso e si conta, senza che si sappia chi sia.
    """

    #: Lo `@userTag`, o assente per chi non si e' fatto riconoscere.
    tag: str | None = None

    #: `dawn` | `morning` | `afternoon` | `evening`, o assente se l'ora non e'
    #: stata dichiarata affatto.
    slot: str | None = None


class CrowdingCountOut(BaseModel):
    """Quante cordate su una via, un giorno (D201, D213).

    Le **due cifre separate** fino a chi legge: sommarle direbbe che chi ci
    andra' solo col brutto tempo ci va di sicuro.
    """

    on_target: int
    on_fallback: int

    #: Quante cordate in tutto: il nodo conta il transito, quindi **il conto
    #: torna** anche per chi non si e' fatto riconoscere.
    participating: int

    #: I `@userTag` di chi ha acceso «Pubblica nella Community». Sono **meno**
    #: del totale, e la differenza sta in [unknown].
    tags: list[str]

    #: Chi c'e' e **in che fascia**, una riga per cordata (D263).
    #:
    #: **La fascia e non l'ora**: `morning`, non `09:00`. Un orario al minuto
    #: accanto a un nome direbbe dove sara' quella persona, che e' il registro
    #: che `crowding_plans` evita non avendo la colonna dell'autore.
    #:
    #: Ci sono **anche le righe senza nome**, con `tag` assente: sono le stesse
    #: che [unknown] conta, e mostrarle a una a una dice che il conto torna —
    #: un elenco coi soli nomi si leggerebbe come «c'erano solo questi».
    slots: list[CrowdingSlotOut]

    #: Quante cordate ci sono senza che si sappia chi siano.
    #:
    #: Non e' un difetto del conteggio: e' il conteggio che funziona. Il server
    #: conta senza raccogliere nominativi, quindi di queste sa che ci sono e
    #: non chi sono — e dirlo e' piu' onesto che tacerle.
    unknown: int


def _photo_out(photo: CommunityPhoto, key: WrappedPhotoKey | None = None) -> CommunityPhotoOut:
    """Una foto verso chi la legge. **I byte vanno in base64**, non grezzi.

    [key] c'e' solo sulla consegna, ed e' la chiave cifrata **per chi legge**
    (D633): il server non ha nient'altro da mettere qui.
    """
    return CommunityPhotoOut(
        position=photo.position,
        blob=b64encode(photo.blob).decode(),
        nonce=None if photo.nonce is None else b64encode(photo.nonce).decode(),
        mac=None if photo.mac is None else b64encode(photo.mac).decode(),
        wrapped_key=None if key is None else b64encode(key.wrapped).decode(),
        key_nonce=None if key is None else b64encode(key.nonce).decode(),
        key_mac=None if key is None else b64encode(key.mac).decode(),
    )


def _wrapped_keys_in(body: PhotoKeysIn) -> tuple[WrappedPhotoKey, ...] | None:
    """Le chiavi come le vuole lo store, o `None` se una non e' base64."""
    try:
        return tuple(
            WrappedPhotoKey(
                position=key.position,
                key_id=key.key_id,
                wrapped=b64decode(key.wrapped, validate=True),
                nonce=b64decode(key.nonce, validate=True),
                mac=b64decode(key.mac, validate=True),
            )
            for key in body.keys
        )
    except (BinasciiError, ValueError):
        return None


def _skills_out(profile: CommunityProfile) -> list[CommunitySkillIO]:
    """Le capacita' di un profilo, verso chi legge la carta (D58).

    **Uno solo per la carta e per il match**: sono la stessa tabella vista da
    due endpoint, e due conversioni separate diventerebbero due carte diverse
    della stessa persona a seconda di da dove ci si arriva.
    """
    return [
        CommunitySkillIO(
            sport=skill.sport,
            comfort_grade=skill.comfort_grade,
            limit_grade=skill.limit_grade,
            trad_grade=skill.trad_grade,
            km_comfort=skill.km_comfort,
            ascent_comfort_metres=skill.ascent_comfort_metres,
            min_per_pitch_leader=skill.min_per_pitch_leader,
            min_per_pitch_second=skill.min_per_pitch_second,
            min_per_abseil=skill.min_per_abseil,
            confidence=skill.confidence,
            start_year=skill.start_year,
        )
        for skill in profile.skills
    ]


#: SHA-256 in base64url senza riempimento (D633).
KEY_ID_PATTERN = r"^[A-Za-z0-9_-]{43}$"

#: Una pubblica P-256 nella forma `raw` di WebCrypto, 65 byte, in base64url
#: senza riempimento (D633): `0x04` in testa, quindi la prima lettera e' `B`.
PUBLIC_KEY_PATTERN = r"^B[A-Za-z0-9_-]{86}$"


class CommunityPhotoIn(BaseModel):
    """Una foto che sale col profilo (ADR 0007).

    **Due regimi, e li distingue `position`.** La prima e' pubblica e sale **in
    chiaro** — cifrarla per un pubblico indistinto non proteggerebbe nessuno e
    toglierebbe al server la possibilita' di guardarla, che e' quel che serve a
    R14. Le altre sono **blob cifrati** dal device (AES-GCM 256, come D270), e
    il server non le sa leggere.

    **La forma segue il regime, e il server la verifica**: la pubblica non ha
    ne' nonce ne' MAC, le riservate devono averli tutti e due. Non e' pedanteria
    — una riservata senza sigillo sarebbe una foto che nessuno puo' verificare,
    e una pubblica con sigillo suggerirebbe una protezione che non c'e'.
    """

    #: 1 = la pubblica; da 2 in su le riservate, in ordine di carosello (D43).
    position: int = Field(ge=1, le=6)

    #: I byte, in base64. Il tetto sta sopra una 512x512 (`ImageStore`) col
    #: margine della codifica: non e' una misura di qualita', e' un argine.
    blob: str = Field(min_length=1, max_length=1_400_000)

    nonce: str | None = Field(default=None, max_length=64)
    mac: str | None = Field(default=None, max_length=64)

    #: Quale chiave chiude la riservata (D633): SHA-256 della chiave in
    #: base64url. **La chiave non sale**: arriva a chi fa match solo cifrata per
    #: lui, in `community_photo_keys`. Un'app di prima manda ancora `key` e
    #: niente `key_id`: il campo non esiste piu' e si ignora, e la sua riservata
    #: non si conserva (`publish_community`).
    key_id: str | None = Field(default=None, pattern=KEY_ID_PATTERN)

    @model_validator(mode="after")
    def _shape_matches_regime(self) -> CommunityPhotoIn:
        sealed = self.nonce is not None and self.mac is not None
        bare = self.nonce is None and self.mac is None
        if self.position == PUBLIC_PHOTO_POSITION and not bare:
            raise ValueError("la prima foto e' pubblica: niente nonce ne' mac")
        if self.position != PUBLIC_PHOTO_POSITION and not sealed:
            raise ValueError("una foto riservata vuole nonce e mac")
        # Una pubblica con l'impronta di una chiave suggerirebbe una cifratura
        # che non c'e'.
        if self.position == PUBLIC_PHOTO_POSITION and self.key_id is not None:
            raise ValueError("la prima foto e' pubblica: niente chiave")
        return self


class CommunityPhotoOut(BaseModel):
    """Una foto come esce (ADR 0007).

    **La pubblica esce da `/community/cards`, le riservate solo dalla
    consegna** (D246): non e' un campo da filtrare, sono due letture diverse
    dello store — `public_photo` non puo' nemmeno vedere le altre righe.
    """

    position: int
    blob: str
    nonce: str | None = None
    mac: str | None = None

    #: La chiave della riservata **cifrata per chi legge** (D633), in base64:
    #: solo sulla consegna di un match o di una carta cambiata, e solo se chi
    #: possiede l'ha cifrata per lui. Sulla carta da sfogliare non c'e' mai.
    wrapped_key: str | None = None
    key_nonce: str | None = None
    key_mac: str | None = None


class WrappedPhotoKeyIn(BaseModel):
    """La chiave di una riservata cifrata per un destinatario (D633)."""

    position: int = Field(ge=2, le=6)
    key_id: str = Field(pattern=KEY_ID_PATTERN)
    #: AES-GCM della chiave a 32 byte, in base64: 44 caratteri.
    wrapped: str = Field(min_length=1, max_length=64)
    nonce: str = Field(min_length=1, max_length=32)
    mac: str = Field(min_length=1, max_length=32)


class PhotoKeysIn(BaseModel):
    """Le chiavi delle proprie riservate cifrate per **una** persona (D633).

    **Le due pubbliche viaggiano con le chiavi**: sono quelle con cui il
    telefono ha cifrato, e il server conserva solo se sono ancora quelle di oggi.
    """

    owner_public_key: str = Field(pattern=PUBLIC_KEY_PATTERN)
    reader_public_key: str = Field(pattern=PUBLIC_KEY_PATTERN)
    keys: list[WrappedPhotoKeyIn] = Field(default_factory=list, max_length=5)


#: Quante discipline una carta porta al massimo (D536): le quattro core e
#: lo spazio per le registrate. Un argine contro le righe a volonta', non un
#: elenco — il server non conosce le discipline.
MAX_COMMUNITY_SKILLS = 16

#: Quante medaglie al piu' in un profilo (D688): un argine, non il numero
#: delle medaglie — una in piu' in un'app nuova si salta, non rifiuta.
MAX_COMMUNITY_MEDALS = 64


class CommunitySkillIO(BaseModel):
    """Le capacita' di una disciplina, in entrata e in uscita (D58).

    **Lo stesso modello nei due versi**: quel che sale e' quel che scende, e due
    modelli separati sarebbero due elenchi da tenere allineati per un dato che
    il server non tocca — lo tiene e lo ridà.

    **Il server non valida i contenuti**, solo la forma: non sa cosa sia un
    grado, quali siano le scale, ne' quale casella valga per quale disciplina
    (su skialp `trad_grade` e' la difficolta' sciistica, D93). Gli elenchi li
    conosce il device dal seed, e ricopiarli qui sarebbe la seconda copia che
    R24 racconta come finisce.

    `None` **non e' zero**: una casella non dichiarata resta nulla.
    """

    #: `climbing|ice_mixed|skialp|mountaineering`. Il tetto e' di forma: il
    #: server non tiene l'elenco delle discipline, o sarebbe da riallineare a
    #: ogni disciplina nuova.
    sport: str = Field(min_length=1, max_length=40)

    comfort_grade: str | None = Field(default=None, max_length=40)
    limit_grade: str | None = Field(default=None, max_length=40)
    trad_grade: str | None = Field(default=None, max_length=40)
    km_comfort: int | None = Field(default=None, ge=0, le=1000)
    ascent_comfort_metres: int | None = Field(default=None, ge=0, le=30000)
    min_per_pitch_leader: int | None = Field(default=None, ge=0, le=1440)
    min_per_pitch_second: int | None = Field(default=None, ge=0, le=1440)
    min_per_abseil: int | None = Field(default=None, ge=0, le=1440)
    confidence: str | None = Field(default=None, max_length=40)
    start_year: int | None = Field(default=None, ge=1900, le=2100)


class CommunityProfileIn(BaseModel):
    """Il profilo che sale entrando in Community (D222, ADR 0005 §1).

    **Elenco chiuso, e qui e' la seconda copia**: `CommunityProfile` dice cosa
    lo schema tiene, questo dice cosa il server accetta. Un campo che il device
    mandasse in piu' non entra — Pydantic lo scarta — e per farlo salire si
    toccano due punti apposta invece che uno per inerzia.

    Non c'e' `user_tag`: e' quello di chi chiama, e lo mette il server (S1).
    Non ci sono foto (§5, R14), ne' inventario: salgono `equipment_levels`, che
    sono il **risultato** di D679 e non l'elenco che li produce (§2).
    """

    gender: str = Field(min_length=1, max_length=40)
    birth_year: int = Field(ge=1900, le=2100)
    city: str = Field(min_length=1, max_length=120)

    #: ≤500 caratteri (D44): e' il testo che si legge sulla carta.
    bio: str = Field(default="", max_length=500)

    #: Tassonomia D58, **come testo**: elenchi chiusi che il device conosce dal
    #: seed. Normalizzarli qui sarebbe una seconda copia da tenere allineata.
    wall_profiles: str = Field(default="", max_length=500)
    hold_types: str = Field(default="", max_length=500)
    rock_types: str = Field(default="", max_length=500)
    trad_capable: bool | None = None

    #: Un livello per disciplina (D679): `{id disciplina: livello}`. **Chiave
    #: e valore sono chiusi**: una chiave storta o un livello che non esiste
    #: non diventano un dato che la carta di un altro mostra.
    equipment_levels: dict[str, str] = Field(max_length=8)

    @field_validator("equipment_levels")
    @classmethod
    def levels_are_known(cls, value: dict[str, str]) -> dict[str, str]:
        for key, level in value.items():
            if not _DISCIPLINE_ID.match(key):
                raise ValueError("disciplina non valida")
            if level not in EQUIPMENT_LEVELS:
                raise ValueError("livello di equipaggiamento sconosciuto")
        return value

    #: La media delle uscite (D242), gia' calcolata dal device come
    #: `equipment_levels` e per la stessa ragione: qui non c'e' nessuna tabella
    #: di voti, e da un numero non si torna alle uscite che l'hanno prodotto.
    #:
    #: `None` **non e' zero stelle**: e' "sotto soglia" (D242). Il device manda
    #: `None` finche' non ha abbastanza uscite, e il server non applica la
    #: soglia per conto suo — non ha i voti con cui verificarla (R28).
    #:
    #: L'intervallo e' quello delle stelle: fuori di li' il numero non e' una
    #: media di stellate, e Pydantic lo rifiuta invece di scriverlo in colonna.
    rating: float | None = Field(default=None, ge=1, le=5)
    rating_count: int = Field(default=0, ge=0)

    #: Sale col profilo perche' deve (§3), ma **non esce da nessuna ricerca**.
    contact_channel: str = Field(default="", max_length=40)
    contact_value: str = Field(default="", max_length=200)

    #: Le capacita' dichiarate (D58), una voce per disciplina che dice qualcosa.
    #: **Il tetto e' un argine, non il numero delle discipline** (D536): era
    #: quattro come le core, e una disciplina registrata in piu' faceva
    #: rifiutare **l'intero profilo** a ogni giro. Senza tetto un client
    #: potrebbe scrivere righe a volonta' su una tabella che nessuno rilegge
    #: per intero.
    skills: list[CommunitySkillIO] = Field(
        default_factory=list,
        max_length=MAX_COMMUNITY_SKILLS,
    )

    #: Le foto (ADR 0007). Tetto **sei** come sul device (D43, `maxProfilePhotos`).
    photos: list[CommunityPhotoIn] = Field(default_factory=list, max_length=6)

    #: La pubblica P-256 del telefono (D633). Assente da un'app di prima: a chi
    #: non ce l'ha non si cifra niente, e le sue riservate non arrivano.
    public_key: str | None = Field(default=None, pattern=PUBLIC_KEY_PATTERN)

    #: Lo stile della carta (D643g). Assente da un'app di prima = Standard. La
    #: forma si controlla qui; l'elenco chiuso in `catalogs.card_style`.
    style: str | None = Field(default=None, pattern=catalogs.STYLE_ID.pattern)

    #: Le medaglie (D688), dichiarate dal telefono e **non verificabili**
    #: (R140). Il tetto e' un argine; le sconosciute si saltano in
    #: `known_medals` invece di rifiutare il profilo (D536).
    medals: list[str] = Field(default_factory=list, max_length=MAX_COMMUNITY_MEDALS)


#: Quante segnalazioni si possono mandare in una settimana (D408).
#:
#: **Il tetto vive sul server**, al contrario di quello dei like (D41, R27): li'
#: e' una convenzione dell'interfaccia e il server non la verifica, qui e' cio'
#: che impedisce a una persona sola di riempire la coda di un Moderator. Una
#: regola che vive nell'app non e' una regola — e questa protegge qualcun altro,
#: non chi la subisce.
REPORTS_PER_WEEK = 10

#: Il tetto dei like **nuovi** nelle ultime 24 ore (D41, D752), contato sul
#: server: da app e da web e' lo stesso conto.
LIKES_PER_DAY = 30

#: Il rifiuto per piano (D745b): l'app lo mostra col foglio Pro.
PRO_PLAN_REQUIRED = "pro_plan_required"

#: Like e blocco dal web (D752): `PUT` su un tag, e su nient'altro.
_WEB_COMMUNITY_TAGGED = re.compile(r"/community/(likes|blocks)/[^/]+")


class RouteNoteIn(BaseModel):
    """Un'annotazione su una via (D891): anonima, del giorno dell'uscita."""

    #: Nome della via e della parete, come per l'affollamento (D280).
    route: str = Field(min_length=1, max_length=200)
    wall: str = Field(default="", max_length=200)
    day: date
    #: Il tetto vero e' dopo la pulizia; qui solo il corpo grezzo.
    body: str = Field(min_length=1, max_length=NOTE_MAX_CHARS * 2)


class RouteNoteOut(BaseModel):
    id: str
    day: date
    body: str


#: Formati ammessi per le condivisioni temporanee via server (`POST /shares`).
_SHARED_ITEM_FORMATS: dict[str, str] = {
    "plan": "4monkeys-piano",
    "targets": "4monkeys-target",
    "routes": "4monkeys-itinerari",
}


class SharedItemIn(BaseModel):
    """Un piano, itinerario, equipaggiamento o Target caricati temporaneamente."""

    kind: Literal["plan", "targets", "routes", "equipment"]
    payload: dict[str, Any]
    expires_at: datetime | None = None


class SharedItemCreatedOut(BaseModel):
    code: str
    expires_at: datetime


class SharedItemOut(BaseModel):
    kind: Literal["plan", "targets", "routes", "equipment"]
    payload: dict[str, Any]
    expires_at: datetime


class ReportIn(BaseModel):
    """Una segnalazione (D408, chiude il terzo passo di R14)."""

    #: Chi si segnala. Il **tag**, come per il blocco: e' quel che la carta
    #: mostra, e il device non conosce gli `user_id` altrui.
    user_tag: str = Field(min_length=1, max_length=64)

    #: Cosa: `photo` o `bio`, **gli stessi che un Moderator sa togliere**
    #: (D407). Segnalare quel che non si puo' rimuovere sarebbe una coda senza
    #: uscita.
    what: Literal["photo", "bio"]

    #: Perche', da un **elenco chiuso**: un campo libero sarebbe un canale di
    #: messaggi verso un Moderator, e andrebbe moderato a sua volta.
    reason: Literal["inappropriate", "not_a_person", "impersonation", "spam", "other"]


class CommunityCardOut(BaseModel):
    """Una carta come la legge chi sfoglia (D40, ADR 0005 §3).

    **Il contatto non c'e', e non e' una dimenticanza**: e' D42. Non compare
    nemmeno come campo vuoto — un campo che esiste si riempie prima o poi.
    """

    user_tag: str
    gender: str
    birth_year: int
    city: str
    bio: str
    wall_profiles: str
    hold_types: str
    rock_types: str
    trad_capable: bool | None
    equipment_levels: dict[str, str]

    #: La media delle uscite (D242). `None` sotto soglia, e chi disegna la carta
    #: in quel caso non mostra niente — che e' diverso da «zero stelle».
    rating: float | None
    rating_count: int

    #: Le capacita' dichiarate (D58). Vuota **non e' "non ne ha"**: e' una carta
    #: che non le porta, e la tabella in quel caso non si disegna.
    skills: list[CommunitySkillIO] = Field(default_factory=list)

    #: La foto pubblica (ADR 0007), **solo a vetrina accesa**.
    #: `None` finche' non c'e' il Moderator che rimuove (R14): la carta mostra
    #: il segnaposto, che e' quel che gia' fa oggi.
    photo: CommunityPhotoOut | None = None

    #: Con lei chi mette like cifra le chiavi delle proprie riservate per
    #: questa persona (D633). Non dice niente di piu' della carta stessa.
    public_key: str | None = None

    #: Lo stile dell'autore (D643g), pubblicato adesso; `None` = Standard.
    style: str | None = None

    #: Le medaglie dichiarate (D688), sull'elenco chiuso. Non verificate (R140).
    medals: list[str] = Field(default_factory=list)


class CommunityCardRefreshOut(CommunityCardOut):
    """Una carta cambiata, **come la riceve chi l'ha nell'Album** (D578, D582).

    **Porta le foto, riservate comprese, con le chiavi**: la consegna del match
    e' una sola (D246) e le foto aggiunte dopo non avrebbero altra strada. Il
    legame e' lo stesso del match: chi manda l'avviso e' chi nomina il
    destinatario, e quel che esce e' una sua scelta. **Il contatto no**, qui
    come nello sfoglio (D42).
    """

    photos: list[CommunityPhotoOut] = Field(default_factory=list)


#: Un tag in un elenco: **lungo al massimo quanto in `ReportIn`** (Codex ciclo
#: 10, L3-10). Senza, 200 voci senza tetto pesavano fino a 10 MB.
TagItem = Annotated[str, Field(max_length=64)]


class CardRefreshIn(BaseModel):
    """A chi dire «la mia carta e' cambiata» (D578): i tag del proprio Album."""

    user_tags: list[TagItem] = Field(max_length=CARD_REFRESH_MAX_RECIPIENTS)


class ReceivedIn(BaseModel):
    """Cosa il telefono ha **scritto** di quel che gli e' stato consegnato (D693).

    Tre elenchi di tag: chi non c'e' non si conferma, e torna al giro dopo
    finche' `CONFIRM_WINDOW` non scade.
    """

    matches: list[TagItem] = Field(default_factory=list, max_length=CARD_REFRESH_MAX_RECIPIENTS)
    card_refreshes: list[TagItem] = Field(
        default_factory=list, max_length=CARD_REFRESH_MAX_RECIPIENTS
    )
    rematch_requests: list[TagItem] = Field(
        default_factory=list, max_length=CARD_REFRESH_MAX_RECIPIENTS
    )


class RematchRequestOut(BaseModel):
    """Chi chiede di rifare match (D583): **solo il tag**, mai la carta."""

    user_tag: str


class MatchOut(BaseModel):
    """Un match **consegnato**: la carta intera, contatto compreso (D246).

    E' `CommunityCardOut` **piu' il recapito**, e la differenza e' voluta. Sulle
    carte da sfogliare il contatto non c'e' nemmeno come campo (D42, R16): la
    consegna e' l'unico momento in cui esce, e ne esce **una volta sola** —
    subito dopo i due like si cancellano e non c'e' piu' niente a cui chiederlo.

    Da qui in poi la carta la tiene **il device**, nell'Album (D246): e' una
    copia del profilo di un altro che lui non puo' far cancellare, ed e'
    l'eccezione che D246 accetta sapendolo — senza, di una persona a cui hai
    messo like una settimana prima non ti resterebbe niente.
    """

    user_tag: str
    gender: str
    birth_year: int
    city: str
    bio: str
    wall_profiles: str
    hold_types: str
    rock_types: str
    trad_capable: bool | None
    equipment_levels: dict[str, str]
    rating: float | None
    rating_count: int

    #: **Qui si', a differenza della carta da sfogliare**: e' la consegna, e non
    #: ce ne sara' un'altra.
    contact_channel: str
    contact_value: str

    skills: list[CommunitySkillIO] = Field(default_factory=list)

    #: **Tutte le foto**, pubblica e riservate (ADR 0007, D246). E' l'unica
    #: consegna: dopo, i due like si cancellano e non c'e' piu' niente a cui
    #: chiederle. Le riservate restano **cifrate**, e la loro chiave arriva
    #: cifrata per chi legge (D633).
    photos: list[CommunityPhotoOut] = Field(default_factory=list)

    #: La pubblica di chi ha fatto match (D633): con lei e con la propria
    #: privata il telefono apre le chiavi cifrate delle sue riservate.
    public_key: str | None = None

    #: Lo stile dell'autore (D643g), come sulla carta: l'Album lo conserva.
    style: str | None = None

    #: Le medaglie dichiarate (D688), come sulla carta.
    medals: list[str] = Field(default_factory=list)


class LikeOut(BaseModel):
    """Cosa si sa dopo aver messo like (D40).

    **Un booleano solo**, e dice se e' nato un match. Non dice se l'altro
    esiste, se ti ha bloccato o se ha gia' messo like aspettando il tuo: quelle
    tre cose sono indistinguibili apposta (D80, D46), e l'ultima e' la
    meccanica di scarsita' che R13 vieta di esibire.
    """

    matched: bool


class ContactOut(BaseModel):
    """Il contatto di qualcuno, **solo su match** (§3, R16, D42)."""

    user_tag: str
    channel: str
    value: str


class DebugUserOut(BaseModel):
    user_id: str
    user_tag: str
    email: str
    created_at: datetime
    active_sessions: int


class DebugActivityOut(BaseModel):
    activity_id: str
    author_tag: str | None
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None
    return_deadline: datetime | None
    last_status: str | None
    member_count: int
    operation_count: int


class DebugOperationOut(BaseModel):
    activity_id: str
    seq: int
    kind: str
    actor_tag: str | None
    created_at: datetime
    payload_keys: list[str]


class DebugOverviewOut(BaseModel):
    generated_at: datetime
    users: list[DebugUserOut]
    activities: list[DebugActivityOut]
    recent_operations: list[DebugOperationOut]
    active_sessions: int


def create_app(
    *,
    settings: Settings | None = None,
    store: Store | None = None,
    verifier: GoogleVerifier | None = None,
    now: Clock | None = None,
    receipts: plans.ReceiptValidator | None = None,
) -> FastAPI:
    """Costruisce l'applicazione con le sue dipendenze.

    Iniettabili tutte e quattro: i test devono poter fissare l'ora, evitare la
    rete e usare un database in memoria. Un'applicazione che sa costruirsi solo
    in un modo si prova solo in un modo.
    """
    resolved = settings or settings_from_env()
    # **Il presidio dell'interruttore** (R14). `settings_from_env` gia' verifica,
    # ma un `Settings` costruito a mano entra da qui: la porta e' una sola, e una
    # vetrina di facce senza canale di rimozione non deve poter partire da
    # nessuna delle due.
    resolved.verify()
    clock: Clock = now or utc_now
    database = store if store is not None else Store(resolved.database_path)

    # **Il seme dei rifugi, una volta sola** (D403): l'ambiente popola la
    # tabella se e' vuota, e da li' in poi la fonte e' il database. A tabella
    # piena non fa niente — ma se qualcuno ha scritto `FOUR_MONKEYS_REFUGES`
    # credendo che serva ancora **lo deve sapere**: e' il guasto di D327, una
    # variabile che pare funzionare e non fa niente, e a dirlo e' il log
    # perche' e' l'unica riga davanti agli occhi di chi accende il server.
    # I tre semi hanno la stessa forma e la stessa avvertenza: **una variabile
    # che pare funzionare e non fa niente** e' il guasto di D327, e a dirlo e'
    # il log, l'unica riga davanti agli occhi di chi accende il server.
    for nome, quante, seme in (
        ("FOUR_MONKEYS_REFUGES", refuges.seed(database, clock()), refuges.seed_from_env()),
        ("FOUR_MONKEYS_CATALOGS", catalogs.seed(database, clock()), catalogs.seed_from_env()),
        (
            "FOUR_MONKEYS_DISCIPLINES",
            disciplines.seed(database, clock()),
            disciplines.seed_from_env(),
        ),
        (
            "FOUR_MONKEYS_DISCIPLINE_FIELDS",
            disciplines.seed_fields(database, clock()),
            disciplines.seed_fields_from_env(),
        ),
    ):
        if quante == 0 and seme:
            log.warning(
                "%s non viene piu' letta (D404): il dato sta nel database e si "
                "gestisce dalla console. La variabile e' stata il seme al primo avvio.",
                nome,
            )

    auth = Auth(
        database,
        google_client_id=resolved.google_client_id,
        magic_link_global_max=resolved.magic_link_global_max,
        login_code_key=resolved.login_code_key.encode() or None,
    )
    google = verifier or TokenInfoVerifier()

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        if store is None:
            database.close()

    app = FastAPI(
        title="4Monkeys API",
        summary="Canale di condivisione con scadenza, non archivio (ADR 0002).",
        lifespan=lifespan,
    )
    app.add_middleware(BodyLimit)

    # -- Chi puo' chiamare da un browser (D280) ----------------------------
    #
    # **Elenco positivo, e senza la variabile non passa nessuno.** Serve al web
    # dell'Utente, che gira su un'origine diversa da questa e senza il permesso
    # esplicito non ritira nemmeno la propria busta — trovato provando il giro
    # con un browser vero, non da un test.
    #
    # Il metodo e' **solo `GET`** e l'header **solo `Authorization`**: da web si
    # guarda (D270c), e allargarli darebbe a una pagina qualunque il permesso di
    # provare scritture che il gettone web comunque non autorizza (D273b). Due
    # difese invece di una, dove la seconda costa una riga.
    if resolved.web_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(resolved.web_origins),
            allow_methods=["GET"],
            allow_headers=["Authorization"],
            # Il gettone sta nell'header, non in un cookie: le credenziali non
            # servono, e concederle e' quel che rende `*` pericoloso altrove.
            allow_credentials=False,
        )

        # -- L'unica scrittura che un browser puo' chiedere (D317) ----------
        #
        # `POST /web-pairing` e' l'unica, e sta **qui e non nell'elenco di
        # sopra**: allargare il middleware a `POST` darebbe a una pagina
        # qualunque il permesso di provare scritture su **ogni** rotta, e la
        # sola difesa resterebbe l'autorizzazione (S1) invece di due.
        # Nominando la rotta, quel permesso vale dove serve e da nessun'altra
        # parte — e allargarlo domani obbliga a tornare su questa riga.
        #
        # Serve un middleware e non un `@app.options`: il `CORSMiddleware`
        # risponde da se' a ogni preflight e la rotta non verrebbe mai
        # raggiunta. Questo sta **piu' fuori** — registrato dopo, in Starlette
        # e' l'ultimo ad avvolgere — quindi vede la richiesta per primo.
        @app.middleware("http")
        async def pairing_preflight(request: Request, call_next):  # type: ignore[no-untyped-def]
            origin = request.headers.get("origin")
            asked = request.headers.get("access-control-request-method")
            path = request.url.path
            # **Anche le rotte del testimone** (D743), nominate come
            # `/web-pairing`: chiedere (`POST`) e restituire (`DELETE`) col
            # gettone del browser in `Authorization`.
            allowed = {
                "/web-pairing": ("POST",),
                "/web-baton": ("POST", "DELETE"),
                # Le scritture Community aperte al web (D752), nominate.
                "/community/reports": ("POST",),
            }
            methods = allowed.get(path, ())
            if _WEB_COMMUNITY_TAGGED.fullmatch(path):
                methods = ("PUT",)
            is_preflight = (
                request.method == "OPTIONS" and asked in methods and origin in resolved.web_origins
            )
            if not is_preflight:
                return await call_next(request)
            headers = "Content-Type" if path == "/web-pairing" else "Content-Type, Authorization"
            # `Content-Type` perche' il corpo e' JSON: senza, il browser non
            # manda nemmeno la richiesta vera. `Authorization` **non** c'e' —
            # questo endpoint non vuole credenziali e non ne nomina nessuna.
            return PlainTextResponse(
                "OK",
                headers={
                    "Access-Control-Allow-Origin": origin or "",
                    "Access-Control-Allow-Methods": ", ".join(methods),
                    "Access-Control-Allow-Headers": headers,
                    "Access-Control-Max-Age": "600",
                    "Vary": "Origin",
                },
            )

    # Senza questo il transito non si vede: `uvicorn` configura i propri logger
    # e non il nostro, che eredita il root e si ferma a WARNING. I rifiuti si
    # vedrebbero comunque — sono WARNING apposta — ma il giro completo di una
    # richiesta e' precisamente quel che serve a capire se e' partita.
    if resolved.dev_mode:
        log.setLevel(logging.INFO)
        if not log.handlers and not logging.getLogger().handlers:
            logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

    #: Raggiungibile dai test e da un eventuale comando di manutenzione: "spazza
    #: adesso" si deve poter chiedere senza aspettare il quarto d'ora. Sta in
    #: `app.state` e il middleware lo rilegge da li' a ogni giro, invece di
    #: chiudercisi sopra: cosi' sostituirlo funziona davvero, ed e' l'unico modo
    #: di provare che un colpo di scopa rotto non porti giu' la richiesta.
    app.state.sweeper = Sweeper(database)

    @app.middleware("http")
    async def sweep_now_and_then(request: Request, call_next):
        """Il colpo di scopa (D202, ADR 0002).

        **Un middleware e non una riga in ogni endpoint**, per la stessa
        ragione per cui l'autorizzazione sta in `Store.append`: una via
        d'ingresso nuova non deve poter dimenticare la pulizia per distrazione.

        **Prima della richiesta e non dopo**: cosi' quel che e' scaduto non
        viene servito un'ultima volta. Un canale consegnato a tutti che
        risponde ancora una volta prima di sparire e' un canale che dimentica
        un attimo troppo tardi.

        Un fallimento qui **non fa fallire la richiesta**: la pulizia e'
        manutenzione, e negare a qualcuno il proprio piano perche' una `DELETE`
        e' andata storta sarebbe il peggior baratto possibile. Non e' un
        `catch` silenzioso — finisce nel log, che e' lo stato esplicito di §9.3
        per una cosa che nessun utente puo' correggere.
        """
        try:
            app.state.sweeper.maybe_sweep(clock())
        except Exception:
            log.exception("la pulizia periodica e' fallita")

        return await call_next(request)

    @app.middleware("http")
    async def trace_in_dev(request: Request, call_next):
        """Cosa passa sul filo, **solo in sviluppo** (D253).

        Due telefoni e un server acceso: quando qualcosa non arriva, la domanda
        e' sempre la stessa — la richiesta e' partita? con che tag? e il server
        cos'ha risposto? Senza questo, un `member_joined` rifiutato e un
        `member_joined` mai spedito si assomigliano troppo.

        **Dietro `dev_mode`**, come `/debug/overview`: un log che nomina chi
        chiede cosa e' un registro di chi va dove, cioe' esattamente quel che
        `crowding_plans` evita non avendo la colonna dell'autore. Qui il
        criterio non e' il loopback — i telefoni arrivano dalla Wi-Fi, ed e'
        proprio il loro giro che si vuole guardare — ma resta un server che
        gira sul portatile di chi lo scrive.

        Il tag e non l'`Authorization`: identifica la riga senza scrivere un
        gettone nel log (S8), che sarebbe regalarlo a chiunque legga.
        """
        if not resolved.dev_mode:
            return await call_next(request)

        response = await call_next(request)
        log.info(
            "%s %s -> %s  %s",
            request.method,
            request.url.path,
            response.status_code,
            _who(request.headers.get("authorization")),
        )
        return response

    def _who(authorization: str | None) -> str:
        """Chi sta chiedendo, per il log e per nient'altro.

        Non solleva: un gettone scaduto o storto e' esattamente il caso che si
        vuole **vedere** nel log, non uno che fa fallire la richiesta dentro un
        middleware di diagnostica.
        """
        if authorization is None or not authorization.startswith("Bearer "):
            return "anonimo"
        try:
            return f"@{auth.user_for(authorization.removeprefix('Bearer '), clock()).user_tag}"
        except AuthError:
            return "gettone rifiutato"

    def require_user_role(email: str) -> None:
        """403 `role_not_enabled` se [email] non ha il ruolo Utente (spec ruoli)."""
        if not has_user_role(email, database):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="role_not_enabled")

    def current_user(
        request: Request,
        authorization: Annotated[str | None, Header()] = None,
    ) -> User:
        """Chi sta facendo questa richiesta.

        Verificato a **ogni** richiesta (S1). Nessun endpoint si fida di un
        identificatore mandato dal client: l'unica cosa che il client manda e'
        un gettone, e chi sia lo dice il server.
        """
        if authorization is None or not authorization.startswith("Bearer "):
            raise _unauthorised()
        try:
            user = auth.user_for(authorization.removeprefix("Bearer "), clock())
        except AuthError as error:
            raise _unauthorised() from error
        # **Il ruolo Utente si controlla qui e non nelle rotte** (spec ruoli):
        # una rotta nuova nasce chiusa a chi non e' Utente, e aprirla e'
        # scriverla in `ANY_ROLE_ROUTES`.
        route = request.scope.get("route")
        key = (request.method, getattr(route, "path", ""))
        if key not in ANY_ROLE_ROUTES:
            require_user_role(user.email)
        return user

    # `Depends` come valore di default e non un alias `Annotated` locale: con le
    # annotazioni posticipate FastAPI risolve i nomi contro i globali del modulo,
    # e un alias definito qui dentro non lo trova. Il guaio e' che non protesta —
    # declassa il parametro a query e risponde 422 a chiunque, gettone o no.
    authenticated = Depends(current_user)

    def account_or_browser_caller(
        authorization: Annotated[str | None, Header()] = None,
    ) -> User:
        """Chi chiama le rotte che il web di Rifugio e Azienda usa (D415, D859, D865).

        **Il gettone d'account o quello del browser**, ricevuto al ritiro della
        busta (D743): e' una capacita' ristretta — vale **solo** sulle rotte che
        la dichiarano (richieste al rifugio, `/company/showcase`), **solo finche'
        la sessione vive**, e per l'utente di quella sessione. Che sia davvero un
        rifugio o un'azienda lo dice la rotta, come col gettone d'account.
        """
        if authorization is None or not authorization.startswith("Bearer "):
            raise _unauthorised()
        token = authorization.removeprefix("Bearer ")
        if not token:
            raise _unauthorised()
        try:
            return auth.user_for(token, clock())
        except AuthError:
            found = database.web_session_user(browser_token=_token_print(token), now=clock())
            if found is None:
                raise _unauthorised() from None
            return found

    account_or_browser = Depends(account_or_browser_caller)

    # Un'azienda pubblica dall'app e dal web (D832, D865): rotte in `company_showcase.py`.
    company_showcase.register(
        app, database=database, settings=resolved, clock=clock, authenticated=account_or_browser
    )

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/upgrade", response_model=UpgradeOut)
    def upgrade(body: UpgradeIn) -> UpgradeOut:
        """Cosa e' invecchiato, fra le cose che questo device ha (D279).

        **Senza gettone, ed e' il secondo e ultimo endpoint cosi' dopo
        `/health`.** Non e' una dimenticanza di S1: legare l'elenco delle zone
        scaricate a un account darebbe il registro di chi va dove che D215 e
        D237 esistono per evitare — le montagne che uno ha in tasca dicono dove
        va. E' anche la sola richiesta che serve **prima** di poter accedere:
        chi non entra perche' l'app e' vecchia deve poterlo sapere.

        **Niente resta**: nessuna tabella, nessuna riga di log col contenuto.
        La domanda si confronta con il listino e si dimentica.
        """
        # Il listino della console vale quanto l'ambiente (D647): una voce
        # ripubblicata accende l'avviso senza riavviare niente.
        found = upgrades.outdated(
            [item.model_dump() for item in body.installed],
            listed=catalogs.published(database),
        )
        return UpgradeOut(
            upgrades=[
                UpgradeOutItem(
                    subject=each.subject,
                    version=each.version,
                    zone=each.zone,
                    detail=each.detail,
                    bytes=each.bytes_,
                )
                for each in found
            ]
        )

    @app.get("/catalogs", response_model=CatalogIndexOut)
    def catalog_index(zone: str | None = None) -> CatalogIndexOut:
        """Quali pacchetti esistono, dove stanno e con che impronta (D272).

        **Senza gettone: un catalogo pubblico e' pubblico.** Non e' una
        dimenticanza di S1 — va detto qui perche' ogni altro endpoint lo
        pretende. Chiedere chi sta guardando quali zone darebbe il registro di
        chi va dove che D215 e D237 esistono per evitare, e la domanda serve
        anche **prima** di entrare: si sceglie cosa scaricare senza account.

        **L'indice, non i byte**: qui ci sono gli URL, e i pacchetti stanno su
        object storage — un `.pmtiles` di una regione non passa da qui (D272a).

        **Niente resta**: nessuna tabella, nessuna riga che dica chi ha chiesto
        cosa. Si legge il listino e si risponde.
        """
        found = catalogs.for_zone(zone, database) if zone else catalogs.published(database)
        return CatalogIndexOut(
            packages=[
                CatalogPackageOut(
                    zone=each.zone,
                    kind=each.kind,
                    version=each.version,
                    url=each.url,
                    sha256=each.sha256,
                    detail=each.detail,
                    bytes=each.bytes_,
                )
                for each in found
            ],
            # **L'annuncio delle discipline viaggia con l'indice** (D346), e
            # **non lo filtra la zona**: una disciplina non sta in un posto —
            # `?zone=` sceglie quali pacchetti scaricare, non quali discipline
            # esistono, e restringerle darebbe registri diversi a due device
            # che guardano zone diverse.
            disciplines=[
                DisciplineOut(
                    id=each.id,
                    name=each.name,
                    colour=each.colour,
                    materialIcon=each.icon,
                    enabled=each.enabled,
                    order=each.position,
                )
                for each in disciplines.published(database)
            ],
        )

    @app.get("/showcase", response_model=ShowcaseIndexOut)
    def showcase_index() -> ShowcaseIndexOut:
        """Cosa le vetrine espongono (D441, attua D412).

        **Senza gettone, come `/disciplines` e `/catalogs`**: quel che una
        vetrina espone e' pubblico, uguale per tutti e riferito a nessuno.
        **Chiedere chi sta guardando direbbe cosa interessa a chi** — il
        registro che D215 e D237 esistono per evitare, e in una vetrina che
        monetizza sarebbe il dato che vale di piu' (D412).

        **Esce solo cio' che e' acceso** (D441b): il device si aggiorna per
        differenza (D404), e quel che non e' nell'indice si spegne da se'.
        L'indice e' **l'elenco intero**, non un'aggiunta — mandare anche le
        righe spente vorrebbe dire farle disegnare a chi le riceve.

        **Niente resta**: nessuna riga che dica chi ha chiesto cosa.
        """
        # Un nome per azienda, non una lettura per voce: la rotta e' pubblica.
        names = {tag: database.company_name(tag) for tag in database.company_registry()}
        return ShowcaseIndexOut(
            categories=[
                ShowcaseCategoryOut(
                    id=str(row["id"]),
                    kind=str(row["kind"]),
                    label=str(row["label"]),
                    logo=row["logo"] if row["logo"] else None,
                    order=int(row["position"] or 0),
                    companyTag=row["company_tag"],
                )
                for row in database.showcase_categories(only_enabled=True)
            ],
            items=[
                ShowcaseItemOut(
                    id=str(row["id"]),
                    kind=str(row["kind"]),
                    categoryId=str(row["category_id"]),
                    title=str(row["title"]),
                    link=str(row["link"]),
                    subtitle=row["subtitle"],
                    description=row["description"],
                    image=row["image"],
                    imageSha256=row["image_sha256"],
                    author=row["author"],
                    year=row["year"],
                    publishedAt=row["published_on"],
                    price=row["price"],
                    seats=row["seats"],
                    takenSeats=row["taken_seats"],
                    startsAt=row["starts_at"],
                    endsAt=row["ends_at"],
                    places=list(row["places"]),
                    order=int(row["position"] or 0),
                    companyTag=row["company_tag"],
                    company=names.get(str(row["company_tag"])) if row["company_tag"] else None,
                )
                for row in database.showcase_items(only_enabled=True)
            ],
            off=sorted(
                kind for kind, row in database.screen_switches().items() if not row["enabled"]
            ),
        )

    @app.get("/showcase/images/{name}")
    def showcase_image(name: str) -> FileResponse:
        """I byte di un'immagine della Vetrina (D455b).

        **Senza gettone, come l'indice che la nomina** (D441a): un'immagine di
        una vetrina e' pubblica quanto la voce che la mostra, e chiedere chi la
        guarda direbbe cosa interessa a chi.

        **I byte vengono da noi e non dal sito di chi pubblica** (D443b): un
        URL verso un terzo porterebbe l'IP di chi guarda a quell'host, e il
        vincolo di D412 non e' che il nostro server non conti chi guarda, e'
        che **nessuno** lo faccia. Vale anche V3: nessun host esterno a
        runtime.

        **Il nome si valida prima di toccare il disco**: arriva dalla richiesta
        e finisce in un `join`, e senza questo controllo la rotta servirebbe
        qualunque file il processo sappia leggere.

        **404 uguale per il nome storto e per il file che non c'e'.** Non e'
        pigrizia: rispondere 400 a un nome malformato direbbe a chi sonda
        *dove* si e' fermato il controllo, e la differenza fra le due risposte
        e' gia' una mappa. Chi ha un indice buono chiede nomi buoni.
        """
        if not resolved.showcase_images_path:
            # Nessuna cartella dichiarata: **non si serve niente**, invece di
            # cercare in un percorso di ripiego che nessuno ha scelto.
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND)

        try:
            safe = check_image_name(name)
        except BadImageName:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND) from None

        path = Path(resolved.showcase_images_path) / safe
        if not path.is_file():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND)

        # **Si ricontrolla dopo aver risolto il percorso**: `check_image_name`
        # esclude gia' i separatori, ma un collegamento simbolico dentro la
        # cartella punterebbe fuori senza che nessun nome lo dica.
        root = Path(resolved.showcase_images_path).resolve()
        if not path.resolve().is_relative_to(root):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND)

        return FileResponse(path)

    @app.get("/limits", response_model=LimitsOut)
    def limits() -> LimitsOut:
        """I tetti di dimensione che l'app applica a import e mappe (D703 (14)).

        **Senza gettone, come `/disciplines`**: uguali per tutti, riferiti a
        nessuno. La console li scrive; senza riga vale il seme.
        """

        def read(key: str, seed: int) -> int:
            written = database.platform_parameter(key)
            return seed if written is None else written

        return LimitsOut(
            import_file_max_mb=read(
                parameters.IMPORT_FILE_MAX_MB, parameters.IMPORT_FILE_MAX_MB_SEED
            ),
            map_zone_max_mb=read(parameters.MAP_ZONE_MAX_MB, parameters.MAP_ZONE_MAX_MB_SEED),
            pro_plan_enforced=read(parameters.PRO_PLAN_ENFORCED, parameters.PRO_PLAN_ENFORCED_SEED),
        )

    # --- il piano dell'account (D745b, D869) ------------------------------
    receipt_validator: plans.ReceiptValidator = receipts or plans.UnavailableReceiptValidator()

    def plan_enforced() -> bool:
        """Se i limiti del Base valgono (D869): senza riga, il seme (spento)."""
        written = database.platform_parameter(parameters.PRO_PLAN_ENFORCED)
        value = parameters.PRO_PLAN_ENFORCED_SEED if written is None else written
        return value == 1

    def is_base(caller: User) -> bool:
        return plans.is_base(
            database.account_plan(caller.user_id), enforced=plan_enforced(), now=clock()
        )

    def require_pro(caller: User) -> None:
        """Rifiuta a chi e' Base, coi limiti accesi (D745b). Il dettaglio e'
        quel che l'app traduce nel foglio Pro."""
        if is_base(caller):
            raise HTTPException(status.HTTP_403_FORBIDDEN, PRO_PLAN_REQUIRED)

    def require_crowding(caller: User) -> None:
        """Affollamento: Pro (D745b), ma **il rifugio sempre** (D877).

        Le rotte stanno in `ANY_ROLE_ROUTES`: chi non e' rifugio deve essere
        Utente, come per ogni altra rotta, e poi Pro."""
        if _kind_of(caller.email, resolved, database) == "refuge":
            return
        require_user_role(caller.email)
        require_pro(caller)

    def require_web(caller: User) -> None:
        """Sessione web: Pro (D745b), ma **rifugio e azienda sempre** (D881):
        il loro web (D859, D863, D865) non e' una funzione del piano."""
        if _kind_of(caller.email, resolved, database) in ("refuge", "company"):
            return
        require_pro(caller)

    @app.get("/me/plan", response_model=PlanOut)
    def my_plan(caller: User = authenticated) -> PlanOut:
        """L'ultimo verdetto sul piano di chi chiama (D745b). Lo legge il
        `SyncEngine` e lo tiene per l'offline."""
        found = database.account_plan(caller.user_id)
        return PlanOut(
            plan=found.plan.value, expires_at=found.expires_at, verified_at=found.verified_at
        )

    @app.post("/me/plan/receipt", response_model=PlanOut)
    def verify_receipt(body: ReceiptIn, caller: User = authenticated) -> PlanOut:
        """Verifica una ricevuta e scrive il piano (D745b, S1).

        **Il piano lo dice lo store, non il client**: il corpo porta solo la
        ricevuta. Senza store collegato (⚠️ il seme) 503 `store_unavailable`;
        una ricevuta che non vale 422 `receipt_rejected`, e il piano non
        cambia.
        """
        if body.product_id != plans.PRO_ANNUAL_PRODUCT_ID:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "receipt_rejected")
        try:
            verified = receipt_validator.verify(
                store=body.store, product_id=body.product_id, receipt=body.receipt
            )
        except plans.StoreUnavailable:
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "store_unavailable") from None
        except plans.ReceiptRejected:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "receipt_rejected") from None
        now_ = clock()
        try:
            database.save_account_plan(
                caller.user_id,
                plan=verified.plan,
                expires_at=verified.expires_at,
                store=body.store,
                now=now_,
                transaction_id=verified.transaction_id,
            )
        except ReceiptClaimed:
            # Un acquisto, un account (D898, Codex c16-M4).
            raise HTTPException(status.HTTP_409_CONFLICT, "receipt_in_use") from None
        return PlanOut(plan=verified.plan.value, expires_at=verified.expires_at, verified_at=now_)

    @app.get("/disciplines", response_model=DisciplineIndexOut)
    def discipline_index() -> DisciplineIndexOut:
        """Quali discipline sono registrate (D341).

        **Le quattro core non ci sono**: stanno nell'asset dell'app con
        `core: true` e nel codice come `Sport` (D336). Qui ci sono solo quelle
        che un Admin ha registrato, e un'app che non le conosce continua a
        funzionare con le quattro — e' quel che fa oggi.

        **Senza gettone, per la stessa ragione di `/catalogs`**: quali
        discipline esistono e' un dato pubblico, uguale per tutti e riferito a
        nessuno. Chiedere chi sta guardando direbbe chi pratica cosa, che e' il
        registro che D215 e D237 esistono per evitare.

        **Il server non interpreta niente** (D300): trasporta un id, un nome,
        un colore e il nome di un glifo. Quali campi abbia quella disciplina lo
        decide il device, che ha il catalogo (D334).

        **Niente resta**: nessuna riga che dica chi ha chiesto cosa.
        """
        return DisciplineIndexOut(
            disciplines=[
                DisciplineOut(
                    id=each.id,
                    name=each.name,
                    colour=each.colour,
                    materialIcon=each.icon,
                    enabled=each.enabled,
                    order=each.position,
                )
                for each in disciplines.published(database)
            ]
        )

    @app.get("/disciplines/{discipline_id}", response_model=DisciplineFieldsOut)
    def discipline_fields(discipline_id: str) -> DisciplineFieldsOut:
        """I campi di una disciplina: **il pacchetto che si installa** (D346).

        **Separato dall'indice apposta.** L'annuncio — nome, colore, glifo —
        viaggia con `/catalogs` verso ogni device, perche' serve a proporre il
        pacchetto; i campi scendono solo verso chi la installa, o si
        manderebbero a tutti i campi di discipline che nessuno installera'.

        **Senza gettone**, come l'indice: quali campi abbia una disciplina e'
        pubblico e riferito a nessuno. Chiedere chi sta installando cosa
        direbbe chi pratica cosa (D215, D237).

        **404 e non un pacchetto vuoto** quando la disciplina non dichiara
        campi: un pacchetto vuoto si installerebbe, e il device si ritroverebbe
        una disciplina fra le Capacita' con un pannello senza caselle — che e'
        precisamente il guasto che D346 chiude.

        **Niente resta**: nessuna riga che dica chi ha chiesto cosa.
        """
        found = disciplines.fields_of(discipline_id, database)
        if found is None:
            raise HTTPException(status_code=404, detail="unknown discipline")
        payload = found.as_json()
        return DisciplineFieldsOut(
            id=payload["id"],
            routeFields=payload["routeFields"],
            activityFields=payload["activityFields"],
            skillFields=payload["skillFields"],
            estimate=payload["estimate"],
        )

    @app.get("/debug/overview", response_model=DebugOverviewOut, include_in_schema=False)
    def debug_overview(request: Request) -> DebugOverviewOut:
        """Fotografia diagnostica, strettamente locale e solo in sviluppo.

        Il server di sviluppo ascolta anche la Wi-Fi per i telefoni. Per questo
        `DEV_MODE` da solo non basta: una richiesta arrivata da un altro
        dispositivo e' rifiutata anche se conosce il percorso.
        """
        if not resolved.dev_mode or not _is_loopback(request):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="not found")
        return _debug_out(database.debug_overview(clock()))

    # --- accesso ----------------------------------------------------------

    @app.post("/auth/google", response_model=SessionOut)
    def sign_in_with_google(body: GoogleSignIn) -> SessionOut:
        try:
            identity = google.verify(body.id_token)
            user = auth.accept_google(identity, clock())
        except AuthError as error:
            raise _unauthorised() from error
        return _session(auth, user, clock(), resolved, database)

    @app.post("/auth/magic-link", status_code=status.HTTP_202_ACCEPTED)
    def request_magic_link(
        body: MagicLinkRequest, request: Request, background: BackgroundTasks
    ) -> dict[str, str]:
        """Chiede un link d'accesso.

        Risponde **sempre allo stesso modo**, che l'indirizzo sia noto o no:
        altrimenti questo endpoint diventa il modo di sapere chi e' iscritto.
        Per lo stesso motivo il conteggio del tetto vale per qualunque
        indirizzo, non solo per quelli esistenti — un 429 non dice niente su
        chi c'e' e chi non c'e'.
        """
        format = auth.code_format()
        try:
            token = auth.request_magic_link(body.email, clock(), format=format)
        except LoginLocked as error:
            raise _login_locked() from error
        except TooManyRequests as error:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="troppe richieste per questo indirizzo",
            ) from error

        alphabet, length = parameters.CODE_FORMATS[format]
        # **Dopo la risposta, non prima** (D639): l'SMTP dura secondi, e una
        # risposta che li aspetta dice dal cronometro quel che il testo tace.
        background.add_task(
            _deliver,
            resolved,
            body.email,
            token,
            request,
            lead=(
                "Incolla questo codice nell'app"
                if alphabet is None
                else "Scrivi questo codice nell'app"
            ),
        )
        # Il formato e' lo stesso per ogni indirizzo: dirlo non dice chi c'e'
        # (punto (c) di auth.py), e il telefono sa che tastiera aprire (D687).
        return {
            "status": "accepted",
            "code_kind": _CODE_KINDS[alphabet],
            "code_length": str(length),
        }

    @app.post("/auth/magic-link/redeem", response_model=SessionOut)
    def redeem_magic_link(body: MagicLinkRedeem) -> SessionOut:
        try:
            user = auth.redeem_magic_link(body.email, body.code, clock())
        except LoginLocked as error:
            raise _login_locked() from error
        except TooManyRequests as error:
            # Troppi errori di tutti (D687): lo stesso 429 per chiunque, che
            # non dice niente dell'indirizzo.
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="troppi tentativi, riprova fra qualche minuto",
            ) from error
        except AuthError as error:
            raise _unauthorised() from error
        return _session(auth, user, clock(), resolved, database)

    @app.post("/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
    def logout(authorization: Annotated[str | None, Header()] = None) -> None:
        # Nessun `current_user`: chiudere una sessione gia' scaduta deve
        # riuscire in silenzio, non rispondere 401. L'esito e' lo stesso.
        if authorization and authorization.startswith("Bearer "):
            auth.close_session(authorization.removeprefix("Bearer "))

    @app.get("/me", response_model=MeOut)
    def me(caller: User = authenticated) -> MeOut:
        return MeOut(
            user_id=caller.user_id,
            user_tag=caller.user_tag,
            email=caller.email,
            account_kind=_kind_of(caller.email, resolved, database),
            tag_confirmed=_tag_confirmed(caller, database),
            roles=_roles_out(caller, resolved, database),
        )

    @app.delete("/me", status_code=status.HTTP_204_NO_CONTENT)
    def delete_me(body: AccountDeletion, caller: User = authenticated) -> Response:
        """Cancella il proprio account: **non resta niente, e non torna** (L6).

        E' l'obbligo dell'art. 17 e l'ultima riga aperta di L6. Fino a qui il
        prodotto prometteva nell'informativa un diritto che non sapeva
        esercitare.

        **Solo per se stessi, e non e' una limitazione da aggirare**: `caller`
        viene dal gettone e non dal corpo, quindi non esiste un modo di
        chiedere la cancellazione di qualcun altro — nemmeno sbagliando a
        scrivere. Il tag nel corpo **non dice chi cancellare**: conferma che chi
        chiede sa cosa sta chiedendo.

        **409 se il tag non e' il proprio**, e non 403: non e' un permesso che
        manca — il permesso c'e' — e' una conferma che non combacia. Chi la
        riceve deve poter distinguere «non sei autorizzato» da «hai scritto il
        tag sbagliato», o riproverebbe la cosa sbagliata.

        **204 e non 200 con un riepilogo di cosa e' stato cancellato**: quel
        riepilogo sarebbe l'ultima cosa che il server dice di una persona che ha
        chiesto di sparire, e non c'e' nessuno a cui serva.
        """
        wanted = tag_key(body.user_tag)
        if wanted != caller.user_tag.lower():
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="confirmation_mismatch",
            )
        database.forget_user(caller.user_id, now=clock())
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    # -- La sessione web: posare, ritirare, stracciare (D270, ADR 0002) ----
    #
    # **Il server e' un corriere, non un lettore.** Tiene una busta cifrata con
    # una chiave che non ha, la consegna a chi si autentica come il proprietario,
    # e la straccia dopo un'ora. Non c'e' nessun endpoint che guardi dentro,
    # nessuno che cerchi, nessuno che filtri: non potrebbe, e non deve poter
    # diventare capace di farlo.

    @app.post("/web-pairing", response_model=WebPairingOpened, status_code=status.HTTP_201_CREATED)
    def open_web_pairing(body: WebPairingIn) -> WebPairingOpened:
        """Il browser chiede un appaiamento e riceve l'id da mettere nel QR (D315a).

        **L'unico endpoint di questo giro che non vuole credenziali**, e non e'
        un buco in S1: non agisce su nessun account e non ne nomina nessuno.
        Crea una riga che contiene una chiave **pubblica** e un id, e che finche'
        un telefono autenticato non la compie non apre e non tocca niente.

        **L'id lo fa il server, non il browser**: se lo scegliesse chi chiama,
        due tab potrebbero chiedere lo stesso e il secondo si troverebbe la
        busta del primo. `new_token` da' entropia da gettone a un id che segreto
        non e' — costa nulla, e toglie di mezzo la collisione.
        """
        pairing_id = new_token()
        try:
            expires_at = database.open_web_pairing(
                pairing_id=pairing_id,
                browser_pub=body.browser_pub,
                browser_mac=body.browser_mac,
                now=clock(),
            )
        except PairingsFull as error:
            # D699: il primo posto si libera al piu' tardi fra un TTL.
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="troppi appaiamenti aperti, riprova fra qualche minuto",
                headers={"Retry-After": str(int(WEB_PAIRING_TTL.total_seconds()))},
            ) from error
        return WebPairingOpened(pairing_id=pairing_id, expires_at=expires_at.isoformat())

    @app.get("/web-pairing/{pairing_id}", response_model=WebPairingIn)
    def read_web_pairing(pairing_id: str) -> WebPairingIn:
        """La pubblica del browser, che il telefono legge dopo aver inquadrato.

        **Il QR porta l'id, non la chiave**: un QR che contenesse anche la
        pubblica sarebbe piu' fitto di quel che una fotocamera legge comodamente, e
        soprattutto renderebbe il QR l'unica copia di un dato che il server ha
        gia'. Il telefono inquadra un id corto e chiede qui il resto.

        **404 anche per un id sbagliato**: «non c'e' nessun appaiamento» e «il
        tuo id e' storto» sono la stessa cosa per chi tira a indovinare, e
        distinguerle direbbe a chi prova che ha trovato qualcosa.
        """
        found = database.web_pairing(pairing_id=pairing_id, now=clock())
        # Una riga di prima di D533a non ha sigillo: il telefono la
        # rifiuterebbe, quindi per lui non c'e'. Si rifa' il QR.
        if found is None or not found[1]:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="nessun appaiamento",
            )
        browser_pub, browser_mac = found
        return WebPairingIn(browser_pub=browser_pub, browser_mac=browser_mac)

    @app.put("/me/web-pairing/{pairing_id}/device", status_code=status.HTTP_204_NO_CONTENT)
    def announce_web_device(
        pairing_id: str, body: WebDeviceIn, caller: User = authenticated
    ) -> None:
        """Il telefono annuncia la sua pubblica **prima** della busta (D676, R127).

        Con le due pubbliche browser e telefono ricavano lo stesso numero di due
        cifre; il telefono lo fa scegliere fra tre, e solo allora raccoglie e
        cifra. **Il numero non esiste prima di questo passo**: chi inoltra un QR
        dovrebbe passarlo in tempo reale.

        **Vale il primo** (409 dopo): un secondo annuncio farebbe mostrare al
        browser il numero di un altro telefono.
        """
        outcome = database.announce_web_device(
            pairing_id=pairing_id,
            user_id=caller.user_id,
            device_pub=body.device_pub,
            device_mac=body.device_mac,
            now=clock(),
        )
        if outcome == "missing":
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="nessun appaiamento",
            )
        if outcome == "taken":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="appaiamento gia' di un altro telefono",
            )

    @app.get("/web-pairing/{pairing_id}/device", response_model=WebDeviceIn)
    def read_web_device(pairing_id: str) -> WebDeviceIn:
        """La pubblica del telefono, che il browser legge per mostrare il numero.

        Senza credenziali come il ritiro: il browser non ne ha (D24). **404 anche
        prima dell'annuncio**: chi aspetta riprova, come per la busta.
        """
        found = database.web_pairing_device(pairing_id=pairing_id, now=clock())
        if found is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="nessun telefono",
            )
        device_pub, device_mac, _ = found
        return WebDeviceIn(device_pub=device_pub, device_mac=device_mac)

    @app.put("/me/web-session", response_model=WebSnapshotPosted)
    def put_web_session(body: WebSnapshotIn, caller: User = authenticated) -> WebSnapshotPosted:
        """Il device posa la busta per l'appaiamento che ha inquadrato (D315).

        **Solo per se stessi**: `caller` viene dal gettone, non dal corpo della
        richiesta. Un `user_id` nel body sarebbe un modo per posare una busta a
        nome di qualcun altro, e nessun controllo lato client lo impedirebbe (S1).

        **L'appaiamento deve esistere e essere vivo.** Posare una busta su un id
        inventato la renderebbe irraggiungibile — nessun browser la aspetta — e
        farebbe credere al telefono che il giro sia riuscito.
        """
        # Il web e' Pro (D745b), non per rifugio e azienda (D881): prima di
        # guardare l'appaiamento.
        require_web(caller)
        if database.web_pairing(pairing_id=body.pairing_id, now=clock()) is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="nessun appaiamento",
            )
        # **La busta e' del telefono che ha annunciato** (D676): un'altra
        # pubblica, o un altro account, non e' quella di cui il browser ha
        # mostrato il numero. Senza annuncio passa: un'app di prima (limite
        # scritto in D676).
        announced = database.web_pairing_device(pairing_id=body.pairing_id, now=clock())
        if announced is not None and (
            announced[0] != body.device_pub or announced[2] != caller.user_id
        ):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="appaiamento gia' di un altro telefono",
            )

        try:
            blob = b64decode(body.blob, validate=True)
            nonce = b64decode(body.nonce, validate=True)
            mac = b64decode(body.mac, validate=True)
        except (BinasciiError, ValueError) as bad:
            # Non e' base64: si dice, invece di posare byte che nessuno aprira'.
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="snapshot non decodificabile",
            ) from bad

        expires_at = database.put_web_snapshot(
            user_id=caller.user_id,
            blob=blob,
            nonce=nonce,
            mac=mac,
            pairing_id=body.pairing_id,
            device_pub=body.device_pub,
            device_mac=body.device_mac,
            now=clock(),
        )
        # **L'attesa finisce qui, non al ritiro**: da adesso la riga che conta e'
        # la busta, e una pubblica del browser lasciata li' non serve a nessuno.
        database.close_web_pairing(pairing_id=body.pairing_id)
        return WebSnapshotPosted(expires_at=expires_at.isoformat())

    @app.get("/web-session/{pairing_id}", response_model=WebSnapshotOut)
    def claim_web_session(pairing_id: str) -> WebSnapshotOut:
        """Il browser ritira la busta. Senza la sua privata non se ne fa niente.

        **Non vuole credenziali, e non ne esiste una che potrebbe volere**: il
        browser non ha un account (D24). Quel che lo autorizza non e' un gettone
        ma **la chiave che non ha mai mandato a nessuno**: chi ritira senza
        averla si porta via byte che non apre. E' il rovescio di D273b — li' la
        capacita' era ristretta dove il gettone nasceva, qui non c'e' proprio un
        gettone da rubare.

        **Si consegna una volta sola** (D315b): l'id sta nel QR, quindi si assume
        noto: consegnare all'infinito lo renderebbe un bersaglio, e la pagina che
        ricarica non lo riuserebbe comunque — la privata e' persa col tab.

        **404 e non 204 quando non c'e'**: «non c'e' nessuna busta» e «la busta
        e' vuota» sono cose diverse, e la seconda non esiste. Ed e' 404 anche
        per un id gia' ritirato o inventato: dire «questo id esisteva» a chi
        prova gli direbbe che ha trovato qualcosa.
        """
        session_token = secrets.token_urlsafe(32)
        found = database.claim_web_snapshot(
            pairing_id=pairing_id, now=clock(), browser_token=_token_print(session_token)
        )
        if found is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="nessuna sessione web",
            )
        return WebSnapshotOut(
            blob=b64encode(found["blob"]).decode(),
            nonce=b64encode(found["nonce"]).decode(),
            mac=b64encode(found["mac"]).decode(),
            device_pub=str(found["device_pub"]),
            device_mac=str(found["device_mac"] or ""),
            expires_at=str(found["expires_at"]),
            session_token=session_token,
        )

    # -- Il testimone (ADR 0006, D743) ----------------------------------------
    #
    # Il browser si fa riconoscere col gettone ricevuto al ritiro; il telefono
    # col suo gettone di account. **Il server non decide mai chi scrive**: tiene
    # la domanda, la risposta del telefono e le modifiche cifrate.

    def browser_token(
        authorization: Annotated[str | None, Header()] = None,
    ) -> str:
        """L'impronta del gettone del browser (S1: a ogni richiesta)."""
        if authorization is None or not authorization.startswith("Bearer "):
            raise _unauthorised()
        token = authorization.removeprefix("Bearer ")
        if not token:
            raise _unauthorised()
        return _token_print(token)

    browser = Depends(browser_token)

    def _browser_answer(state: str) -> BrowserBatonOut:
        if state == "browser":
            return BrowserBatonOut(state="granted")
        if state == "asked":
            return BrowserBatonOut(state="pending")
        if state in ("returned", "lost", "unsure"):
            return BrowserBatonOut(state=state)  # type: ignore[arg-type]
        return BrowserBatonOut(state="refused")

    @app.post("/web-baton", response_model=BrowserBatonOut)
    def ask_baton(token: str = browser) -> BrowserBatonOut:
        """Il browser chiede di scrivere: posa la domanda, non la decide."""
        state = database.ask_baton(browser_token=token, now=clock())
        if state is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="nessuna sessione web"
            )
        return _browser_answer(state)

    @app.get("/web-baton", response_model=BrowserBatonOut)
    def poll_baton(token: str = browser) -> BrowserBatonOut:
        """Il browser guarda se il telefono ha risposto, senza chiedere di nuovo."""
        state = database.browser_baton(browser_token=token, now=clock())
        if state is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="nessuna sessione web"
            )
        return _browser_answer(state)

    @app.delete("/web-baton", status_code=status.HTTP_204_NO_CONTENT)
    def give_back_baton(body: SealedEditsIn, token: str = browser) -> None:
        """Il browser restituisce il testimone con le sue modifiche, cifrate.

        **409 a chi non lo ha**: il telefono l'ha ripreso, e le modifiche di
        quel browser non sono piu' sue da consegnare. Il browser tiene la pila.
        """
        try:
            blob = b64decode(body.blob, validate=True)
            nonce = b64decode(body.nonce, validate=True)
            mac = b64decode(body.mac, validate=True)
        except (BinasciiError, ValueError) as bad:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="modifiche non decodificabili",
            ) from bad
        outcome = database.return_baton(
            browser_token=token, blob=blob, nonce=nonce, mac=mac, now=clock()
        )
        if outcome == "missing":
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="nessuna sessione web"
            )
        if outcome == "notHeld":
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="testimone non tuo")

    @app.get("/me/web-baton", response_model=DeviceBatonOut)
    def device_baton(caller: User = authenticated) -> DeviceBatonOut:
        """Il telefono guarda: c'e' una domanda? sono tornate modifiche?"""
        found = database.device_baton(user_id=caller.user_id, now=clock())
        if found is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="nessuna sessione web"
            )
        edits = None
        if found["edits_blob"] is not None:
            edits = SealedEditsOut(
                blob=b64encode(found["edits_blob"]).decode(),  # type: ignore[arg-type]
                nonce=b64encode(found["edits_nonce"]).decode(),  # type: ignore[arg-type]
                mac=b64encode(found["edits_mac"]).decode(),  # type: ignore[arg-type]
            )
        return DeviceBatonOut(state=found["baton"], edits=edits)  # type: ignore[arg-type]

    @app.put("/me/web-baton", response_model=DeviceBatonOut)
    def answer_baton(body: BatonAnswerIn, caller: User = authenticated) -> DeviceBatonOut:
        """Il telefono cede o rifiuta. **Solo per la propria sessione** (S1)."""
        state = database.answer_baton(user_id=caller.user_id, grant=body.grant, now=clock())
        if state is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="nessuna sessione web"
            )
        return DeviceBatonOut(state=state)  # type: ignore[arg-type]

    @app.delete("/me/web-baton", status_code=status.HTTP_204_NO_CONTENT)
    def reclaim_baton(
        seen: Literal["device", "asked", "browser", "refused", "returned"] | None = None,
        applied: bool = True,
        caller: User = authenticated,
    ) -> None:
        """Il telefono riprende il testimone (ADR 0006 §4) e butta le modifiche lette.

        **`seen` e' lo stato che il telefono ha letto** (Codex c13-M6): se nel
        frattempo il browser ha restituito, 409 `baton_returned` e le modifiche
        restano da leggere. Senza `seen` (un'app di prima) si riprende come prima.
        **`applied=false`**: riprese senza poterle applicare, il browser legge
        `lost` (Codex c14-M6, D812).
        """
        outcome = database.reclaim_baton(
            user_id=caller.user_id, now=clock(), seen=seen, applied=applied
        )
        if outcome is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="nessuna sessione web"
            )
        if outcome is False:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="baton_returned")

    @app.delete("/me/web-session", status_code=status.HTTP_204_NO_CONTENT)
    def drop_web_session(caller: User = authenticated) -> None:
        """Il logout dal web straccia la busta, senza aspettare la scadenza.

        Riesce in silenzio anche se non c'era niente: chi chiude una sessione
        vuole che dopo non ci sia nulla, e non c'e' nulla.
        """
        database.drop_web_snapshot(user_id=caller.user_id)

    @app.put("/me/tag", response_model=MeOut)
    def claim_tag(body: TagIn, caller: User = authenticated) -> MeOut:
        """Chiede uno `@userTag`, e il server dice si' o no (D145).

        Il tag lo sceglie l'utente, non l'email. Prima il server ne inventava
        uno al primo accesso e il commento diceva "che l'utente cambiera'
        dall'app": quel passaggio non esisteva, e chi invitava usando il tag
        scritto nel profilo trovava un tag che sul server non c'era. L'invito
        non arrivava, e per D80 nessuno vedeva un errore.

        **409 e non 404** quando e' preso: qui la domanda la fa chi vuole essere
        trovato, e un rifiuto senza motivo lo lascerebbe a indovinare.

        **Un tag di registro non e' mai un `@usertag`** (spec ruoli): 409
        `tag_is_registry`, anche a chi ne e' intestatario. Il controllo sta
        **qui e non nell'app**: l'app non sa quali tag siano di un registro, e
        se anche lo sapesse non sarebbe una prova (S1).
        """
        wanted = tag_key(body.user_tag)
        if not _TAG.fullmatch(wanted):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="formato non valido",
            )
        if is_registry_tag(wanted, database):
            # **Un tag dice una cosa sola** (spec ruoli): il tag di un rifugio o
            # di un'azienda vive nel registro, anche per chi ne e' intestatario.
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="tag_is_registry")
        if wanted == caller.user_tag:
            # Ritentare non e' un conflitto: e' la stessa richiesta arrivata due
            # volte, e su una rete che va e viene e' il caso normale. E chi
            # riscrive quello che ha lo sceglie (D563).
            database.mark_tag_chosen(user_id=caller.user_id, now=clock())
            return MeOut(
                user_id=caller.user_id,
                user_tag=wanted,
                email=caller.email,
                account_kind=_kind_of(caller.email, resolved, database),
                tag_confirmed=True,
                roles=_roles_out(caller, resolved, database),
            )

        try:
            # Un tag lasciato riposa 24 ore (D698): 409 come se fosse preso.
            renamed = database.rename_user(
                user_id=caller.user_id, user_tag=wanted, now=clock(), rest=TAG_REST
            )
        except TagTaken as error:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="questo tag e' gia' di qualcun altro",
            ) from error

        return MeOut(
            user_id=renamed.user_id,
            user_tag=renamed.user_tag,
            email=renamed.email,
            account_kind=_kind_of(renamed.email, resolved, database),
            tag_confirmed=True,
            roles=_roles_out(renamed, resolved, database),
        )

    # --- condivisione -----------------------------------------------------

    @app.put("/activities/{activity_id}/share", response_model=SharedOut)
    def share(
        activity_id: str,
        body: ShareIn | None = None,
        caller: User = authenticated,
    ) -> SharedOut:
        """Apre il canale, o ne rinnova la scadenza.

        `PUT` e non `POST`: rifarla non produce niente di nuovo, e su una rete
        che va e viene ritentare deve essere sempre sicuro. Ritentarla con una
        durata diversa **sposta** la scadenza, ed e' voluto: e' cosi' che un
        progetto rinviato resta condiviso.
        """
        days = (body or ShareIn()).days
        try:
            shared = database.share(
                activity_id,
                author_id=caller.user_id,
                now=clock(),
                ttl=timedelta(days=days),
            )
        except NotTheAuthor as error:
            # Un canale chiuso resta di chi l'ha aperto (D533b): riaprirlo a
            # nome proprio era prendersi l'uscita di un altro.
            raise _forbidden() from error
        except ShareQuotaReached as error:
            # **Un `detail` suo** (D640): il telefono lo distingue dal 429 che
            # si riprova fra un minuto, e dice che oggi non parte.
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="share_quota_reached",
            ) from error
        except BadActivityId as error:
            # R88: un id fuori forma non apre nessun canale.
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="id d'attivita' non valido",
            ) from error
        if shared.author_id != caller.user_id:
            # Qualcun altro l'ha gia' condivisa: la paternita' non si prende
            # ricondividendo (D70).
            raise _forbidden()
        return SharedOut(
            activity_id=shared.activity_id,
            author_id=shared.author_id,
            expires_at=shared.expires_at,
        )

    def _member_by_tag(user_tag: str) -> User | None:
        """Chi un tag porta in cordata, o None (spec ruoli).

        Un tag di rifugio porta **l'utente della mail del registro**, non chi
        porta quel tag come persona. Un tag personale porta la persona solo se
        ha il ruolo Utente: un'azienda o un rifugio «puri» non si invitano col
        tag inventato al loro primo accesso. Vale per l'invito come per
        l'avviso (D615e): un filtro su una porta sola e' la stessa casa con
        l'altra aperta.
        """
        wanted = tag_key(user_tag)
        # **Un tag del registro non ricade mai sulla persona** (D532d, R97):
        # finche' il rifugio non e' entrato, chi occupa quel tag non e' lui.
        if is_refuge_tag(wanted, database):
            return refuge_user(wanted, database)
        person = database.user_by_tag(wanted)
        if person is None or not has_user_role(person.email, database):
            return None
        return person

    def _append_per_exit(
        activity_id: str,
        *,
        base: str,
        actor_id: str,
        kind: OperationKind,
        payload: dict[str, object],
        subject_id: str,
    ) -> None:
        """Invito o avviso con una chiave per ogni uscita di [subject_id] (D697).

        **`left_at` si riguarda dopo la scrittura** (Codex c11 L3-2): letto
        prima e da solo, un'uscita nel mezzo dava la chiave di prima, e
        `append` restituiva l'invito vecchio. Se e' cambiato, si riscrive con
        quella nuova; due giri bastano, l'uscita dopo e' un altro gesto.
        """
        for _ in range(2):
            left_at = database.left_at(activity_id, subject_id)
            database.append(
                activity_id,
                op_id=base if left_at is None else f"{base}:{left_at}",
                actor_id=actor_id,
                kind=kind,
                payload=payload,
                now=clock(),
                subject_id=subject_id,
            )
            if database.left_at(activity_id, subject_id) == left_at:
                return

    @app.post(
        "/activities/{activity_id}/invitations",
        status_code=status.HTTP_202_ACCEPTED,
    )
    def invite(
        activity_id: str,
        body: InvitationIn,
        caller: User = authenticated,
    ) -> dict[str, str]:
        """Invita un `@userTag` in cordata.

        **Risponde 202 che il tag esista o no.** Un 404 sul tag di qualcun altro
        trasformerebbe questo endpoint nel modo di sapere chi e' iscritto — si
        provano i tag uno alla volta e si legge la differenza fra le due
        risposte. Il prezzo, che e' reale, e' che chi sbaglia a scrivere non lo
        scopre da qui: lo scopre perche' l'invito resta senza risposta, ed e'
        per questo che l'invitato conferma (D80).

        La risoluzione del tag sta **qui e non in un endpoint di ricerca**: chi
        e' iscritto si puo' chiedere solo invitandolo a una propria attivita'
        condivisa, il che lascia una traccia nel log e non funziona in massa.
        """
        shared = database.shared(activity_id)
        if shared is None or shared.author_id != caller.user_id:
            # Anche qui, prima della risoluzione: chi non e' autore non deve
            # poter usare questo endpoint per provare tag.
            raise _not_found(activity_id)

        # Lo stesso filtro dell'avviso (D532d, R97, D615e): un invito fa
        # leggere il piano quanto un avviso, e di piu' fa dichiarare il rientro.
        wanted = tag_key(body.user_tag)
        invited = _member_by_tag(wanted)
        if (
            invited is not None
            and is_refuge_tag(wanted, database)
            and not has_user_role(invited.email, database)
        ):
            # **Un rifugio senza ruolo Utente si avvisa, non si invita** (spec
            # ruoli): l'invito fa dichiarare il rientro, che e' un gesto da
            # Utente. Stessa risposta di un tag che non porta a nessuno.
            invited = None

        # Nessuno con quel tag, o sei tu: si risponde uguale e non si scrive
        # niente. Invitare se stessi non e' un errore da spiegare, e' un tasto
        # premuto per sbaglio.
        if invited is not None and invited.user_id != caller.user_id:
            # Deterministico: invitare due volte la stessa persona e' un
            # invito, non due. L'idempotenza e' gia' un vincolo del database —
            # qui si tratta solo di dargli la chiave giusta.
            # **Chi e' uscito si reinvita** (D697, Codex ciclo 10 c10-M3-1):
            # con la chiave di prima `append` restituiva l'invito vecchio, e
            # non si scriveva niente. Una chiave per ogni uscita: due tocchi
            # dopo la stessa uscita restano un invito solo.
            try:
                _append_per_exit(
                    activity_id,
                    base=f"{INVITE_OP_PREFIX}{activity_id}:{invited.user_id}",
                    actor_id=caller.user_id,
                    kind=OperationKind.member_invited,
                    # **Il tag con cui si e' invitato**, non quello della
                    # persona: e' quel che decide se entra da rifugio (D198).
                    payload={"user_tag": wanted},
                    subject_id=invited.user_id,
                )
            except Revoked as error:
                raise HTTPException(
                    status_code=status.HTTP_410_GONE,
                    detail="la condivisione e' chiusa o scaduta",
                ) from error

        return {"status": "accepted"}

    @app.get("/invitations", response_model=list[InvitationOut])
    def invitations(caller: User = authenticated) -> list[InvitationOut]:
        """A cosa sono stato invitato e non ho ancora risposto.

        Senza questa domanda un invito non arriverebbe da nessuna parte: chi lo
        riceve non ha sul telefono nemmeno l'identificatore dell'attivita'.
        Si risponde entrando (`member_joined`) o rifiutando (`member_left`), che
        sono operazioni normali del log — non serve un tipo nuovo per dire di no.

        **Col piano dentro** (D216). Prima l'invito portava un identificatore e
        basta, e il piano scendeva dal canale solo **dopo** l'accettazione: due
        passaggi dal server per una cosa sola, e nel mezzo un invitato che
        doveva rispondere a una via di cui non sapeva ne' il nome ne' l'ora.
        """
        return [
            InvitationOut(
                activity_id=invitation.activity_id,
                author_tag=invitation.author_tag,
                invited_at=invitation.invited_at,
                plan=invitation.plan,
            )
            for invitation in database.pending_invitations(caller.user_id, clock())
        ]

    @app.post(
        "/activities/{activity_id}/notifications",
        status_code=status.HTTP_202_ACCEPTED,
    )
    def notify(
        activity_id: str,
        body: InvitationIn,
        caller: User = authenticated,
    ) -> dict[str, str]:
        """Avvisa un `@userTag` di quel che si va a fare (D98).

        Stesso guscio dell'invito, e per le stesse ragioni: **202 che il tag
        esista o no**, cosi' questo endpoint non diventa il modo di sapere chi
        e' iscritto, e la risoluzione del tag resta legata a un'attivita'
        propria e gia' condivisa.

        La differenza sta in cosa scrive: chi viene notificato entra come
        membro **in sola lettura** e non ha niente da rispondere. Un rifugio a
        cui si annuncia un arrivo non deve accettare un invito per saperlo.
        """
        shared = database.shared(activity_id)
        if shared is None or shared.author_id != caller.user_id:
            raise _not_found(activity_id)

        wanted = tag_key(body.user_tag)
        notified = _member_by_tag(wanted)

        if notified is not None and notified.user_id != caller.user_id:
            # **Chi e' stato tolto si riavvisa** (D697), come si reinvita.
            try:
                _append_per_exit(
                    activity_id,
                    base=f"{NOTIFY_OP_PREFIX}{activity_id}:{notified.user_id}",
                    actor_id=caller.user_id,
                    kind=OperationKind.member_notified,
                    payload={"user_tag": wanted},
                    subject_id=notified.user_id,
                )
            except Revoked as error:
                raise HTTPException(
                    status_code=status.HTTP_410_GONE,
                    detail="la condivisione e' chiusa o scaduta",
                ) from error

        return {"status": "accepted"}

    @app.get("/announcements", response_model=list[AnnouncementOut])
    def announcements(
        # Il cursore nei limiti di un INTEGER di SQLite (Codex c13-L1).
        after: int = Query(0, ge=0, le=2**63 - 1),
        caller: User = authenticated,
    ) -> list[AnnouncementOut]:
        """Gli avvisi della piattaforma (D725): pubblicati e ritirati dopo `after`.

        **Uguali per tutti**: il gettone serve a dire chi puo' chiedere (D725c),
        e nessuna riga ricorda chi ha chiesto.
        """
        return [
            AnnouncementOut(
                id=row["id"],
                seq=row["seq"],
                state=row["state"],
                body_md=row["body_md"],
                image_sha256=row["image_sha256"],
                published_at=row["published_at"],
            )
            for row in database.announcements_after(max(after, 0))
        ]

    announcement_digest = re.compile(r"^[0-9a-f]{64}$")

    @app.get("/announcements/images/{image_sha256}")
    def announcement_image(image_sha256: str) -> Response:
        """**Senza gettone, per impronta**, come le immagini della Vetrina (D455):
        l'impronta la conosce solo chi ha letto l'avviso."""
        if not announcement_digest.match(image_sha256):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="no_image")
        data = database.announcement_image(image_sha256)
        if data is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="no_image")
        return Response(content=data, media_type="image/jpeg")

    @app.get("/notifications", response_model=list[InvitationOut])
    def notifications(caller: User = authenticated) -> list[InvitationOut]:
        """Di cosa sono stato avvisato.

        Come `/invitations`, ma senza niente da rispondere: chi legge questa
        risposta si mette ad ascoltare quei canali e li mostra, e non emette
        nessuna operazione — il server gliela rifiuterebbe comunque.
        """
        return [
            InvitationOut(
                activity_id=notification.activity_id,
                author_tag=notification.author_tag,
                invited_at=notification.invited_at,
            )
            for notification in database.notifications(caller.user_id, clock())
        ]

    @app.get("/overdue", response_model=list[str])
    def overdue(caller: User = authenticated) -> list[str]:
        """Di cosa il server **non ha ricevuto notizie** (D7).

        La seconda meta' di `overdue`: il dispositivo lo calcola da solo e
        funziona senza rete (D6, D103), ma se il telefono e' spento non arriva
        niente — cioe' proprio nello scenario peggiore. Qui il server dice
        quali attivita' hanno superato il rientro dichiarato senza che nessuno
        abbia detto niente.

        **Informativo, come tutto il resto**: due sensori, una sola decisione,
        e la prende una persona (D5, L1). Solo per chi partecipa.
        """
        return database.unconfirmed(caller.user_id, clock())

    # --- informazioni del rifugio (D199) -----------------------------------
    #
    # **Fuori dal log delle operazioni.** Ogni riga di quel log appartiene a
    # un'attivita' condivisa, e una domanda a un rifugio non riguarda nessuna
    # uscita: la si fa **prima** di averne una, ed e' spesso il motivo per cui
    # poi se ne pianifica una. Attaccarcela avrebbe voluto dire inventare
    # un'attivita' finta per poter chiedere se il rifugio e' aperto.

    @app.post("/enquiries", response_model=EnquiryOut, status_code=status.HTTP_201_CREATED)
    def ask(body: EnquiryIn, caller: User = authenticated) -> EnquiryOut:
        """Chiede a un rifugio se e' aperto, e cosa (D199).

        **Nominale**, ed e' la differenza con tutto il resto di questo file: si
        risponde con il tag di chi ha chiesto, perche' un rifugio che risponde
        deve sapere a chi — una domanda anonima e' una domanda a cui non si puo'
        rispondere.

        Per questo qui **404 e non 202**, al contrario di invito e avviso (D80):
        li' rispondere uguale a tag esistenti e no impedisce di usare
        l'endpoint per sapere chi e' iscritto. Qui non si scopre niente che non
        si sappia gia': **quali `@rifTag` esistono e' pubblico** — sono
        registrati in anticipo (D196), stanno nel catalogo delle strutture sul
        telefono, e sono scritti sulla porta del rifugio. Tacere il 404
        lascerebbe chi ha sbagliato a scrivere ad aspettare per sempre una
        risposta che non arrivera'.
        """
        wanted = tag_key(body.refuge_tag)

        # **Solo ai rifugi.** Senza questo controllo l'endpoint diventerebbe il
        # modo di mandare un messaggio a un utente qualunque conoscendone il
        # tag, che e' una cosa che questo prodotto non ha e non ha deciso di
        # avere.
        if not is_refuge_tag(wanted, database):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="nessun rifugio con questo tag",
            )

        # **Il rifugio e' la mail del registro** (D532d, spec ruoli), non chi
        # porta quel tag come persona.
        refuge = refuge_user(wanted, database)
        if refuge is None:
            # Registrato ma non ancora entrato nell'app: il tag e' buono, il
            # destinatario non c'e'. Dirlo com'e' — chi chiede deve sapere che
            # non serve aspettare.
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="questo rifugio non ha ancora un accesso",
            )
        if refuge.user_id == caller.user_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="non ci si chiede informazioni da soli",
            )

        return EnquiryOut.of(
            database.ask(
                # Deterministico sulle due persone: richiedere mentre la prima
                # domanda e' ancora in volo non ne produce due. Con una
                # risposta gia' dentro riparte pulita — vedi `Store.ask`.
                enquiry_id=f"ask:{caller.user_id}:{refuge.user_id}",
                asker_id=caller.user_id,
                refuge_id=refuge.user_id,
                now=clock(),
            )
        )

    @app.get("/enquiries", response_model=list[EnquiryOut])
    def my_enquiries(caller: User = authenticated) -> list[EnquiryOut]:
        """Cosa ho chiesto, e cosa mi hanno risposto.

        **Solo a chi ha chiesto** (D199). La risposta di un rifugio non e' un
        bollettino: e' stata scritta per una persona, e un terzo che chiedesse
        questo elenco non ci trova niente di quella conversazione.
        """
        return [EnquiryOut.of(e) for e in database.enquiries_for_asker(caller.user_id)]

    @app.get("/refuge/enquiries", response_model=list[EnquiryOut])
    def enquiries_to_answer(caller: User = account_or_browser) -> list[EnquiryOut]:
        """Chi ha chiesto qualcosa a questo rifugio.

        **Solo l'account che e' il rifugio** (D532d): una domanda arrivata a
        chi occupava il tag prima che il rifugio lo riprendesse resta nel
        database, e chi l'ha ricevuta non deve piu' leggerla. Per gli altri
        l'elenco e' vuoto, come prima.
        """
        if not is_refuge_email(caller.email, database):
            return []
        return [EnquiryOut.of(e) for e in database.enquiries_for_refuge(caller.user_id)]

    @app.put("/enquiries/{enquiry_id}", response_model=EnquiryOut)
    def answer(enquiry_id: str, body: AnswerIn, caller: User = account_or_browser) -> EnquiryOut:
        """Il rifugio risponde (D199).

        `PUT` e non `POST`: rispondere due volte lascia una risposta sola, ed e'
        anche il modo in cui una risposta si **corregge** — sono arrivate due
        persone, i letti non sono piu' otto.

        L'autorizzazione sta nella `WHERE` della query (S1): risponde solo il
        rifugio a cui e' stato chiesto, e chiunque altro riceve 404 — non 403,
        che confermerebbe l'esistenza di una conversazione fra altri due.
        Stesso 404 per chi ha perso il tag del rifugio (D532d): non risponde
        con informazioni false alle domande ricevute quando lo occupava.
        """
        if not is_refuge_email(caller.email, database):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="nessuna domanda con questo codice",
            )
        answered = database.answer(
            enquiry_id,
            refuge_id=caller.user_id,
            open=body.open,
            beds=body.beds,
            hours=body.hours,
            note=body.note,
            water=body.water,
            winter_room=body.winter_room,
            winter_beds=body.winter_beds,
            info_updated_at=body.info_updated_at,
            now=clock(),
        )
        if answered is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="nessuna domanda con questo codice",
            )
        return EnquiryOut.of(answered)

    # --- affollamento (D201) -----------------------------------------------

    @app.post("/crowding", status_code=status.HTTP_202_ACCEPTED)
    def warn_crowding(body: CrowdingWarningIn, caller: User = authenticated) -> dict[str, int]:
        """Il rifugio dice quanta gente c'e' su una via (D201).

        **Fuori dal log**, come le informazioni di D199 (opzione (a) di R21):
        sul log un rifugio non scrive — e' un membro in sola lettura delle
        uscite che riceve (D197) — e dargli un'operazione da emettere avrebbe
        incrinato proprio la frase su cui D197 poggia.

        **Lo manda solo un rifugio.** Senza questo controllo l'endpoint
        diventerebbe il modo di mandare un messaggio a chiunque conoscendone il
        tag, che questo prodotto non ha e non ha deciso di avere.

        E **solo a chi lo ha nel gruppo**: il rifugio conta su quel che riceve
        (D197), quindi puo' parlare a quelle persone e a nessun'altra. Senza,
        conoscere un tag basterebbe a raggiungere chiunque.
        """
        if not is_refuge_email(caller.email, database):
            raise _forbidden()

        sent = 0
        for raw in body.user_tags:
            tag = tag_key(raw)
            recipient = database.user_by_tag(tag)
            if recipient is None or recipient.user_id == caller.user_id:
                continue

            # Chi non ha messo questo rifugio nel proprio gruppo non riceve
            # niente, e non lo scopre: si risponde 202 comunque, come per
            # l'invito (D80), cosi' l'endpoint non diventa il modo di sapere
            # chi e' iscritto.
            # Il **rifugio** e' il membro, il destinatario e' l'autore: e' lui
            # che ha messo il rifugio nel proprio gruppo, non il contrario.
            if not database.share_between(caller.user_id, recipient.user_id):
                continue

            database.warn_crowding(
                # Deterministico su rifugio, destinatario, via e giorno:
                # premere tre volte aggiorna, non accumula tre righe che
                # dicono la stessa cosa con numeri diversi.
                notice_id=f"crowd:{caller.user_id}:{recipient.user_id}"
                f":{body.route.lower()}:{body.day.date().isoformat()}",
                refuge_id=caller.user_id,
                recipient_id=recipient.user_id,
                route=body.route,
                wall=body.wall,
                day=body.day,
                on_target=body.on_target,
                on_fallback=body.on_fallback,
                now=clock(),
            )
            sent += 1

        return {"sent": sent}

    @app.get("/crowding", response_model=list[CrowdingNoticeOut])
    def my_crowding_notices(caller: User = authenticated) -> list[CrowdingNoticeOut]:
        """Gli avvisi di affollamento arrivati a me (D201).

        **L'utente riceve e decide**: nessuno sposta niente al posto suo. Qui
        c'e' un numero, non un consiglio.
        """
        return [CrowdingNoticeOut.of(n) for n in database.crowding_notices(caller.user_id)]

    # --- affollamento: i piani anonimi (D213) -------------------------------

    @app.put(
        "/activities/{activity_id}/crowding/name",
        status_code=status.HTTP_204_NO_CONTENT,
    )
    def publish_name(
        activity_id: str, body: CrowdingNameIn, caller: User = authenticated
    ) -> Response:
        """«Pubblica nella Community»: attacca il nominativo al proprio piano.

        **Il conteggio non passa di qui.** Le righe le forma il nodo leggendo
        quel che gli passa davanti (D213): questo endpoint aggiunge — o toglie
        — soltanto il nome, che e' l'unica cosa che l'utente decide di far
        salire in piu'.

        **Solo l'autore, e solo sulla propria uscita** (S1): il tag lo mette il
        server da chi chiama, e non lo si legge dal corpo. Altrimenti sarebbe
        il modo di scrivere il nome di qualcun altro sotto un'uscita che non e'
        sua.
        """
        shared = database.shared(activity_id)
        if shared is None or shared.author_id != caller.user_id:
            raise _not_found(activity_id)

        database.name_plans(
            activity_id,
            # Il tag e' quello di chi chiama, sempre. Spegnere l'interruttore
            # lo toglie: il ripensamento deve poter tornare indietro, o
            # accendere una volta sarebbe per sempre.
            user_tag=caller.user_tag if body.published else None,
        )
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.get("/crowding/count", response_model=CrowdingCountOut)
    def crowding_count(
        route: str,
        day: datetime,
        wall: str = "",
        activity_id: str | None = None,
        caller: User = authenticated,
    ) -> CrowdingCountOut:
        """Quanta gente si trova su una via, quel giorno, a quell'ora (D213).

        **Il conto torna**, ed e' la ragione per cui il nodo conta il transito
        invece di aspettare che qualcuno accenda un interruttore: un totale che
        prendesse solo chi aderisce sarebbe un pavimento, e nessuno saprebbe di
        quanto.

        Con [activity_id] il conto e' relativo alla **propria** uscita: la
        finestra e' quella dichiarata li', e la propria riga si esclude —
        contarsi vorrebbe dire che una cordata sola in parete ne trova una.
        Senza, si guarda la giornata intera su quella via.

        **I nomi sono meno del totale, e la differenza sono le `unknown`**: il
        server conta senza raccogliere nominativi, quindi di chi non ha acceso
        «Pubblica nella Community» sa che c'e' ma non chi sia. La sottrazione
        non va mai sotto zero.
        """
        require_crowding(caller)  # Pro, rifugio libero (D745b, D877)
        plans = database.plans_on(
            route=route.strip().lower(), wall=wall.strip().lower(), day=_midnight(day)
        )

        # **Solo la propria uscita** (S1): con l'id di un'altra si leggeva il
        # conto attorno alla sua finestra. Non tua vale come non trovata — la
        # risposta e' la stessa di un id senza righe, e non dice che esiste.
        mine = (
            next((p for p in plans if p.row_id.startswith(f"{activity_id}:")), None)
            if activity_id and database.is_participant(activity_id, caller.user_id)
            else None
        )

        counted = count_around(
            plans,
            attack_from=mine.attack_from if mine else None,
            attack_to=mine.attack_to if mine else None,
            exclude_row_id=mine.row_id if mine else None,
            # Senza una propria uscita non c'e' una finestra rispetto a cui
            # essere vicini, e la domanda diventa "quante in giornata".
            whole_day=mine is None,
        )

        window = attack_window(mine.attack_from, mine.attack_to) if mine else None
        tags = sorted(
            p.user_tag
            for p in plans
            if p.user_tag
            and (mine is None or p.row_id != mine.row_id)
            and (mine is None or near_in_time(window, attack_window(p.attack_from, p.attack_to)))
        )

        # Le stesse righe che il conteggio ha guardato, una per cordata: chi ha
        # un nome col suo nome, gli altri senza. **Ordinate per fascia**, che e'
        # l'ordine in cui si incontrano in parete — per tag sarebbe alfabetico,
        # cioe' nessun ordine.
        counted_rows = [
            p
            for p in plans
            if (mine is None or p.row_id != mine.row_id)
            and (mine is None or near_in_time(window, attack_window(p.attack_from, p.attack_to)))
        ]
        order = {name: index for index, (name, _) in enumerate(DAY_SLOTS)}
        slots = sorted(
            (
                CrowdingSlotOut(tag=p.user_tag or None, slot=slot_of(p.attack_from))
                for p in counted_rows
            ),
            # Chi non ha dichiarato l'ora va in fondo: non e' «presto», e'
            # «non si sa», e metterlo all'alba direbbe una cosa precisa e falsa.
            key=lambda s: (order.get(s.slot or "", len(order)), s.tag or ""),
        )

        return CrowdingCountOut(
            on_target=counted.on_target,
            on_fallback=counted.on_fallback,
            participating=counted.participating,
            tags=tags,
            slots=slots,
            # Chi c'e' ma non si sa chi sia. **Mai negativo**: se i nomi
            # fossero piu' del totale il conto sarebbe rotto da un'altra parte,
            # e mostrare -1 nasconderebbe il guasto dietro un numero assurdo.
            unknown=max(counted.participating - len(tags), 0),
        )

    @app.get("/crowding/month", response_model=list[CrowdingDayOut])
    def crowding_month(
        route: str,
        first: datetime,
        last: datetime,
        wall: str = "",
        caller: User = authenticated,
    ) -> list[CrowdingDayOut]:
        """Quante cordate su una via, **giorno per giorno**, in un intervallo
        (D263).

        Il calendario dell'affollamento chiede un mese per volta: trentun
        richieste a `/crowding/count` sarebbero trentun giri per disegnare una
        griglia sola.

        **Due date e non anno/mese**: il giorno qui e' quello di chi lo dichiara,
        col suo fuso (`_midnight`), e un mese come coppia di interi non ne ha
        nessuno — chi parte alle due di notte scivolerebbe al giorno prima.

        **Solo i giorni che hanno qualcosa.** Chi legge disegna la griglia da
        se' — il mese lo sa gia' — e mandare trentun righe di zeri direbbe le
        stesse cose occupando trenta volte lo spazio.

        **Nessun nome qui**: la griglia mostra quante, e chi si scopre aprendo
        il giorno. Mandare i tag di tutto il mese vorrebbe dire consegnare in
        un colpo l'agenda di chi frequenta quella via — che e' esattamente il
        registro che `crowding_plans` evita non avendo la colonna dell'autore.
        """
        require_crowding(caller)  # Pro, rifugio libero (D745b, D877)
        if last < first:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="last prima di first",
            )

        plans = database.plans_between(
            route=route.strip().lower(),
            wall=wall.strip().lower(),
            first=_midnight(first),
            last=_midnight(last),
        )

        by_day: dict[datetime, list] = {}
        for plan in plans:
            by_day.setdefault(plan.day, []).append(plan)

        days = []
        for day, rows in sorted(by_day.items()):
            # **La stessa regola del giorno singolo**: `count_around` su tutta
            # la giornata, non un `COUNT(*)` in SQL — che sarebbe la terza
            # copia della regola del conteggio, dopo quelle di R24.
            counted = count_around(rows, attack_from=None, attack_to=None, whole_day=True)
            days.append(
                CrowdingDayOut(
                    day=day,
                    on_target=counted.on_target,
                    on_fallback=counted.on_fallback,
                    participating=counted.participating,
                )
            )
        return days

    @app.get("/crowding/wall", response_model=list[CrowdingRouteOut])
    def crowding_wall(
        wall: str,
        day: datetime,
        caller: User = authenticated,
    ) -> list[CrowdingRouteOut]:
        """Le vie di una parete, con quante cordate e quante persone (D280).

        E' la domanda della schermata dell'affollamento da quando si sceglie
        una **parete** invece di una via: chi guarda la Grignetta vuole sapere
        su quale via c'e' coda, e chiedere via per via sarebbe un giro per via.

        **Solo le vie che hanno qualcosa.** Le vie di una parete stanno nel
        catalogo di chi legge, che le sa gia' elencare; mandare una riga di
        zeri per ognuna direbbe le stesse cose occupando decine di righe.

        **Nessun nome**, per la ragione di `/crowding/month`: l'elenco dice
        quante, e chi si scopre aprendo la via una per volta. Un elenco della
        parete coi tag sarebbe l'agenda di chi la frequenta, consegnata intera.

        **Le due cifre restano separate** (D201) e se ne aggiunge una terza:
        `people` sono le persone, `groups` le cordate. Sommare cordate quando
        si voleva gente e' l'errore che questa riga esiste per impedire.
        """
        require_crowding(caller)  # Pro, rifugio libero (D745b, D877)
        plans = database.plans_on_wall(wall=wall.strip().lower(), day=_midnight(day))

        by_route: dict[str, list] = {}
        for plan in plans:
            by_route.setdefault(plan.route, []).append(plan)

        out = []
        for route, rows in sorted(by_route.items()):
            # **La stessa regola di sempre**: `count_around` sulla giornata
            # intera, non un `COUNT(*)` in SQL — che sarebbe l'ennesima copia
            # della regola del conteggio (R24).
            counted = count_around(rows, attack_from=None, attack_to=None, whole_day=True)
            out.append(
                CrowdingRouteOut(
                    route=route,
                    groups=counted.participating,
                    people=counted.people,
                    on_target=counted.on_target,
                    on_fallback=counted.on_fallback,
                )
            )
        return out

    @app.get("/weather", response_model=list[WeatherDayOut])
    def weather(
        latitude: float,
        longitude: float,
        first: date | None = None,
        caller: User = authenticated,
    ) -> list[WeatherDayOut]:
        """Il meteo di una parete, da un giorno in avanti (D281).

        **Il server fa da tramite**, e non per comodita': se ogni telefono
        interrogasse il servizio meteo per conto suo, quel servizio vedrebbe le
        coordinate delle pareti che ciascuno sta guardando — un registro di
        dove sta per andare la gente, cioe' quel che `crowding_plans` evita non
        avendo la colonna dell'autore. Di qui il terzo vede il nostro server e
        una coordinata, senza sapere per chi.

        **Sette giorni** (D279, [FORECAST_DAYS]): oltre, una previsione non e'
        una previsione, e il calendario non li mostra.

        Se il meteo non risponde si dice **503 e non una previsione vuota**:
        "non lo so" e "sereno" non sono la stessa cosa, e degli zeri farebbero
        partire chi doveva restare a casa.
        """
        if not (-90 <= latitude <= 90) or not (-180 <= longitude <= 180):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="coordinate fuori scala",
            )

        try:
            days = forecast(
                latitude=latitude,
                longitude=longitude,
                first=first or clock().date(),
                days=FORECAST_DAYS,
            )
        except WeatherUnavailable as failure:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=str(failure),
            ) from failure

        return [
            WeatherDayOut(
                day=d.day,
                code=d.code,
                temp_max=d.temp_max,
                temp_min=d.temp_min,
                precipitation_mm=d.precipitation_mm,
                wind_kmh=d.wind_kmh,
                wind_direction=d.wind_direction,
                freezing_level_m=d.freezing_level_m,
            )
            for d in days
        ]

    # --- Community (D222, ADR 0005) ----------------------------------------

    def not_suspended(caller: User = authenticated) -> User:
        """Chi non e' sospeso dalla Community (D397, attua D56).

        **Sta su otto rotte `/community/*` su nove**: la Community e' chiusa —
        chi e' sospeso non manda e non riceve niente, e il server non e' un
        posto dove la sua roba arriva e viene scartata dopo.

        **L'eccezione e' `DELETE /community/profile`**, cioe' **uscire**, e non
        e' una svista: e' il gesto con cui si esercita l'art. 17 su questi dati
        (R26), e una sospensione che lo chiudesse terrebbe in ostaggio la carta
        di qualcuno — la punizione diventerebbe «non puoi piu' andartene».
        Uscire **non toglie la sospensione** (sta in una tabella sua apposta):
        chi esce da sospeso resta sospeso, e rientrando non trova la Community
        aperta.

        **403 con `community_suspended`**, e il codice conta: l'app deve poter
        distinguere questo da ogni altro rifiuto per disegnare la schermata che
        lo dice (`Icons.block`). Un 403 generico manderebbe a cercare un guasto.

        **Il motivo non esce.** E' scritto per l'audit e per un Moderator, non
        per chi lo legge di se': la schermata dice di contattare
        l'amministratore, che e' l'unica cosa che il sospeso puo' fare.

        **Una lettura in piu' per richiesta**, ed e' il prezzo di una
        sospensione che vale **subito** invece che alla prossima sessione: chi
        ha un gettone gia' aperto smette di sfogliare nell'istante in cui il
        Moderator preme.
        """
        if database.is_suspended(caller.user_id):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="community_suspended",
            )
        return caller

    community = Depends(not_suspended)

    def community_caller(
        authorization: Annotated[str | None, Header()] = None,
    ) -> User:
        """Chi chiama una delle rotte Community aperte al web (D736, D752).

        **Il gettone d'account o quello del browser**, ricevuto al ritiro della
        busta (D743): vale per l'utente della sessione e **solo finche' vive**.
        Solo quattro rotte lo accettano — sfoglio, like, blocco, segnalazione —
        e mai i match: si consegnano una volta sola (D693), e il browser li
        porterebbe via al telefono.
        """
        if authorization is None or not authorization.startswith("Bearer "):
            raise _unauthorised()
        token = authorization.removeprefix("Bearer ")
        if not token:
            raise _unauthorised()
        try:
            caller = auth.user_for(token, clock())
        except AuthError:
            found = database.web_session_user(browser_token=_token_print(token), now=clock())
            if found is None:
                raise _unauthorised() from None
            caller = found
        # La Community e' solo Utente (spec ruoli).
        require_user_role(caller.email)
        return not_suspended(caller)

    web_community = Depends(community_caller)

    @app.put("/community/profile", status_code=status.HTTP_204_NO_CONTENT)
    def enter_community(body: CommunityProfileIn, caller: User = community) -> Response:
        """Entrare in Community, o correggere la propria carta (D39, §1).

        `PUT` e non `POST`: non c'e' un profilo «un po' in Community», e
        rientrare dopo essere usciti non deve trovare un errore al posto del
        proprio profilo — e' la stessa riga riscritta.

        **Si scrive solo il proprio**, e non perche' un controllo lo verifichi:
        il percorso non nomina nessuno, quindi l'unico profilo raggiungibile e'
        quello di chi ha il gettone (S1).
        """
        database.publish_community_profile(
            CommunityProfile(
                user_id=caller.user_id,
                gender=body.gender,
                birth_year=body.birth_year,
                city=body.city,
                bio=body.bio,
                wall_profiles=body.wall_profiles,
                hold_types=body.hold_types,
                rock_types=body.rock_types,
                trad_capable=body.trad_capable,
                equipment_levels=body.equipment_levels,
                # **La media e il suo conteggio salgono insieme o non sale
                # nessuno dei due**: un numero senza la misura su cui e' fatto
                # non si sa quanto pesi (come R23 per l'affollamento), e la
                # carta lo mostrerebbe come se valesse quanto una media su
                # trenta uscite. Sotto soglia il device manda gia' `None`.
                rating=body.rating if body.rating_count > 0 else None,
                rating_count=body.rating_count if body.rating is not None else 0,
                contact_channel=body.contact_channel,
                contact_value=body.contact_value,
                joined_at=clock(),
                public_key=body.public_key,
                style=catalogs.card_style(body.style, catalogs.published_styles(database)),
                medals=known_medals(body.medals),
                skills=tuple(
                    CommunitySkill(
                        sport=skill.sport,
                        comfort_grade=skill.comfort_grade,
                        limit_grade=skill.limit_grade,
                        trad_grade=skill.trad_grade,
                        km_comfort=skill.km_comfort,
                        ascent_comfort_metres=skill.ascent_comfort_metres,
                        min_per_pitch_leader=skill.min_per_pitch_leader,
                        min_per_pitch_second=skill.min_per_pitch_second,
                        min_per_abseil=skill.min_per_abseil,
                        confidence=skill.confidence,
                        start_year=skill.start_year,
                    )
                    for skill in body.skills
                ),
            )
        )
        # **Le foto si scrivono a parte, e dopo il profilo**: la tabella ha una
        # FK verso `users` e il profilo e' quel che dichiara di essere in
        # Community — scriverle prima vorrebbe dire foto di chi non c'e'.
        #
        # **Una riservata senza `key_id` non si conserva** (D633): viene da
        # un'app di prima, che la chiave la mandava in chiaro. Il resto del
        # profilo si scrive lo stesso, o una carta resterebbe ferma finche'
        # l'app non si aggiorna.
        database.publish_community_photos(
            caller.user_id,
            tuple(
                CommunityPhoto(
                    position=photo.position,
                    blob=b64decode(photo.blob),
                    nonce=None if photo.nonce is None else b64decode(photo.nonce),
                    mac=None if photo.mac is None else b64decode(photo.mac),
                    key_id=photo.key_id,
                )
                for photo in body.photos
                if photo.position == PUBLIC_PHOTO_POSITION or photo.key_id is not None
            ),
        )
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.delete("/community/profile", status_code=status.HTTP_204_NO_CONTENT)
    def leave_community(caller: User = authenticated) -> Response:
        """Uscire dalla Community: **non resta niente** (§1, R26).

        E' la condizione a cui ADR 0002 accetta l'eccezione, non una comodita'
        dell'interfaccia. Uscire **non** cancella l'account: la riga in `users`
        resta, perche' e' l'identita' con cui si viene invitati in cordata
        (D145), che con la Community non c'entra.

        204 anche a chi non era dentro: uscire due volte non e' un errore, e la
        differenza fra «c'eri» e «non c'eri» non e' un'informazione che valga
        la pena rendere osservabile.
        """
        database.forget_community_member(caller.user_id)
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    def delivered_photos(user_id: str, reader_id: str) -> list[CommunityPhotoOut]:
        """Le foto di `user_id` che escono verso `reader_id` (D246, D582).

        **La pubblica tolta da un Moderator non passa nemmeno da qui** (D407):
        la rimozione vale dove la foto si legge, e un match non e' un'eccezione.
        Le riservate non si moderano — il server non le sa leggere.

        **Una riservata esce con la sua chiave cifrata per chi legge** (D633),
        se chi la possiede l'ha posata; senza, esce lo stesso e il telefono la
        salta: non la sa aprire nessuno.
        """
        removed = database.taken_down(user_id)
        keys = database.photo_keys_for(owner_id=user_id, reader_id=reader_id)
        return [
            _photo_out(photo, keys.get(photo.position))
            for photo in database.photos_for_match(user_id)
            if not (photo.is_public and "photo" in removed)
        ]

    def card_out(profile: CommunityProfile, styles: frozenset[str]) -> CommunityCardOut | None:
        """Una carta come esce da `/community/cards` e dagli avvisi (D578).

        `styles`: gli stili pubblicati, letti **una volta per richiesta**.
        """
        subject = database.user_by_id(profile.user_id)
        # **Cosa un Moderator ha tolto da questa carta** (D407). La foto
        # si ferma gia' nella query (`public_photo`), la bio no: e' una
        # colonna del profilo, e questo e' il solo punto in cui tacere.
        removed = database.taken_down(profile.user_id)
        if subject is None:
            # Un profilo senza utente non dovrebbe esistere (c'e' una FK):
            # se capitasse, si salta invece di mostrare una carta senza
            # nessuno dietro.
            return None
        return CommunityCardOut(
            user_tag=subject.user_tag,
            gender=profile.gender,
            birth_year=profile.birth_year,
            city=profile.city,
            # **Vuota, non assente** (D407): il campo c'e' sempre, e
            # una carta senza bio esiste gia' (chi non l'ha scritta).
            # Chi guarda non deve poter distinguere «non l'ha scritta»
            # da «gliela hanno tolta» — sarebbe esibire una moderazione
            # che non riguarda chi sfoglia.
            bio="" if "bio" in removed else (profile.bio or ""),
            wall_profiles=profile.wall_profiles or "",
            hold_types=profile.hold_types or "",
            rock_types=profile.rock_types or "",
            trad_capable=profile.trad_capable,
            equipment_levels=profile.equipment_levels,
            rating=profile.rating,
            rating_count=profile.rating_count,
            skills=_skills_out(profile),
            public_key=profile.public_key,
            style=catalogs.card_style(profile.style, styles),
            medals=list(profile.medals),
            # **La vetrina e' spenta finche' non c'e' chi rimuove**
            # (ADR 0007, R14). Spegne **l'uscita**, non il disegno: da
            # spento la foto non lascia il server, perche' nascondere
            # un pulsante non e' sicurezza (S1).
            photo=(
                _photo_out(shown)
                if resolved.community_photos_public
                and (shown := database.public_photo(profile.user_id)) is not None
                else None
            ),
        )

    @app.get("/community/cards", response_model=list[CommunityCardOut])
    def community_cards(caller: User = web_community) -> list[CommunityCardOut]:
        """Le carte da sfogliare (D40, §4).

        **Solo a chi e' in Community**: chi non e' entrato non e' cercabile, e
        per simmetria non cerca (D39). Il controllo sta qui e non sul device,
        o sarebbe nascondere un pulsante (S1).

        Il blocco (D46) e' gia' applicato dalla query, nei due versi. Il
        contatto non esce: `CommunityCardOut` non ha il campo.
        """
        if database.community_profile(caller.user_id) is None:
            raise _forbidden()

        cards = []
        styles = catalogs.published_styles(database)
        for profile in database.community_cards(caller.user_id, now=clock()):
            card = card_out(profile, styles)
            if card is not None:
                cards.append(card)
        return cards

    @app.put("/community/card-refreshes", status_code=status.HTTP_204_NO_CONTENT)
    def post_card_refreshes(body: CardRefreshIn, caller: User = community) -> Response:
        """«La mia carta e' cambiata» verso chi l'ha nell'Album (D578).

        **Non porta la carta**: porta i tag, e il destinatario ritira il profilo
        di oggi. Il server non puo' sapere chi e' accoppiato con chi (D246), e
        non lo verifica: l'avviso funziona **solo** se chi lo riceve ha gia' il
        mittente nell'Album, e quel che esce e' una carta che il mittente
        mostra gia' a tutta la Community.

        **204 comunque**, anche verso tag che non esistono, fuori dalla
        Community o che hanno bloccato: distinguerli direbbe chi e' iscritto e
        chi ti ha bloccato (D80, D46).
        """
        if database.community_profile(caller.user_id) is None:
            raise _forbidden()

        recipients: list[str] = []
        for tag in body.user_tags:
            target = database.user_by_tag(tag_key(tag))
            if target is None or target.user_id == caller.user_id:
                continue
            if database.community_profile(target.user_id) is None:
                continue
            recipients.append(target.user_id)

        database.post_card_refreshes(caller.user_id, recipients, clock())
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.get("/community/card-refreshes", response_model=list[CommunityCardRefreshOut])
    def my_card_refreshes(caller: User = community) -> list[CommunityCardRefreshOut]:
        """Le carte cambiate di chi ti ha avvisato (D578), **senza contatti**.

        **Restano finche' il telefono non conferma** (D693, `POST
        /community/received`), al massimo `CONFIRM_WINDOW` dalla prima
        consegna. Chi ha un avviso e nel frattempo e' uscito dalla Community,
        sospeso o bloccato non compare.

        **Con le foto** (D582): tutte, come nel match, e la pubblica tolta da
        un Moderator resta tolta.
        """
        if database.community_profile(caller.user_id) is None:
            raise _forbidden()

        cards = []
        # Letti e offerti insieme (L3-1): le chiavi restano con l'avviso
        # (D633) e se ne vanno alla conferma.
        delivered_refreshes = database.card_refreshes_for(caller.user_id, offer_at=clock())
        styles = catalogs.published_styles(database)
        for profile in delivered_refreshes:
            card = card_out(profile, styles)
            if card is not None:
                cards.append(
                    CommunityCardRefreshOut(
                        **card.model_dump(),
                        photos=delivered_photos(profile.user_id, caller.user_id),
                    )
                )
        return cards

    @app.put("/community/rematch-requests/{user_tag}", status_code=status.HTTP_204_NO_CONTENT)
    def post_rematch_request(user_tag: str, caller: User = community) -> Response:
        """«Mi interessi di nuovo» verso chi era gia' nell'Album (D583).

        Dopo un match consegnato il server non ha piu' i like (D246): chi
        elimina il contatto e rimette «Mi interessa» ha un like solo, e l'altro
        non lo ricambia perche' non rivede quella carta nello sfoglio. Questo
        segnale glielo dice. **Porta il tag e basta**: il match, se nasce,
        nasce dal like di chi riceve e passa dalla consegna di sempre.

        **204 comunque**, anche verso tag che non esistono, fuori dalla
        Community o che hanno bloccato (D80, D46).
        """
        if database.community_profile(caller.user_id) is None:
            raise _forbidden()

        target = database.user_by_tag(tag_key(user_tag))
        if target is not None and database.community_profile(target.user_id) is not None:
            database.post_rematch_request(caller.user_id, target.user_id, clock())
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.get("/community/rematch-requests", response_model=list[RematchRequestOut])
    def my_rematch_requests(caller: User = community) -> list[RematchRequestOut]:
        """Chi chiede di rifare match con te (D583), fino alla conferma (D693).

        Decide il device: ricambia solo se quella persona e' ancora nel suo
        Album e non e' bloccata. Il server non lo sa e non lo verifica.
        """
        if database.community_profile(caller.user_id) is None:
            raise _forbidden()

        asking = []
        senders = database.rematch_requests_for(caller.user_id)
        for sender_id in senders:
            sender = database.user_by_id(sender_id)
            if sender is not None:
                asking.append(RematchRequestOut(user_tag=sender.user_tag))

        database.offer_rematch_requests(caller.user_id, senders, clock())
        return asking

    @app.post("/community/received", status_code=status.HTTP_204_NO_CONTENT)
    def confirm_received(body: ReceivedIn, caller: User = community) -> Response:
        """Il telefono ha scritto quel che gli e' stato consegnato (D693).

        Fa quel che prima faceva il `GET`: il match vale consegnato
        (`deliver_matches`), l'avviso di carta cambiata se ne va con le sue
        chiavi foto, la richiesta di rimatch se ne va. **Prima di scrivere non
        si conferma**: una consegna che il telefono non ha tenuto torna al giro
        dopo, finche' `CONFIRM_WINDOW` non scade.

        **204 comunque**, anche per tag sconosciuti o senza niente in consegna
        (D80): rispondere diversamente direbbe chi esiste.
        """
        if database.community_profile(caller.user_id) is None:
            raise _forbidden()

        def ids(tags: list[str]) -> list[str]:
            found = []
            for tag in tags:
                user = database.user_by_tag(tag_key(tag))
                if user is not None and user.user_id != caller.user_id:
                    found.append(user.user_id)
            return found

        # **`deliver_matches` guarda solo i like di chi chiama**: un tag senza
        # match non tocca niente, e nessuno conferma per un altro (S1).
        database.deliver_matches(caller.user_id, ids(body.matches), clock())
        database.confirm_card_refreshes(caller.user_id, ids(body.card_refreshes))
        database.confirm_rematch_requests(caller.user_id, ids(body.rematch_requests))
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.post("/community/reports", status_code=status.HTTP_204_NO_CONTENT)
    def report_content(body: ReportIn, caller: User = web_community) -> Response:
        """Segnala una foto o una bio a un Moderator (D408, attua R14).

        **Bloccare non e' segnalare** (D260): il blocco nasconde a chi blocca e
        non dice niente a nessuno. Questa e' la strada per cui un contenuto
        arriva a chi lo puo' togliere, e senza, `reports_handle` (D407) sarebbe
        un gesto che nessuno puo' chiedere.

        **La carta resta nello sfoglio** finche' un Moderator non decide:
        segnalare non nasconde. Chi vuole anche non vederla piu' **blocca**, che
        e' un gesto suo — unirli vorrebbe dire far perdere i like (D260) a chi
        voleva solo avvisare.

        **204 comunque**, anche verso un tag che non esiste e anche a
        segnalazione gia' mandata: rispondere 404 farebbe di questo endpoint il
        modo di sapere chi e' iscritto (D80), e distinguere «gia' segnalato»
        direbbe a chi preme due volte che la prima era arrivata — cioe' che di
        quella carta esiste una coda.

        **Oltre il tetto la risposta e' 429 e non 204**, ed e' l'unica cosa che
        questa rotta racconta di se': un limite silenzioso lascerebbe credere
        che le segnalazioni stiano arrivando quando non arrivano piu' — e chi ha
        visto qualcosa di grave merita di sapere che deve scrivere a qualcuno.
        """
        # Chi non e' in Community: 403 come le altre rotte Community (D700).
        if database.community_profile(caller.user_id) is None:
            raise _forbidden()
        settimana = clock() - timedelta(days=7)
        if database.reports_since(caller.user_id, settimana) >= REPORTS_PER_WEEK:
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "report_quota_reached")

        wanted = tag_key(body.user_tag)
        target = database.user_by_tag(wanted)
        # **Solo verso chi e' in Community** (Codex ciclo 10, L3-7): fuori,
        # `forget_community_member` non incontrerebbe mai la riga, che
        # resterebbe senza scadenza (R26). Stessa risposta (D80).
        if (
            target is not None
            and target.user_id != caller.user_id
            and database.community_profile(target.user_id) is not None
        ):
            try:
                database.report(
                    reporter_id=caller.user_id,
                    subject_id=target.user_id,
                    what=body.what,
                    reason=body.reason,
                    now=clock(),
                    quota=(REPORTS_PER_WEEK, settimana),
                )
            except ReportQuotaReached as error:
                raise HTTPException(
                    status.HTTP_429_TOO_MANY_REQUESTS, "report_quota_reached"
                ) from error
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    # -- condivisione temporanea di piani e Target -----------------------------

    @app.post(
        "/shares",
        status_code=status.HTTP_201_CREATED,
        response_model=SharedItemCreatedOut,
    )
    def create_shared_item(
        body: SharedItemIn, caller: User = authenticated
    ) -> SharedItemCreatedOut:
        """Carica una copia temporanea di un piano o di Target e torna codice e scadenza.

        **Canale con scadenza** (ADR 0002, V7): l'autore viene dal gettone (S1),
        il formato e' controllato sul server e il testo scade in automatico.
        """
        if body.kind == "equipment":
            if not isinstance(body.payload.get("oggetti"), list):
                raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "bad_share_payload")
        else:
            expected = _SHARED_ITEM_FORMATS[body.kind]
            if body.payload.get("formato") != expected:
                raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "bad_share_payload")
        encoded = json.dumps(body.payload, separators=(",", ":"), ensure_ascii=False)
        if len(encoded.encode("utf-8")) > SHARED_ITEM_MAX_BYTES:
            raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "share_too_large")
        now = clock()
        ttl = SHARED_ITEM_TTL
        if body.expires_at is not None:
            if body.expires_at.tzinfo is None:
                raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "bad_share_expiry")
            requested_ttl = body.expires_at.astimezone(UTC) - now
            if requested_ttl <= timedelta(0) or requested_ttl > SHARED_ITEM_TTL:
                raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "bad_share_expiry")
            ttl = requested_ttl
        try:
            code, expires_at = database.create_shared_item(
                author_id=caller.user_id,
                kind=body.kind,
                payload_json=encoded,
                now=now,
                ttl=ttl,
            )
        except ShareQuotaReached as error:
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "share_quota_reached") from error
        return SharedItemCreatedOut(code=code, expires_at=expires_at)

    @app.get("/shares/{code}", response_model=SharedItemOut)
    def read_shared_item(code: str) -> SharedItemOut:
        """Restituisce il contenuto di una condivisione attiva, senza l'autore."""
        found = database.shared_item(code, now=clock())
        if found is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "share_not_found")
        return SharedItemOut(
            kind=found["kind"],  # type: ignore[arg-type]
            payload=found["payload"],  # type: ignore[arg-type]
            expires_at=found["expires_at"],  # type: ignore[arg-type]
        )

    # -- annotazioni delle vie (D891) ------------------------------------------

    @app.post("/route-notes", status_code=status.HTTP_201_CREATED, response_model=RouteNoteOut)
    def add_route_note(body: RouteNoteIn, caller: User = authenticated) -> RouteNoteOut:
        """Un'annotazione su una via. **Anonima**: nessuna colonna per l'autore.

        Il testo si pulisce qui (`clean_note`): vuoto o oltre il tetto dopo la
        pulizia e' 422. Il giorno non puo' essere nel futuro.
        """
        text = clean_note(body.body)
        if not text or len(text) > NOTE_MAX_CHARS:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "bad_note")
        if body.day > (clock() + timedelta(days=1)).date():
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "bad_day")
        route = body.route.strip().lower()
        if not route:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "bad_route")
        try:
            note_id = database.add_route_note(
                user_id=caller.user_id,
                route=route,
                wall=body.wall.strip().lower(),
                day=body.day.isoformat(),
                body=text,
                now=clock(),
                per_day=NOTES_PER_DAY,
                keep=NOTES_PER_ROUTE,
            )
        except RouteNoteQuotaReached as error:
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "note_quota_reached") from error
        return RouteNoteOut(id=note_id, day=body.day, body=text)

    @app.get("/route-notes", response_model=list[RouteNoteOut])
    def route_notes(
        route: str, wall: str = "", caller: User = account_or_browser
    ) -> list[RouteNoteOut]:
        """Le ultime annotazioni di una via, la piu' recente prima (D891).

        **Anche col gettone del browser** (D892): il web le legge e basta —
        scriverle e segnalarle resta al telefono.

        **Da Utente** (Codex c17-L2): `account_or_browser` non passa da
        `current_user`, e senza questa riga un rifugio o un'azienda senza
        «Anche Utente» le leggevano.
        """
        require_user_role(caller.email)
        return [
            RouteNoteOut(id=row["note_id"], day=date.fromisoformat(row["day"]), body=row["body"])
            for row in database.route_notes(route.strip().lower(), wall.strip().lower())
        ]

    @app.post("/route-notes/{note_id}/reports", status_code=status.HTTP_204_NO_CONTENT)
    def report_route_note(note_id: str, caller: User = authenticated) -> Response:
        """Segnala un'annotazione al Moderator (D891).

        **204 comunque**, anche gia' segnalata o sparita nel frattempo; 429
        oltre il tetto settimanale, come per la Community (D408).
        """
        try:
            database.report_route_note(
                note_id=note_id,
                reporter_id=caller.user_id,
                now=clock(),
                quota=(REPORTS_PER_WEEK, clock() - timedelta(days=7)),
            )
        except ReportQuotaReached as error:
            raise HTTPException(
                status.HTTP_429_TOO_MANY_REQUESTS, "report_quota_reached"
            ) from error
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.put("/community/blocks/{user_tag}", status_code=status.HTTP_204_NO_CONTENT)
    def block_member(user_tag: str, caller: User = web_community) -> Response:
        """Blocca qualcuno (D46). `PUT`: rifarlo e' la stessa riga.

        **204 comunque**, anche verso un tag che non esiste: rispondere 404
        farebbe di questo endpoint il modo di sapere chi e' iscritto, che e' la
        stessa ragione per cui l'invito risponde 202 a tutti (D80).
        """
        # Chi non e' in Community: 403 (D700); verso chi non c'e' 204 (D80).
        if database.community_profile(caller.user_id) is None:
            raise _forbidden()
        wanted = tag_key(user_tag)
        target = database.user_by_tag(wanted)
        if (
            target is not None
            and target.user_id != caller.user_id
            and database.community_profile(target.user_id) is not None
        ):
            database.block(blocker_id=caller.user_id, blocked_id=target.user_id, now=clock())
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.delete("/community/blocks/{user_tag}", status_code=status.HTTP_204_NO_CONTENT)
    def unblock_member(user_tag: str, caller: User = community) -> Response:
        """Toglie il blocco (D46). `DELETE`: rifarlo e' la stessa assenza.

        **204 comunque**, per la stessa ragione del `PUT` qui sopra: distinguere
        un tag che non esiste da uno che non era bloccato direbbe chi e'
        iscritto (D80).
        """
        wanted = tag_key(user_tag)
        target = database.user_by_tag(wanted)
        if target is not None:
            database.unblock(blocker_id=caller.user_id, blocked_id=target.user_id)
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    def readable_photo_keys(body: PhotoKeysIn) -> tuple[WrappedPhotoKey, ...]:
        """Le chiavi decodificate, o 422 come `put_web_session`.

        **Prima di cercare il destinatario**: un 422 che dipendesse dal tag
        direbbe chi e' iscritto (D80). Prima un base64 rotto era un 204 muto.
        """
        keys = _wrapped_keys_in(body)
        if keys is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="chiavi non decodificabili",
            )
        return keys

    def put_photo_keys(
        caller: User, target: User, body: PhotoKeysIn, keys: tuple[WrappedPhotoKey, ...]
    ) -> None:
        """Posa le chiavi cifrate di chi chiama per `target` (D633).

        **Non dice com'e' andata**, e non e' trascuratezza: una risposta diversa
        per un tag fuori dalla Community, bloccato o con una pubblica cambiata
        direbbe chi e' iscritto e chi ti ha bloccato (D80, D46). Una chiave che
        non entra lascia la foto chiusa, e il telefono la salta.
        """
        if not keys:
            return
        database.put_photo_keys(
            owner_id=caller.user_id,
            reader_id=target.user_id,
            owner_pub=body.owner_public_key,
            reader_pub=body.reader_public_key,
            keys=keys,
            now=clock(),
        )

    @app.put("/community/photo-keys/{user_tag}", status_code=status.HTTP_204_NO_CONTENT)
    def put_member_photo_keys(
        user_tag: str, body: PhotoKeysIn, caller: User = community
    ) -> Response:
        """Le chiavi delle proprie riservate per chi ha la mia carta (D633).

        Serve alla carta cambiata (D578): prima di avvisare, il telefono cifra
        le chiavi per ciascun destinatario. **204 comunque** (D80).
        """
        if database.community_profile(caller.user_id) is None:
            raise _forbidden()
        keys = readable_photo_keys(body)
        target = database.user_by_tag(tag_key(user_tag))
        if target is not None:
            put_photo_keys(caller, target, body, keys)
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.put("/community/likes/{user_tag}", response_model=LikeOut)
    def like_member(
        user_tag: str, body: PhotoKeysIn | None = None, caller: User = web_community
    ) -> LikeOut:
        """Like a una carta (D40). `PUT`: rifarlo e' la stessa riga.

        Risponde **solo se e' nato un match**, che e' l'unica cosa che chi
        mette like ha diritto di sapere. Un endpoint che dicesse «lui ti ha
        gia' messo like, aspetta il tuo» esibirebbe la meccanica che R13
        vieta: qui si sa di essere ricambiati, non di essere desiderati.

        **`matched: false` non distingue** fra un tag che non esiste, uno che
        ti ha bloccato e uno che semplicemente non ha ancora ricambiato. Le tre
        cose devono essere indistinguibili, o il like diventa il modo di sapere
        chi e' iscritto (D80) e di scoprire chi ti ha bloccato (D46).

        **Il tetto dei like del giorno si conta qui** (D752): ogni like ne
        prende un posto, anche rifatto, e risponde 429 uguale per ogni tag:
        iscritto, bloccante o inesistente (Codex c13-M4, c14-M5, D811).
        """
        wanted = tag_key(user_tag)
        if database.community_profile(caller.user_id) is None:
            raise _forbidden()
        keys = None if body is None else readable_photo_keys(body)

        # **Il tetto prima di tutto** (Codex c13-M4, L2, c14-M5): prima di
        # guardare il tag (D80), prima del blocco (D46), prima di posare chiavi
        # per un like che non nascera'; e uguale per ogni bersaglio.
        slot = database.take_like_slot(
            liker_id=caller.user_id,
            now=clock(),
            daily_limit=LIKES_PER_DAY,
            # Il Base ne ha cinque (D745d), contati come il tetto: uguale
            # per ogni bersaglio.
            plan_limit=plans.BASE_INTERESTS_PER_DAY if is_base(caller) else None,
        )
        if slot is LikeSlot.QUOTA:
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "like_quota_reached")
        if slot is LikeSlot.PLAN:
            raise HTTPException(status.HTTP_403_FORBIDDEN, PRO_PLAN_REQUIRED)
        target = database.user_by_tag(wanted)
        member = target is not None and database.community_profile(target.user_id) is not None
        if target is None or not member:
            return LikeOut(matched=False)

        # **Le chiavi prima del like** (D633): se il like fa nascere il match,
        # chi lo ritira subito deve gia' trovarle.
        if body is not None and keys is not None:
            put_photo_keys(caller, target, body, keys)

        matched = database.like(liker_id=caller.user_id, liked_id=target.user_id, now=clock())
        return LikeOut(matched=matched)

    @app.delete("/community/likes/{user_tag}", status_code=status.HTTP_204_NO_CONTENT)
    def unlike_member(user_tag: str, caller: User = community) -> Response:
        """Ritira il like, e **con lui il match** se c'era.

        Il contatto smette di essere leggibile **dai due**: un consenso che non
        si puo' revocare non e' un consenso. 204 comunque, anche se non c'era
        niente da togliere.
        """
        wanted = tag_key(user_tag)
        target = database.user_by_tag(wanted)
        if target is not None:
            database.unlike(liker_id=caller.user_id, liked_id=target.user_id)
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.get("/community/matches", response_model=list[MatchOut])
    def my_matches(caller: User = community) -> list[MatchOut]:
        """I match da **consegnare**, carta compresa (D40, D246).

        **La consegna si conferma** (D693): questa richiesta segna la prima
        uscita, `POST /community/received` la consegna, e quando tutt'e due i
        telefoni hanno confermato i due like si cancellano. Da li' in
        poi la relazione vive **solo negli Album sui due device**, e il server
        non tiene nessun registro di chi si e' accoppiato con chi.

        Per questo la carta e il contatto viaggiano **qui e adesso**, e non piu'
        a richiesta: dopo la cancellazione non ci sarebbe piu' niente a cui
        chiederli, e un match consegnato senza recapito sarebbe un tag e basta.
        E' l'eccezione dichiarata a R16 — il contatto usciva solo da
        `contact_for_match`, uno per volta — e regge perche' **il match c'e'**,
        verificato qui, e perche' e' l'unica consegna che ci sara'.

        Chi e' fuori dal cancello non chiede (§4, D39).
        """
        if database.community_profile(caller.user_id) is None:
            raise _forbidden()

        matches: list[MatchOut] = []
        delivered: list[str] = []
        styles = catalogs.published_styles(database)
        for other_id in database.matches_of(caller.user_id):
            other = database.user_by_id(other_id)
            profile = database.community_profile(other_id)
            if other is None or profile is None:
                continue

            delivered.append(other_id)
            removed = database.taken_down(other_id)
            matches.append(
                MatchOut(
                    user_tag=other.user_tag,
                    gender=profile.gender,
                    birth_year=profile.birth_year,
                    city=profile.city,
                    # **Anche dopo il match** (D407): la vetrina e' il *motivo*
                    # per cui R14 chiede di poter rimuovere, non il limite di
                    # dove la rimozione vale. Una bio tolta perche' offensiva
                    # resta offensiva dopo un match, e lasciarla passare di qui
                    # direbbe che moderare serve finche' nessuno ti ha scelto.
                    bio="" if "bio" in removed else (profile.bio or ""),
                    wall_profiles=profile.wall_profiles or "",
                    hold_types=profile.hold_types or "",
                    rock_types=profile.rock_types or "",
                    trad_capable=profile.trad_capable,
                    equipment_levels=profile.equipment_levels,
                    rating=profile.rating,
                    rating_count=profile.rating_count,
                    contact_channel=profile.contact_channel,
                    contact_value=profile.contact_value,
                    skills=_skills_out(profile),
                    # **Tutte**, e non dipendono dalla vetrina: queste non sono
                    # mai state pubbliche, e chi le riceve e' stato scelto.
                    photos=delivered_photos(other_id, caller.user_id),
                    public_key=profile.public_key,
                    style=catalogs.card_style(profile.style, styles),
                    medals=list(profile.medals),
                )
            )

        # **Si segna l'uscita, non la consegna** (D693): un telefono che riceve e
        # non riesce a scrivere perdeva il match. Lo consegna la conferma, o la
        # scadenza di `CONFIRM_WINDOW`. Le chiavi cifrate restano finche' resta
        # la coppia (D633): le toglie `deliver_matches` con i due like.
        database.offer_matches(caller.user_id, delivered, clock())
        return matches

    @app.get("/community/matches/{user_tag}/contact", response_model=ContactOut)
    def contact_after_match(user_tag: str, caller: User = community) -> ContactOut:
        """Il contatto di qualcuno, **solo su match esistente** (§3, R16, D42).

        **404 e non 403** quando il match non c'e': un 403 direbbe «esiste, ma
        non e' tuo», cioe' confermerebbe un match che chi chiede non ha diritto
        di conoscere. La stessa risposta vale per un tag inesistente, e le due
        cose non si distinguono da fuori.

        Il match si **rilegge a ogni richiesta**, e non si porta dietro: chi
        ritira il like o blocca chiude il contatto da quel momento. Un permesso
        concesso una volta per sempre non sarebbe revocabile.
        """
        wanted = tag_key(user_tag)
        subject = database.user_by_tag(wanted)
        contact = (
            None
            if subject is None
            else database.contact_for_match(reader_id=caller.user_id, subject_id=subject.user_id)
        )
        if subject is None or contact is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="nessun match con questa persona",
            )

        channel, value = contact
        return ContactOut(user_tag=subject.user_tag, channel=channel, value=value)

    @app.post(
        "/activities/{activity_id}/operations",
        response_model=OperationOut,
        status_code=status.HTTP_201_CREATED,
    )
    def push(activity_id: str, body: OperationIn, caller: User = authenticated) -> OperationOut:
        """Appende un'operazione.

        L'attore e' **chi ha il gettone**, non un campo del corpo: accettarlo
        dal client vorrebbe dire lasciare che chiunque scriva a nome di
        chiunque, e nessuna regola di autorizzazione reggerebbe.
        """
        if not database.is_participant(activity_id, caller.user_id):
            _refused(activity_id, caller, body, "non e' fra i partecipanti")
            raise _not_found(activity_id)

        # Chi e' stato solo notificato legge e basta (D98). Vietato **qui** e
        # non nascondendo un pulsante: S1 vuole l'autorizzazione lato server a
        # ogni richiesta, e un avviso che si puo' trasformare in adesione con
        # una richiesta scritta a mano non sarebbe un avviso.
        if database.is_read_only(activity_id, caller.user_id):
            _refused(activity_id, caller, body, "e' stato solo notificato (D98)")
            raise _forbidden()

        # **Su se stessi il tag e' quello del gettone** (R89, D613): i telefoni
        # dei compagni cercano la riga anche per tag, e un `user_tag` scelto dal
        # client faceva agire un invitato sulla riga di un altro. Riscritto e
        # non rifiutato: un telefono col tag vecchio (D563) non perde la push.
        payload = body.payload
        subject_id = body.subject_id
        if body.kind in SELF_ONLY:
            # Il rifugio in cordata porta il tag **del registro**, come la
            # revoca qui sotto (Codex c16-M3): col personale i telefoni
            # aprivano una seconda riga accanto all'invito.
            own_tag = (
                tag_for_email(caller.email, database)
                if database.is_refuge_member(activity_id, caller.user_id)
                else None
            )
            payload = {**payload, "user_tag": own_tag or caller.user_tag}

        # **La firma del piano e' di chi lo manda** (R95, D615c): telefoni e
        # rifugi mostrano `author_tag` come autore, e scelto dal client faceva
        # attribuire un'uscita a un altro. Solo l'autore emette queste due.
        if body.kind in (OperationKind.activity_shared, OperationKind.plan_updated):
            payload = {**payload, "author_tag": caller.user_tag}

        # **Invito e avviso hanno le loro rotte** (R98, D615f): li' il tag si
        # risolve col filtro di D532d. Da qui `subject_id` e `user_tag`
        # viaggiavano slegati, e il server ammetteva uno mentre i telefoni ne
        # mostravano un altro.
        if body.kind in (OperationKind.member_invited, OperationKind.member_notified):
            _refused(activity_id, caller, body, "invito e avviso hanno la loro rotta")
            raise _forbidden()
        # **E i loro `op_id`** (D641): occuparne uno prima dell'autore faceva
        # cadere il suo invito su `OpIdTaken`, e quella persona non entrava piu'.
        if body.op_id.startswith(SERVER_OP_PREFIXES):
            _refused(activity_id, caller, body, "op_id riservato al server")
            raise _forbidden()

        # **Chi si toglie lo dice il server** (R98, D615f): il telefono manda
        # il tag, e senza un `subject_id` la cordata sul server non cambiava.
        # Col soggetto, il tag e' il suo; senza, il tag si risolve. **Stessa
        # risposta che il tag esista o no** (D80): niente rifiuti per tag e
        # soggetto discordi, e il tag torna sempre nella stessa forma —
        # altrimenti la revoca diventava il modo di sapere chi e' iscritto.
        if body.kind is OperationKind.member_revoked:
            named = payload.get("user_tag")
            tag = tag_key(named) if isinstance(named, str) else ""
            if subject_id is not None:
                subject = database.user_by_id(subject_id)
                if subject is not None:
                    # Col soggetto, il tag e' quello con cui e' in cordata: il
                    # rifugio porta il tag del registro, non il suo personale.
                    as_refuge = database.is_refuge_member(activity_id, subject.user_id)
                    refuge_tag = tag_for_email(subject.email, database) if as_refuge else None
                    tag = refuge_tag or subject.user_tag
            elif is_refuge_tag(tag, database):
                # **Come l'invito** (`_member_by_tag`): un tag del registro porta
                # solo al rifugio, mai a chi lo porta come persona (D532d).
                subject = refuge_user(tag, database)
            else:
                subject = database.user_by_tag(tag)
            if subject is not None:
                subject_id = subject.user_id
            payload = {**payload, "user_tag": tag}

        try:
            operation = database.append(
                activity_id,
                op_id=body.op_id,
                actor_id=caller.user_id,
                kind=body.kind,
                payload=payload,
                now=clock(),
                subject_id=subject_id,
                from_member=True,
            )
        except Malformed as error:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"{error.args[0]} illeggibile",
            ) from error
        except Unauthorised as error:
            _refused(activity_id, caller, body, "la regola di D70 non lo consente")
            raise _forbidden() from error
        except Revoked as error:
            raise HTTPException(
                status_code=status.HTTP_410_GONE,
                detail="la condivisione e' chiusa o scaduta",
            ) from error
        except NotShared as error:
            raise _not_found(activity_id) from error
        except OpIdTaken as error:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT, detail="op_id_taken"
            ) from error

        return OperationOut.of(operation)

    @app.get("/activities/{activity_id}/operations", response_model=list[OperationOut])
    def pull(activity_id: str, after: int = 0, caller: User = authenticated) -> list[OperationOut]:
        """Cosa mi sono perso da [after] in poi.

        Dieci minuti offline sono dieci righe da rileggere, non uno stato da
        confrontare campo per campo.

        **A un rifugio ne esce meno** (D198). Il filtro sta qui e non nella
        schermata del rifugio: nascondere un campo nell'app lascerebbe questa
        stessa `GET`, scritta a mano, a restituire il log intero (S1).
        """
        if not database.is_participant(activity_id, caller.user_id):
            raise _not_found(activity_id)
        # Chi **non** ha il ruolo Utente legge solo da rifugio (spec ruoli).
        if not has_user_role(caller.email, database) and not database.is_refuge_member(
            activity_id, caller.user_id
        ):
            raise _not_found(activity_id)

        history = database.since(activity_id, after_seq=after)

        # Quanto c'era **prima** di potare, che e' quel che vale come consegna
        # (D202): a un rifugio il filtro toglie delle righe (D198), e aspettare
        # che riceva anche quelle terrebbe aperto per sempre un canale che gli
        # ha gia' dato tutto quel che gli spetta. Si legge qui perche' dopo il
        # filtro l'informazione non c'e' piu'.
        reached = max((o.seq for o in history), default=0)

        # Chi legge da rifugio lo dice **il tag con cui e' stato chiamato**
        # (spec ruoli): il registro, non un campo che il client dichiara (S1).
        # La stessa mail chiamata col suo `@usertag` e' una persona.
        #
        # L'autore fa eccezione a se stesso: un rifugio che ha aperto un canale
        # suo ne legge tutto: potarlo gli nasconderebbe le sue stesse righe.
        shared = database.shared(activity_id)
        if database.is_refuge_member(activity_id, caller.user_id) and (
            shared is None or shared.author_id != caller.user_id
        ):
            history = for_refuge(history)

        # **La ricevuta di consegna** (D202): chi ha chiesto ha ricevuto, e da
        # qui il server sa fin dove. Quando ogni destinatario ha preso tutto, il
        # canale ha finito il suo mestiere e `purge_delivered` lo chiude.
        if reached:
            database.delivered(
                activity_id,
                user_id=caller.user_id,
                up_to_seq=reached,
                now=clock(),
            )

        return [OperationOut.of(o) for o in history]

    return app


def _midnight(day: datetime) -> datetime:
    """Il giorno senza l'ora, che e' la chiave del conteggio (D201).

    **La data e non l'istante**: chi attacca alle 5 e chi alle 7 dello stesso
    giorno si incontrano in parete, e tenerli separati per due ore vorrebbe
    dire non contare mai niente. L'ora d'attacco pesa altrove, con la sua
    tolleranza.

    Il fuso si **tiene** e non si converte: chi manda dichiara *il suo* giorno
    in montagna, e spostarlo su UTC farebbe scivolare al giorno prima chi parte
    alle due di notte — cioe' proprio le cordate che partono presto.
    """
    return datetime(day.year, day.month, day.day, tzinfo=day.tzinfo)


def _session(auth: Auth, user: User, now: datetime, settings: Settings, store: Store) -> SessionOut:
    return SessionOut(
        token=auth.open_session(user, now),
        user_id=user.user_id,
        user_tag=user.user_tag,
        account_kind=_kind_of(user.email, settings, store),
        tag_confirmed=_tag_confirmed(user, store),
        roles=_roles_out(user, settings, store),
    )


def _tag_confirmed(user: User, store: Store) -> bool:
    """Il tag e' scelto, **o non c'e' da sceglierne uno** (spec ruoli).

    Chi non ha il ruolo Utente non ha un `@usertag` da scegliere: falso, l'app
    di oggi glielo chiederebbe, e `PUT /me/tag` gli risponde 403.
    """
    return user.tag_confirmed or not has_user_role(user.email, store)


def _roles_out(user: User, settings: Settings, store: Store) -> list[RoleOut]:
    """I ruoli sul filo. **In prova** (D211) `force_roles` li sostituisce."""
    if settings.force_roles is not None:
        tags = {"user": user.user_tag}
        return [RoleOut(role=r, tag=tags.get(r, user.user_tag)) for r in settings.force_roles]
    return [RoleOut(role=r.role, tag=r.tag) for r in roles_of(user, store)]


def _kind_of(email: str, settings: Settings, store: Store) -> str:
    """Che tipo di account spetta a questa casella (D210).

    I registri sono l'unica prova: chi entra con la posta a cui e' intestato un
    `@rifTag` **e' quel rifugio**, chi entra con quella di un'azienda
    registrata **e' quell'azienda** (D454a), e chiunque altro e' una persona.
    Il tipo non si chiede a chi entra — glielo si dice.

    **Il rifugio vince, se una casella fosse in tutti e due**: non e' un caso
    previsto, ma una risposta stabile e' meglio di una che dipende dall'ordine
    con cui si guarda — e fra i due e' il rifugio ad avere schermate che
    scrivono, mentre un'azienda che ricadesse su `user` pubblica e basta.

    **Salvo in prova** (D211): con `FOUR_MONKEYS_FORCE_ROLES` il tipo viene
    dai ruoli imposti, con lo stesso ordine (rifugio, azienda, utente). Vale
    solo a `dev_mode` acceso, e a garantirlo e' `settings_from_env`.
    """
    if settings.force_roles is not None:
        for kind in ("refuge", "company"):
            if kind in settings.force_roles:
                return kind
        return "user"
    if is_refuge_email(email, store):
        return "refuge"
    return "company" if company_tag_for_email(email, store) is not None else "user"


def _debug_out(overview: DebugOverview) -> DebugOverviewOut:
    return DebugOverviewOut(
        generated_at=overview.generated_at,
        users=[
            DebugUserOut(
                user_id=user.user_id,
                user_tag=user.user_tag,
                email=user.email,
                created_at=user.created_at,
                active_sessions=user.active_sessions,
            )
            for user in overview.users
        ],
        activities=[
            DebugActivityOut(
                activity_id=activity.activity_id,
                author_tag=activity.author_tag,
                created_at=activity.created_at,
                expires_at=activity.expires_at,
                revoked_at=activity.revoked_at,
                return_deadline=activity.return_deadline,
                last_status=activity.last_status,
                member_count=activity.member_count,
                operation_count=activity.operation_count,
            )
            for activity in overview.activities
        ],
        recent_operations=[
            DebugOperationOut(
                activity_id=operation.activity_id,
                seq=operation.seq,
                kind=operation.kind,
                actor_tag=operation.actor_tag,
                created_at=operation.created_at,
                payload_keys=list(operation.payload_keys),
            )
            for operation in overview.recent_operations
        ],
        active_sessions=overview.active_sessions,
    )


def _refused(
    activity_id: str,
    caller: User,
    body: OperationIn,
    why: str,
) -> None:
    """Perche' un'operazione non e' stata scritta (D253).

    Il rifiuto e' sempre stato un 403 o un 404 e basta: dall'altra parte del
    filo un'operazione vietata, un canale scaduto e un identificatore sbagliato
    si leggono tutti come "non arriva niente". Chi ha due telefoni in mano e
    guarda un cerchio che resta giallo non ha nessun modo di distinguerli.

    `WARNING` e non `INFO`, e **fuori da `dev_mode`**: un rifiuto e' quel che
    si vuole trovare cercando, e a differenza del transito non nomina chi
    chiede cosa in continuazione — nasce solo quando qualcosa e' andato storto.
    """
    log.warning(
        "operazione rifiutata: %s da @%s su %s — %s (soggetto: %s)",
        body.kind,
        caller.user_tag,
        activity_id,
        why,
        body.subject_id or "nessuno",
    )


def _is_loopback(request: Request) -> bool:
    """`X-Forwarded-For` non si legge: il proxy locale non e' attendibile qui."""
    if request.client is None:
        return False
    try:
        return ip_address(request.client.host).is_loopback
    except ValueError:
        return False


def _deliver(
    settings: Settings,
    email: str,
    token: str,
    request: Request,
    *,
    subject: str = "Il tuo accesso a 4Monkeys",
    field_hint: str = 'il campo "Gettone" dell\'app',
    ttl_minutes: int = 15,
    lead: str | None = None,
) -> None:
    """Recapita il magic link.

    In sviluppo finisce nel log, che e' l'unico posto dove ha senso quando il
    server sta sul portatile di chi lo sta scrivendo (D68). **Fuori da li' non
    si recapita affatto** finche' non c'e' un SMTP configurato: scrivere un
    gettone d'accesso in un log di produzione sarebbe regalarlo a chiunque
    legga i log, e fallire rumorosamente e' meglio che riuscire di nascosto.

    **`subject`/`field_hint`/`ttl_minutes` esistono per la console** (D521):
    stesso recapito, testo diverso — un link da 5 minuti detto «vale 15
    minuti» manderebbe a riprovare un gettone gia' scaduto. `lead` e' la frase
    prima del segreto: quella del codice per l'app (D686); assente, quella del
    gettone, che resta della console.
    """
    if lead is None:
        lead = f"Incolla questo gettone in {field_hint}"
    if settings.dev_mode:
        # Un blocco e non una riga. La riga c'era gia' e non si trovava: esce
        # su stderr senza prefisso di livello, in mezzo alle `INFO:` di uvicorn,
        # e chi la cerca sta guardando il telefono con l'app aperta. Il gettone
        # e' l'unica cosa che serve, quindi sta da solo su una riga sua, pronto
        # da selezionare.
        del request
        log.warning(
            "\n"
            "+------------------------- MAGIC LINK -------------------------+\n"
            "  per: %s\n"
            "\n"
            "  %s:\n"
            "\n"
            "%s\n"
            "\n"
            "  vale %d minuti, una volta sola\n"
            "+--------------------------------------------------------------+",
            email,
            lead,
            token,
            ttl_minutes,
        )
        return

    if not settings.smtp_host:
        # **Fallire rumorosamente e' meglio che riuscire di nascosto.** Nessun
        # `catch` silenzioso: chi chiede un link a `dev_mode` spento senza SMTP
        # configurato deve vederlo nel log, non credere che sia partito.
        # Senza l'indirizzo (D638): il log di processo non e' un registro di chi entra.
        log.error("magic link non recapitato: nessun SMTP configurato")
        return

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = settings.smtp_from
    message["To"] = email
    message.set_content(
        f"{lead} per accedere:\n\n"
        f"{token}\n\n"
        f"Vale {ttl_minutes} minuti, una volta sola. "
        "Se non l'hai chiesto tu, ignora questo messaggio."
    )

    # 465 e' TLS implicito fin dalla connessione (nessun `starttls()`); ogni
    # altra porta (587, 25) parla in chiaro e passa a TLS con `starttls()`.
    smtp_class = smtplib.SMTP_SSL if settings.smtp_port == 465 else smtplib.SMTP

    try:
        # 10s: gira dopo la risposta (D639), ma un SMTP irraggiungibile non deve
        # tenere occupato un thread del pool piu' a lungo di cosi'.
        with smtp_class(settings.smtp_host, settings.smtp_port, timeout=10) as smtp:
            if smtp_class is smtplib.SMTP:
                smtp.starttls()
            if settings.smtp_user:
                smtp.login(settings.smtp_user, settings.smtp_password)
            smtp.send_message(message)
    except OSError:
        # Un fallimento di rete e' uno stato esplicito nel log, non un'eccezione
        # che risale fino al chiamante: la risposta a `/auth/magic-link` resta
        # identica che l'invio riesca o no, per non dire chi e' iscritto
        # (auth.py, punto (c)) — un 500 qui sarebbe un segnale che l'indirizzo
        # esiste davvero.
        log.exception("magic link: invio SMTP fallito")  # senza l'indirizzo (D638)


def _login_locked() -> HTTPException:
    """Indirizzo chiuso finche' l'Admin non lo riapre (D708).

    `login_locked` nel `detail` separa questo 429 da quello che si riprova:
    il telefono dice a chi scrivere invece di «riprova piu' tardi».
    """
    return HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail="login_locked",
    )


def _unauthorised() -> HTTPException:
    """Un solo errore per ogni motivo di rifiuto.

    Distinguere "gettone inesistente" da "gettone scaduto" aiuta chi prova, non
    chi entra.
    """
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="credenziale non valida",
        headers={"WWW-Authenticate": "Bearer"},
    )


def _forbidden() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="solo l'autore puo' farlo",
    )


def _not_found(activity_id: str) -> HTTPException:
    """404 anche quando l'attivita' esiste ma non e' tua.

    403 direbbe "esiste, ma non e' affar tuo", e permetterebbe di scoprire
    quali attivita' esistono provando identificatori. Non e' una gran perdita
    di chiarezza: per chi non partecipa, non esiste davvero.
    """
    del activity_id
    return HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail="attivita' non condivisa con te",
    )
