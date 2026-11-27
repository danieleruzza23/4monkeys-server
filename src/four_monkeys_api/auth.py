"""Come si entra: Google OIDC e codice a 6 cifre via email (D69, D686).

**Nessuna password, in nessun punto del prodotto.** Non e' una comodita': toglie
di mezzo una classe intera di incidenti — credential stuffing, riuso fra siti,
reset da proteggere, una tabella che diventa un bersaglio — invece di mitigarla.

Un punto che cambia il peso di tutto il resto: in un'architettura local-first
**l'account non e' la fonte di verita'**. Chi perde l'accesso non perde i propri
dati, che stanno sul telefono. Per questo la sessione puo' essere severa senza
essere crudele: scade, si revoca, si rifa'.

Tre scelte che vale la pena non lasciare implicite.

*(a)* **Gettoni opachi, non JWT.** Un JWT vale finche' non scade e non si puo'
revocare senza tenere comunque una lista lato server — cioe' senza rinunciare
al motivo per cui lo si era scelto. Qui il gettone e' un numero casuale che non
dice niente di suo, e la lista lato server c'e' e basta.

*(b)* **Si conserva l'impronta, non il gettone.** Un dump del database non deve
permettere a nessuno di entrare come qualcun altro. Per le sessioni e' SHA-256
senza sale: il segreto ha 256 bit, non c'e' dizionario da cui difendersi. **Il
codice email no** (D686): 10^6 valori si rovesciano da un'impronta in un
istante, quindi si conserva un HMAC con una chiave che sta nell'ambiente, non
nel database.

*(c)* **Chi chiede un codice riceve sempre la stessa risposta**, che l'email
esista o no. Altrimenti la pagina di accesso diventa uno strumento per sapere
chi e' iscritto.

*(d)* **Il codice vale solo insieme alla sua email**, e muore dopo
`LOGIN_CODE_ATTEMPTS` errori su quell'email (D686). Da solo, con migliaia di
codici vivi, uno a caso aprirebbe qualcuno.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from . import parameters
from .config import MAGIC_LINK_GLOBAL_MAX
from .parameters import MAGIC_LINK_GLOBAL_MAX as MAGIC_LINK_GLOBAL_MAX_KEY
from .roles import is_registry_tag
from .store import Redeemed, Store, User

#: Quanto dura una sessione. Local-first: perderla costa un accesso, non i dati.
SESSION_TTL = timedelta(days=30)

#: Quanto vive un magic link. Corto per costruzione: e' un segreto che viaggia
#: dentro una casella di posta, cioe' fuori dal nostro controllo.
MAGIC_LINK_TTL = timedelta(minutes=15)

#: Tetto ai magic link per email, e la finestra su cui si conta. Senza, il
#: server diventa il modo piu' comodo per riempire la posta di qualcun altro.
MAGIC_LINK_MAX = 3
MAGIC_LINK_WINDOW = timedelta(minutes=15)

#: Quanti codici sbagliati per email prima che i suoi codici vivi smettano di
#: aprire (D686). Su un indirizzo, con 3 codici vivi e 6 cifre: 1 su ~66.000
#: per finestra. Chi sparge i tentativi su molti indirizzi lo ferma
#: `LOGIN_CODE_FAILURES_SEED` (D687) e, prima, il limite per IP di Cloudflare.
LOGIN_CODE_ATTEMPTS = 5

#: Il formato del codice finche' la console tace: 6 cifre (D686, D687).
LOGIN_CODE_FORMAT_SEED = 2

#: Codici sbagliati in `MAGIC_LINK_WINDOW`, tutti gli indirizzi insieme, oltre
#: i quali l'accesso per email risponde 429 a tutti finche' la finestra scorre
#: (D687); Google resta aperto. Pari al tetto globale dei codici chiesti (2000,
#: D613): un refuso per ogni codice in viaggio non chiude niente. **Il prezzo,
#: con 6 cifre e 3 codici vivi per indirizzo: 2000 x 3 / 10^6 = 0,6% per
#: finestra, ~44% al giorno sotto attacco continuo.** Con 8 cifre ~0,6% al
#: giorno, con 8 alfanumerici trascurabile: il formato si cambia dalla console.
LOGIN_CODE_FAILURES_SEED = 2000

#: Gli unici emittenti che Google usa per gli ID token.
GOOGLE_ISSUERS = frozenset({"accounts.google.com", "https://accounts.google.com"})


class AuthError(Exception):
    """Credenziale rifiutata.

    Un solo tipo per tutti i motivi: il chiamante non deve poter distinguere
    "gettone inesistente" da "gettone scaduto" da "firma sbagliata". Distinguere
    aiuta chi prova, non chi entra.
    """


class TooManyRequests(Exception):
    """Troppi codici per la stessa email, o troppi errori di tutti (D687)."""


class LoginLocked(TooManyRequests):
    """L'indirizzo e' chiuso finche' l'Admin non lo riapre (D702, D708).

    Non dice niente su chi e' iscritto: la scala vale per ogni indirizzo che
    ha chiesto codici, noto o no (D80).
    """


def token_hash(token: str) -> str:
    """L'impronta con cui un gettone si conserva e si cerca.

    Anche il confronto passa da qui: si cerca per impronta invece di confrontare
    stringhe, e la ricerca per chiave primaria non ha un tempo che dipende da
    quanti caratteri iniziali corrispondono.
    """
    return hashlib.sha256(token.encode()).hexdigest()


def new_token() -> str:
    """Un segreto da 256 bit, in forma leggibile da un URL."""
    return secrets.token_urlsafe(32)


def new_code(format: int = LOGIN_CODE_FORMAT_SEED) -> str:
    """Un codice d'accesso nel formato [format] (`parameters.CODE_FORMATS`)."""
    alphabet, length = parameters.CODE_FORMATS[format]
    if alphabet is None:
        return new_token()
    return "".join(secrets.choice(alphabet) for _ in range(length))


#: Le lettere che a occhio si scambiano per cifre, nel verso dell'alfabeto.
_LOOKALIKES = str.maketrans({"O": "0", "I": "1", "L": "1"})


def normalise_code(format: int, raw: str) -> str:
    """Quel che si e' scritto, ridotto alla forma con cui il codice e' nato.

    Spazi, trattini e a capo incollati con il codice si tolgono. Il gettone
    distingue maiuscole e minuscole; l'alfanumerico no, e legge O come 0 e
    I, L come 1 (l'alfabeto non le ha).
    """
    alphabet, _ = parameters.CODE_FORMATS[format]
    if alphabet is None:
        return "".join(raw.split())
    if alphabet == parameters.ALNUM:
        raw = raw.upper().translate(_LOOKALIKES)
    return "".join(ch for ch in raw if ch in alphabet)


def code_hash(key: bytes, email: str, code: str) -> str:
    """L'impronta di un codice, legata alla sua email e alla chiave del server."""
    return hmac.new(key, f"{email}:{code}".encode(), hashlib.sha256).hexdigest()


@dataclass(frozen=True, slots=True)
class GoogleIdentity:
    """Cosa Google dice di chi sta entrando."""

    email: str
    email_verified: bool
    audience: str
    issuer: str
    expires_at: datetime


class Auth:
    """Le regole d'accesso. Il deposito e' [Store], la politica sta qui."""

    def __init__(
        self,
        store: Store,
        *,
        google_client_id: str | None = None,
        magic_link_global_max: int = MAGIC_LINK_GLOBAL_MAX,
        login_code_key: bytes | None = None,
    ) -> None:
        self._store = store
        self._google_client_id = google_client_id
        self._magic_link_global_max = magic_link_global_max
        # Senza chiave, una del processo: i codici non sopravvivono a un
        # riavvio. Va bene solo dove non partono email (`create_app`).
        self._login_code_key = login_code_key or secrets.token_bytes(32)

    # --- sessioni ---------------------------------------------------------

    def open_session(self, user: User, now: datetime) -> str:
        """Apre una sessione e restituisce il gettone **in chiaro, una volta sola**.

        Da qui in poi il server ne ha solo l'impronta e non e' piu' in grado di
        ripeterlo. E' voluto: un gettone che il server sa ridire e' un gettone
        che il server puo' farsi rubare due volte.
        """
        token = new_token()
        self._store.create_session(
            token_hash=token_hash(token),
            user_id=user.user_id,
            now=now,
            expires_at=now + SESSION_TTL,
        )
        return token

    def user_for(self, token: str, now: datetime) -> User:
        """Chi sta facendo la richiesta. Solleva se il gettone non vale piu'.

        Chiamata a **ogni** richiesta, non una volta al login: S1 dice che
        l'autorizzazione sta sul server e si verifica ogni volta.
        """
        user = self._store.session_user(token_hash(token), now)
        if user is None:
            raise AuthError("sessione non valida")
        return user

    def close_session(self, token: str) -> None:
        self._store.revoke_session(token_hash(token))

    # --- magic link -------------------------------------------------------

    def request_magic_link(self, email: str, now: datetime, format: int | None = None) -> str:
        """Crea un codice monouso e lo restituisce **da consegnare via email**.

        [format] assente: quello della console (`code_format`).

        Restituirlo al chiamante e non spedirlo qui dentro e' deliberato: chi
        chiama decide come recapitarlo — SMTP in produzione, il log in sviluppo
        — e questa funzione resta verificabile senza toccare una casella di
        posta. Chi lo riceve deve **mandarlo all'indirizzo, mai rispondere con
        esso**: altrimenti il link non prova piu' niente.
        """
        normalised = normalise_email(email)
        # Chiuso dopo troppi errori (D702): lo stesso 429 del tetto per email;
        # a chiusura permanente un 429 suo, perche' riprovare non serve (D708).
        if self._store.login_locked(normalised, now):
            if self._store.login_locked_until_unlocked(normalised):
                raise LoginLocked(normalised)
            raise TooManyRequests(normalised)

        since = now - MAGIC_LINK_WINDOW
        if self._store.magic_links_since(normalised, since) >= MAGIC_LINK_MAX:
            raise TooManyRequests(normalised)
        # La console vince sul seme dell'ambiente (D614), letta a ogni richiesta:
        # alzarla o abbassarla durante un'inondazione vale subito.
        cap = self._store.platform_parameter(MAGIC_LINK_GLOBAL_MAX_KEY)
        if cap is None:
            cap = self._magic_link_global_max
        if self._store.pending_magic_links_since(since) >= cap:
            raise TooManyRequests(normalised)

        if format is None:
            format = self.code_format()
        code = new_code(format)
        self._store.create_magic_link(
            code_hash=code_hash(self._login_code_key, normalised, code),
            email=normalised,
            now=now,
            expires_at=now + MAGIC_LINK_TTL,
            format=format,
        )
        return code

    def code_format(self) -> int:
        """Il formato dei codici nuovi: la console, o il seme (D687)."""
        written = self._store.platform_parameter(parameters.LOGIN_CODE_FORMAT)
        if written in parameters.CODE_FORMATS:
            return written
        return LOGIN_CODE_FORMAT_SEED

    def redeem_magic_link(self, email: str, code: str, now: datetime) -> User:
        """Consuma il codice e apre l'identita' corrispondente, creandola se serve.

        Email sconosciuta, codice sbagliato, scaduto o bruciato: lo stesso
        [AuthError] (punto (c)). Quel che si e' scritto si riduce al formato
        di ogni codice vivo (`normalise_code`). Troppi errori di tutti in
        `MAGIC_LINK_WINDOW`, o indirizzo chiuso (D702): [TooManyRequests]
        senza provare (D687).
        """
        normalised = normalise_email(email)
        key = self._login_code_key

        def matches(format: int, stored: str) -> bool:
            if format not in parameters.CODE_FORMATS:
                return False
            given = code_hash(key, normalised, normalise_code(format, code))
            return hmac.compare_digest(stored, given)

        cap = self._store.platform_parameter(parameters.LOGIN_CODE_FAILURES_MAX)
        result = self._store.redeem_magic_link(
            email=normalised,
            matches=matches,
            now=now,
            max_attempts=LOGIN_CODE_ATTEMPTS,
            failures_since=now - MAGIC_LINK_WINDOW,
            failures_max=LOGIN_CODE_FAILURES_SEED if cap is None else cap,
        )
        if result is Redeemed.throttled:
            if self._store.login_locked_until_unlocked(normalised):
                raise LoginLocked(normalised)
            raise TooManyRequests("codici sbagliati")
        if result is not Redeemed.ok:
            raise AuthError("codice non valido")
        return self.user_for_email(normalised, now)

    # --- Google -----------------------------------------------------------

    def accept_google(self, identity: GoogleIdentity, now: datetime) -> User:
        """Controlla cosa Google ha detto, e apre l'identita' corrispondente.

        I tre controlli non sono formalita'. **`aud`**: un ID token valido
        emesso per un'altra applicazione e' comunque un token valido, e
        accettarlo vorrebbe dire far entrare chiunque possieda un'app Google.
        **`iss`**: dice che a firmarlo e' stato Google. **`exp`**: un token
        scaduto e' un token che qualcuno ha tenuto da parte.
        """
        if self._google_client_id is None:
            raise AuthError("accesso con Google non configurato")
        if identity.audience != self._google_client_id:
            raise AuthError("token emesso per un'altra applicazione")
        if identity.issuer not in GOOGLE_ISSUERS:
            raise AuthError("emittente non riconosciuto")
        if identity.expires_at <= now:
            raise AuthError("token scaduto")
        if not identity.email_verified:
            # Un'email non verificata non prova niente su chi la possiede:
            # accettarla vorrebbe dire far entrare chiunque la sappia scrivere.
            raise AuthError("email non verificata da Google")

        return self.user_for_email(identity.email, now)

    # --- identita' --------------------------------------------------------

    def user_for_email(self, email: str, now: datetime) -> User:
        """L'identita' che corrisponde a questa email, creandola al primo accesso."""
        normalised = normalise_email(email)
        existing = self._store.user_by_email(normalised)
        if existing is not None:
            return existing

        # Spec ruoli: il tag del rifugio vive nel registro, non sulla persona.
        # Chi e' un rifugio entra come chiunque altro, con un tag suo; il
        # rifugio lo trova `refuge_user`, dal registro alla mail.
        return self._store.create_user(
            user_id=str(uuid.uuid4()),
            email=normalised,
            user_tag=self._free_tag(normalised, now),
            now=now,
        )

    def _free_tag(self, email: str, now: datetime) -> str:
        """Un posto dove stare finche' l'utente non chiede il suo (D145).

        Derivato dall'email ma **senza il dominio**, e con un suffisso casuale
        quando e' gia' preso: due `mario.rossi@` di provider diversi non devono
        litigare, e nessuno deve poter dedurre l'indirizzo di qualcun altro
        leggendo il tag.

        Non e' piu' il tag di nessuno: appena l'app trova campo manda quello
        scritto nel profilo (`PUT /me/tag`), e questo sparisce. Resta perche' la
        colonna e' `NOT NULL UNIQUE` dal primo giorno, e un'identita' senza tag
        non saprebbe stare in nessuna delle interrogazioni che ci sono.

        **Trattino basso e non trattino**: `[a-z0-9_]` e' il formato, e il `-`
        di prima produceva tag che l'app stessa rifiutava.
        """
        base = "".join(c for c in email.split("@")[0].lower() if c.isalnum()) or "utente"
        base = base[:15]

        # **Mai un tag di registro** (spec ruoli): `rifbrioschi@example.com`
        # ne ricaverebbe il tag del rifugio. Ne' un tag a riposo (D698).
        if (
            self._store.user_by_tag(base) is None
            and not is_registry_tag(base, self._store)
            and not self._store.tag_resting(base, now)
        ):
            return base
        while True:
            candidate = f"{base[:10]}_{secrets.token_hex(2)}"
            if self._store.user_by_tag(candidate) is None and not self._store.tag_resting(
                candidate, now
            ):
                return candidate


def normalise_email(email: str) -> str:
    """Spazi via e minuscole.

    Il dominio non fa distinzione fra maiuscole e minuscole, e trattare
    `Mario@Example.com` e `mario@example.com` come due persone creerebbe due
    account per chi ne voleva uno. La parte locale in teoria potrebbe
    distinguerle; in pratica nessun provider lo fa, e il danno di sbagliare da
    quel lato e' molto minore.
    """
    return email.strip().lower()
