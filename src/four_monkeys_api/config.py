"""Configurazione, che vuol dire: cosa **non** sta nel repository (S8).

Niente segreti versionati, nemmeno di sviluppo. Tutto arriva dall'ambiente, con
un prefisso che rende evidente di chi sono le variabili quando ce ne sono di
altri progetti sulla stessa macchina. `.env.example` documenta i nomi e non
contiene valori.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

log = logging.getLogger(__name__)

#: Tetto ai magic link **non ancora usati**, tutti gli indirizzi insieme, nella
#: stessa finestra (R91, D613). Il tetto per email non ferma chi cambia
#: indirizzo a ogni richiesta. Un link usato si cancella, quindi conta solo
#: quel che nessuno ha riscattato. Toccato il tetto il magic link si ferma per
#: tutti finche' la finestra scorre; Google resta aperto.
#:
#: **2000 regge un'app europea diffusa** (~1 milione di utenti al mese: con
#: sessioni di 30 giorni ~800 accessi via email nel quarto d'ora di punta, piu'
#: margine per i picchi). **Il vincolo: tetto x 96 ≤ quota giornaliera SMTP**,
#: o un'inondazione esaurisce la quota prima del tetto e ferma la posta a tutti.
#: Si cambia da `FOUR_MONKEYS_MAGIC_LINK_GLOBAL_MAX`.
MAGIC_LINK_GLOBAL_MAX = 2000

PREFIX = "FOUR_MONKEYS_"

#: Il file da cui si leggono le variabili quando non sono gia' nell'ambiente.
#: Ignorato da git (S8): quel che c'e' dentro resta sulla macchina di chi
#: sviluppa. `.env.example` accanto documenta i nomi.
ENV_FILE = ".env"


def read_env_file(path: Path) -> dict[str, str]:
    """Legge un `.env` elementare: `NOME=valore`, righe vuote e `#` ignorati.

    A mano e senza `python-dotenv`, per la stessa ragione per cui la verifica
    dell'ID token passa da `urllib` invece che da `httpx`: una dipendenza in
    piu' in produzione va giustificata, e qui si tratta di quindici righe.

    Deliberatamente povero — niente `export`, niente interpolazione, niente
    virgolette multilinea. Un formato che fa poco e' un formato che si legge
    guardandolo, e questo file lo scrive una persona a mano una volta.
    """
    if not path.is_file():
        return {}

    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        name, _, value = stripped.partition("=")
        # Le virgolette attorno al valore si tolgono: chi le mette si aspetta
        # che delimitino, non che facciano parte dell'ID client.
        values[name.strip()] = value.strip().strip("\"'")
    return values


@dataclass(frozen=True, slots=True)
class Settings:
    #: Dove sta il database. In sviluppo un file accanto al progetto; `:memory:`
    #: nei test.
    database_path: str

    #: L'ID client OAuth di Google. **Non e' un segreto** — viaggia dentro
    #: l'app — ma e' cio' con cui si controlla `aud`, e senza non si entra.
    google_client_id: str | None

    #: In sviluppo il magic link finisce nel log invece che in una email.
    #: Fuori da qui sarebbe un modo di regalare accessi a chi legge i log.
    dev_mode: bool

    #: Con che tipo di account entrare, **qualunque sia la casella** (D211).
    #:
    #: `user` o `refuge`, e nient'altro; vuoto vuol dire "come sempre", cioe'
    #: il registro dei `@rifTag` (D196, D210). Serve a provare tutte e due le
    #: facce dell'app con **una sola** casella di posta, invece di doverne
    #: registrare una seconda per vedere la schermata del rifugio.
    #:
    #: **Vale solo con `dev_mode` acceso**, ed e' il punto: fuori da li'
    #: sarebbe un modo di dichiararsi rifugio scrivendolo nell'ambiente, cioe'
    #: esattamente quel che D196 impedisce tenendo il registro sul server. Il
    #: controllo sta in `settings_from_env`, cosi' non c'e' modo di costruire
    #: un `Settings` in produzione che lo abbia acceso per distrazione.
    #: Dove stanno i byte delle immagini della Vetrina (D455b).
    #:
    #: **Sul filesystem e non nel database**: un BLOB gonfierebbe ogni query
    #: che legge una riga di `showcase_items`, e quelle righe si leggono tutte
    #: insieme a ogni indice. Vuoto vuol dire **nessuna immagine servita**, non
    #: una cartella di ripiego: servire file da un percorso che nessuno ha
    #: dichiarato e' il modo di scoprire troppo tardi *quale* percorso era.
    showcase_images_path: str = ""

    #: Il clone di lavoro di Genesi-database per lo scarico delle vie c2c (D918).
    #: Vuoto: si rileva, non si scarica, e la console lo dice.
    genesi_path: str = ""
    #: La deploy key con scrittura sul solo Genesi-database (S8: fuori dal repo).
    genesi_ssh_key: str = ""

    #: I ruoli imposti a mano, solo a `dev_mode` acceso (D211, spec ruoli).
    force_roles: tuple[str, ...] | None = None

    #: Da quali origini un browser puo' chiamare il server (D276).
    #:
    #: **Elenco positivo, e vuoto vuol dire nessuna.** Il browser rifiuta da se'
    #: una richiesta verso un'altra origine se il server non la nomina, ed e'
    #: l'unica difesa che c'e' fra il web dell'Utente e una pagina qualunque
    #: che provi a ritirare buste dal computer di chi le apre. `*` non e'
    #: previsto: un elenco che comprende tutti non e' un elenco.
    #:
    #: Nessun `allow_credentials`: il gettone web viaggia nell'header
    #: `Authorization`, non in un cookie, e concedere le credenziali
    #: aggiungerebbe una superficie che nessuno usa.
    web_origins: tuple[str, ...] = ()

    #: Se la **prima foto** si mostri a chi sfoglia (ADR 0007).
    #:
    #: **Spento, e resta spento finche' non c'e' il Moderator che rimuove**
    #: (D56, R14). Le foto del match non dipendono da questo interruttore: non
    #: sono mai in vetrina, e non c'e' niente da moderare.
    #:
    #: **Un posto solo.** Il transito e la tabella ci sono gia', e la tentazione
    #: e' accendere la vetrina «tanto il codice c'e'»: avere facce pubbliche che
    #: nessuno puo' togliere e' quel che R14 chiama il difetto peggiore.
    #:
    #: ⚠️ **Spegne l'uscita, non il disegno**: da spento la foto **non esce
    #: dall'endpoint** — nascondere un pulsante non e' sicurezza (S1).
    community_photos_public: bool = False

    #: Dove si segnala una foto da togliere, e chi risponde (R14, L6).
    #:
    #: **Non e' un recapito di cortesia: e' la condizione della vetrina.** R14
    #: chiede che le foto entrino *insieme* alla procedura di rimozione, e il
    #: suo rischio residuo non e' il codice mancante ma **l'interruttore acceso
    #: per distrazione**. Finche' `apps/admin` non esiste, il canale di
    #: rimozione e' una persona che legge questo indirizzo: dichiararlo e'
    #: quel che distingue una vetrina presidiata da una che non lo e'.
    #:
    #: Vuoto e' lo stato normale, perche' la vetrina e' spenta. Accendere la
    #: vetrina lasciandolo vuoto **non e' una configurazione valida**: si veda
    #: `Settings.verify()`.
    moderation_contact: str = ""

    #: Il dominio per cui le passkey della console valgono (D366, S2).
    #:
    #: **E' cio' che rende una passkey resistente al phishing**: il browser
    #: firma includendo l'origine, e una pagina su un dominio diverso ottiene
    #: una firma che il server rifiuta. Sbagliarlo non produce un errore
    #: visibile — produce una console che accetta firme da dove non dovrebbe.
    #:
    #: Vuoto vuol dire **console spenta**, non console aperta: senza questo
    #: nessuno puo' registrare o usare una passkey, e nessuna sessione si apre.
    admin_rp_id: str = ""

    #: Tetto globale ai magic link non usati in 15 minuti (R91, D613).
    magic_link_global_max: int = MAGIC_LINK_GLOBAL_MAX

    #: L'origine esatta da cui la console viene servita (schema, host, porta).
    #:
    #: **Una sola, e senza barra finale.** Non un elenco: `web_origins` ne
    #: ammette piu' d'una perche' il web dell'Utente puo' stare in piu' posti,
    #: ma la console sta in **un posto solo** (D55, deploy separato) e ogni
    #: origine in piu' e' una pagina in piu' da cui una firma varrebbe.
    admin_origin: str = ""

    #: Il team di Cloudflare Access davanti alla console, senza schema
    #: (`<team>.cloudflareaccess.com`), e l'AUD dell'applicazione (D651).
    #:
    #: **Insieme o nessuno dei due.** A console accesa e `dev_mode` spento
    #: sono obbligatori: lo pretende `create_admin_app`, non questo `verify`,
    #: che vale anche per l'API dell'utente.
    admin_access_team_domain: str = ""
    admin_access_aud: str = ""

    #: L'host SMTP da cui recapitare il magic link fuori da `dev_mode` (D482).
    #:
    #: Vuoto vuol dire **nessun mittente configurato**: `_deliver()` fallisce
    #: rumorosamente invece di tentare una consegna silenziosa (S8, niente
    #: `catch` silenzioso su un fallimento di rete).
    smtp_host: str = ""

    smtp_port: int = 587

    smtp_user: str = ""

    #: **Il primo segreto vero di questo progetto** (S8): dall'ambiente, mai
    #: nel repository, mai in un log. `repr=False` perche' `Settings` e' un
    #: `dataclass` e il repr di default lo scriverebbe in chiaro dovunque
    #: qualcuno stampi o logghi l'oggetto intero.
    smtp_password: str = field(default="", repr=False)

    #: L'indirizzo che compare come mittente. Distinto da `smtp_user` perche'
    #: alcuni provider autenticano con un nome diverso da quello che spedisce.
    smtp_from: str = ""

    #: La chiave dell'HMAC dei codici d'accesso (D686, S8). **Obbligatoria con
    #: un SMTP**: senza, l'impronta di un codice a 6 cifre si rovescia da un
    #: dump del database. Vuota e senza SMTP i codici non escono dal server, e
    #: basta una chiave del processo. Almeno 32 caratteri.
    login_code_key: str = field(default="", repr=False)

    def verify(self) -> None:
        """Rifiuta le combinazioni che non stanno in piedi.

        **Il presidio dell'interruttore** (R14). Una vetrina di facce pubbliche
        senza nessuno che le sappia togliere e' quel che R14 chiama il difetto
        peggiore, e l'unico modo di arrivarci e' accendere una variabile senza
        pensare all'altra. Qui l'avvio si ferma: **un server mal configurato
        non parte**, invece di partire e servire facce che nessuno rimuove.

        Il verso conta. Vietare la foto e lasciar partire il server sarebbe la
        stessa scelta scritta al contrario, e sarebbe peggiore: il giorno in cui
        qualcuno accende la vetrina, nessuno se ne accorgerebbe.
        """
        if self.community_photos_public and not self.moderation_contact.strip():
            raise ValueError(
                f"{PREFIX}COMMUNITY_PHOTOS_PUBLIC e' acceso ma "
                f"{PREFIX}MODERATION_CONTACT e' vuoto: la vetrina delle foto "
                "non si accende senza un canale di rimozione dichiarato (R14)."
            )

        # **I due della console vanno insieme o nessuno dei due** (D366).
        # Dichiararne uno solo e' sempre un errore di configurazione, e i due
        # modi di sbagliare hanno esiti diversi: senza origine si accetterebbe
        # una firma da qualunque pagina, senza RP ID non si verificherebbe il
        # dominio. Il server non parte, invece di partire meta' sicuro.
        if bool(self.admin_rp_id.strip()) != bool(self.admin_origin.strip()):
            raise ValueError(
                f"{PREFIX}ADMIN_RP_ID e {PREFIX}ADMIN_ORIGIN si dichiarano "
                "insieme o nessuno dei due: una passkey senza origine attesa "
                "non e' resistente al phishing (S2, D366)."
            )

        if bool(self.admin_access_team_domain) != bool(self.admin_access_aud):
            raise ValueError(
                f"{PREFIX}ADMIN_ACCESS_TEAM_DOMAIN e {PREFIX}ADMIN_ACCESS_AUD si "
                "dichiarano insieme o nessuno dei due (D651)."
            )
        if "/" in self.admin_access_team_domain or ":" in self.admin_access_team_domain:
            raise ValueError(
                f"{PREFIX}ADMIN_ACCESS_TEAM_DOMAIN e' il solo host, senza "
                "https:// ne' barre: <team>.cloudflareaccess.com (D651)."
            )

        if self.admin_origin and self.admin_origin != self.admin_origin.rstrip("/"):
            # Una barra finale non e' un dettaglio estetico: l'origine che il
            # browser firma non ce l'ha, e il confronto fallirebbe **sempre**,
            # dando una console che rifiuta tutti senza dire perche'.
            raise ValueError(
                f"{PREFIX}ADMIN_ORIGIN non porta la barra finale: "
                "l'origine che il browser firma non ce l'ha."
            )

        # **Un mittente si dichiara per intero o non si dichiara** (D482): un
        # host senza indirizzo mittente (o viceversa) e' una configurazione a
        # meta', e partirebbe silenziosamente incapace di spedire.
        if bool(self.smtp_host) != bool(self.smtp_from):
            raise ValueError(
                f"{PREFIX}SMTP_HOST e {PREFIX}SMTP_FROM si dichiarano insieme o nessuno dei due."
            )

        if self.smtp_host and not self.login_code_key:
            raise ValueError(
                f"{PREFIX}SMTP_HOST vuole {PREFIX}LOGIN_CODE_KEY: i codici d'accesso "
                "che escono per email si conservano con una chiave (D686)."
            )
        if self.login_code_key and len(self.login_code_key) < 32:
            raise ValueError(f"{PREFIX}LOGIN_CODE_KEY ha almeno 32 caratteri (D686).")


def settings_from_env(env: Mapping[str, str] | None = None) -> Settings:
    """Le impostazioni, dall'ambiente e — se c'e' — dal file `.env`.

    **L'ambiente vince sul file.** Chi esporta una variabile a mano lo sta
    facendo per sovrascrivere quel che il file dice, di solito per provare una
    cosa al volo, e trovarsela ignorata sarebbe il modo piu' rapido di perdere
    mezz'ora.

    Passando [env] esplicitamente il file non si legge affatto: i test devono
    poter descrivere una configurazione senza che il `.env` di chi la esegue ci
    finisca dentro.
    """
    if env is not None:
        source: Mapping[str, str] = env
    else:
        source = {**read_env_file(Path.cwd() / ENV_FILE), **os.environ}

    dev_mode = source.get(f"{PREFIX}DEV_MODE", "").lower() in {"1", "true", "yes"}

    settings = Settings(
        database_path=source.get(f"{PREFIX}DB_PATH", "4monkeys.sqlite3"),
        google_client_id=source.get(f"{PREFIX}GOOGLE_CLIENT_ID") or None,
        showcase_images_path=source.get(f"{PREFIX}SHOWCASE_IMAGES_PATH", "").strip(),
        genesi_path=source.get(f"{PREFIX}GENESI_PATH", "").strip(),
        genesi_ssh_key=source.get(f"{PREFIX}GENESI_SSH_KEY", "").strip(),
        dev_mode=dev_mode,
        force_roles=_forced_roles(source, dev_mode=dev_mode),
        web_origins=_web_origins(source),
        community_photos_public=source.get(f"{PREFIX}COMMUNITY_PHOTOS_PUBLIC", "").lower()
        in {"1", "true", "yes"},
        moderation_contact=source.get(f"{PREFIX}MODERATION_CONTACT", "").strip(),
        admin_rp_id=source.get(f"{PREFIX}ADMIN_RP_ID", "").strip(),
        admin_origin=source.get(f"{PREFIX}ADMIN_ORIGIN", "").strip(),
        admin_access_team_domain=source.get(f"{PREFIX}ADMIN_ACCESS_TEAM_DOMAIN", "").strip(),
        admin_access_aud=source.get(f"{PREFIX}ADMIN_ACCESS_AUD", "").strip(),
        smtp_host=source.get(f"{PREFIX}SMTP_HOST", "").strip(),
        smtp_port=_smtp_port(source),
        smtp_user=source.get(f"{PREFIX}SMTP_USER", "").strip(),
        smtp_password=source.get(f"{PREFIX}SMTP_PASSWORD", ""),
        smtp_from=source.get(f"{PREFIX}SMTP_FROM", "").strip(),
        login_code_key=source.get(f"{PREFIX}LOGIN_CODE_KEY", "").strip(),
        magic_link_global_max=_magic_link_global_max(source),
    )
    settings.verify()
    return settings


def _magic_link_global_max(source: Mapping[str, str]) -> int:
    raw = source.get(f"{PREFIX}MAGIC_LINK_GLOBAL_MAX", "").strip()
    if not raw:
        return MAGIC_LINK_GLOBAL_MAX
    try:
        value = int(raw)
    except ValueError as error:
        raise ValueError(f"{PREFIX}MAGIC_LINK_GLOBAL_MAX non e' un numero: '{raw}'") from error
    if value < 1:
        raise ValueError(f"{PREFIX}MAGIC_LINK_GLOBAL_MAX vale almeno 1: '{raw}'")
    return value


def _smtp_port(source: Mapping[str, str]) -> int:
    raw = source.get(f"{PREFIX}SMTP_PORT", "").strip() or "587"
    try:
        return int(raw)
    except ValueError as error:
        raise ValueError(f"{PREFIX}SMTP_PORT non e' un numero: '{raw}'") from error


def _web_origins(source: Mapping[str, str]) -> tuple[str, ...]:
    """Le origini ammesse, separate da virgola (D276).

    **Non assente e aperto a tutti, ma assente e chiuso**: un server senza la
    variabile non serve nessun browser, e la pagina dice che il server non
    risponde. E' il verso giusto dei due: l'altro renderebbe il giorno del
    deploy indistinguibile da quello dello sviluppo, e nessuno noterebbe che
    l'API sta rispondendo a chiunque.
    """
    raw = source.get(f"{PREFIX}WEB_ORIGINS", "")
    origins = tuple(part.strip().rstrip("/") for part in raw.split(",") if part.strip())
    if "*" in origins:
        # Si toglie e si dice: chi l'ha scritto voleva "tutti", e ottenere in
        # silenzio "solo l'origine che si chiama asterisco" sarebbe peggio.
        log.warning("FOUR_MONKEYS_WEB_ORIGINS: '*' non e' un'origine, ignorato (D276)")
        origins = tuple(origin for origin in origins if origin != "*")
    return origins


def _forced_roles(source: Mapping[str, str], *, dev_mode: bool) -> tuple[str, ...] | None:
    """I ruoli imposti a mano (es. `user,company`), per provare (D211).

    **`dev_mode` spento: ignorata e detto**, non e' negoziabile: altrimenti
    dichiararsi rifugio sarebbe una riga d'ambiente e i registri smetterebbero
    di essere l'unica prova. Valori fuori da `user|refuge|company`: ignorata e
    detto (una variabile che sembra accesa e non fa niente e' mezz'ora persa).
    """
    raw = source.get(f"{PREFIX}FORCE_ROLES", "").strip().lower()
    if not raw:
        return None

    if not dev_mode:
        log.warning("%sFORCE_ROLES ignorata: vale solo con %sDEV_MODE acceso", PREFIX, PREFIX)
        return None

    roles = tuple(part.strip() for part in raw.split(",") if part.strip())
    if not roles or any(role not in {"user", "refuge", "company"} for role in roles):
        log.warning(
            "%sFORCE_ROLES=%r: ammessi solo user, refuge, company: ignorata",
            PREFIX,
            raw,
        )
        return None

    log.warning("ruoli imposti a %r per tutti: e' una prova, non un accesso", roles)
    return roles
