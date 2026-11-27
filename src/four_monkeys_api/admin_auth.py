"""Come un operatore ottiene una sessione di console (D409, attua S2, S3, S7).

La guardia di `admin.py` sa riconoscere un ruolo; qui si decide **chi puo'
presentarsene uno**. Sono due cose separate apposta: chi autorizza non deve
sapere come si e' entrati, o cambiare il modo di entrare vorrebbe dire toccare
ogni regola di autorizzazione.

Quattro scelte che vale la pena non lasciare implicite.

*(a)* **Il magic link e' il primo fattore, e da solo non basta.** S2 chiede una
2FA resistente al phishing, e un link in una casella di posta non lo e': chi ha
la posta ha la console. Qui il link c'e' e apre una sessione **solo se la
seconda prova e' arrivata**; finche' la passkey non e' scritta, la seconda prova
non esiste e `open_session` **rifiuta**. Non e' un ripiego temporaneo lasciato
aperto: e' una porta chiusa che dice di esserlo, ed e' l'opposto di una porta
che sembra chiusa. Un accesso a un fattore solo che «per ora va bene» e' il modo
in cui S2 diventerebbe una riga di documentazione.

*(b)* **Chi non e' operatore riceve la stessa risposta di chi lo e'.** Come per
i magic link dell'app (D69), e per una ragione piu' grave: qui la domanda
«questo indirizzo e' un Admin?» ha una risposta che vale un elenco di bersagli,
ed e' esattamente cio' che serve a chi prepara un phishing (R17, B3).

*(c)* **Entrare non crea niente.** `auth.py` apre l'identita' al primo accesso,
perche' chiunque puo' essere un utente. Qui l'operatore deve **esistere gia'**
(S3): se accedere creasse, il primo che indovina l'indirizzo giusto si
insedierebbe da solo.

*(d)* **Ogni accesso passa nel registro, riuscito o no**, ed e' la sola traccia
che un tentativo lascia: sono i rifiuti a disegnare un attacco in corso, non i
successi. ⚠️ **Con un limite, e va detto**: si registra da `open_session`, che
sa **chi** sta entrando. Un link inventato o scaduto non nomina nessuno, quindi
**non produce una riga** — annotarlo vorrebbe dire un registro di indirizzi che
hanno bussato, cioe' l'elenco che *(b)* esiste per non tenere. Quel che qui non
si vede si vede davanti all'applicazione, nei log di rete.
"""

from __future__ import annotations

import sqlite3
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from .admin import ADMIN_SESSION_TTL, AdminRole, Operator, Power
from .auth import new_token, normalise_email, token_hash
from .store import Store

#: Quanto vive il link che apre la console.
#:
#: **Cinque minuti contro i quindici dell'app.** E' il tempo di passare dalla
#: posta al browser avendo gia' deciso di entrare, non quello di accorgersi
#: domani di aver ricevuto un messaggio. Un link per la console che aspetta in
#: una casella e' il bersaglio piu' comodo che questo server possa produrre.
ADMIN_LINK_TTL = timedelta(minutes=5)

#: Tetto ai link per operatore, e la finestra su cui si conta.
#:
#: Piu' stretto di quello dell'app (3 in 15 minuti) perche' il caso legittimo e'
#: piu' raro: un operatore entra qualche volta al giorno, non a ogni apertura.
ADMIN_LINK_MAX = 3
ADMIN_LINK_WINDOW = timedelta(minutes=15)

#: Quanto vale una prova del secondo fattore prima di essere stantia (D366).
#:
#: **Due minuti**, come la sfida che l'ha prodotta: fra il tocco della chiave e
#: l'apertura della sessione non c'e' niente da fare se non aprirla. Un
#: `SecondFactor` senza scadenza sarebbe un lasciapassare da conservare — e la
#: parte piu' difficile da rubare di questo accesso diventerebbe la piu'
#: comoda da riusare.
SECOND_FACTOR_FRESHNESS = timedelta(minutes=2)


class AdminAuthError(Exception):
    """Credenziale rifiutata.

    Un tipo solo per ogni motivo, come per l'app: chi prova non deve poter
    distinguere «non sei un operatore» da «il link e' scaduto» da «il link non
    e' mai esistito». Qui la distinzione varrebbe piu' che altrove — direbbe se
    un indirizzo e' quello di un Admin.
    """


class SecondFactorMissing(Exception):
    """La seconda prova non e' arrivata, o non vale piu' (S2).

    Da D366 la passkey esiste e la porta si apre — ma **solo** con una prova
    fresca: si solleva anche quando il `SecondFactor` c'e' ed e' vecchio. Non
    c'e' nessun parametro che la spenga, e non deve nascerne uno.
    """


@dataclass(frozen=True, slots=True)
class SecondFactor:
    """La prova che il secondo fattore e' stato verificato.

    Un tipo e non un booleano: un `bool` in firma si passa per sbaglio, si
    legge da una variabile d'ambiente, si mette a `True` «per provare in
    locale». Un oggetto che **solo `passkeys.Passkeys.verify` costruisce** in
    produzione non si fabbrica per distrazione.

    **Porta l'ora della verifica**, ed e' il motivo per cui non e' un `bool`
    nemmeno adesso che il verificatore esiste: una prova e' di **quel
    momento**, e senza l'ora nessuno potrebbe accorgersi che ne e' passato
    troppo fra il tocco della chiave e l'apertura della sessione.
    """

    #: Quale credenziale ha risposto. Serve al registro, non all'autorizzazione.
    credential_id: str

    verified_at: datetime


class AdminAuth:
    """Le regole d'accesso alla console. Il deposito e' [Store]."""

    def __init__(self, store: Store) -> None:
        self._store = store

    def request_link(self, email: str, now: datetime) -> str | None:
        """Crea il link per un operatore, o restituisce `None` senza dirlo.

        **`None` non e' un errore da mostrare**: chi chiama recapita il link se
        c'e' e risponde uguale in ogni caso. Sollevare qui, o rispondere in modo
        diverso, trasformerebbe questo endpoint nell'elenco di chi amministra la
        piattaforma.

        **Il tetto morde solo su chi e' operatore**, e va detto invece di
        lasciarlo credere: per un indirizzo qualunque nessuna riga si scrive,
        quindi il contatore resta a zero e non limita niente. Non e' una
        dimenticanza — tenere il conto di chi bussa senza essere nessuno
        vorrebbe dire scrivere su questo server l'elenco di chi ci ha provato,
        cioe' un registro nuovo per difendere una casella che non e' nostra. Il
        tetto qui protegge **la posta di un operatore**; a proteggere il server
        da chi lo tempesta serve un limite per indirizzo di rete, che sta
        davanti all'applicazione e non dentro questa funzione.
        """
        normalised = normalise_email(email)

        operator = self._store.operator_by_email(normalised)
        # Un revocato non riceve link: entrerebbe fino alla guardia e il
        # registro direbbe che ha aperto una sessione.
        if operator is None or not operator.is_active:
            return None

        recent = self._store.admin_links_since(normalised, now - ADMIN_LINK_WINDOW)
        if recent >= ADMIN_LINK_MAX:
            return None

        token = new_token()
        self._store.create_admin_link(
            token_hash=token_hash(token),
            email=normalised,
            now=now,
            expires_at=now + ADMIN_LINK_TTL,
        )
        return token

    def redeem_link(self, token: str, now: datetime) -> Operator:
        """Consuma il link e dice **chi** e', senza ancora far entrare.

        Restituisce l'operatore e **non una sessione**: fra il primo fattore e
        la sessione c'e' il secondo, e tenerli in due chiamate rende impossibile
        scrivere per sbaglio quella che entra senza quella che verifica.
        """
        email = self._store.redeem_admin_link(token_hash(token), now)
        if email is None:
            raise AdminAuthError("link non valido")

        operator = self._store.operator_by_email(email)
        if operator is None or not operator.is_active:
            # L'operatore e' stato revocato fra la richiesta del link e il suo
            # uso. Il link vale per chi era, non per chi e': revocare un ruolo
            # deve chiudere anche cio' che e' gia' in volo.
            raise AdminAuthError("link non valido")
        return operator

    def peek_link(self, token: str, now: datetime) -> Operator:
        """Dice **chi** e' senza consumare il link e senza far entrare.

        Serve al solo passo che si svolge in due chiamate: creare la prima
        passkey. `redeem_link` brucerebbe il gettone fra le opzioni e la
        risposta dell'authenticator, lasciando a meta' chi ha gia' toccato la
        chiave.

        **Non apre niente e non e' un ripiego di `redeem_link`**: restituisce
        un `Operator` da nominare, non una sessione. Chi la chiama deve
        chiedersi cosa autorizza quel nome — qui e' la sfida WebAuthn, che
        scade da se' e vale una volta.
        """
        email = self._store.peek_admin_link(token_hash(token), now)
        if email is None:
            raise AdminAuthError("link non valido")

        operator = self._store.operator_by_email(email)
        if operator is None or not operator.is_active:
            raise AdminAuthError("link non valido")
        return operator

    def open_session(
        self, operator: Operator, second_factor: SecondFactor | None, now: datetime
    ) -> str:
        """Apre la sessione e restituisce il gettone **in chiaro, una volta sola**.

        Il secondo fattore e' un parametro **obbligatorio e senza valore di
        default**: una firma che lo lasciasse omettere permetterebbe di aprire
        una sessione dimenticandosene, e sarebbe un fattore solo scritto come
        se fossero due.
        """
        if second_factor is None:
            self._record(operator, allowed=False, now=now)
            raise SecondFactorMissing("la console non apre sessioni a un fattore solo (S2)")

        # **Una prova vecchia non e' una prova.** Il confronto e' in tutt'e due
        # i versi: nel futuro vuol dire orologi che non concordano o un valore
        # costruito a mano, e accettarlo renderebbe la scadenza aggirabile
        # dichiarando un istante che non e' ancora arrivato.
        eta = now - second_factor.verified_at
        if eta > SECOND_FACTOR_FRESHNESS or eta < timedelta(0):
            self._record(operator, allowed=False, now=now)
            raise SecondFactorMissing("la prova del secondo fattore non e' piu' fresca (S7)")

        token = new_token()
        self._store.create_operator_session(
            token_hash=token_hash(token),
            operator_id=operator.operator_id,
            now=now,
            expires_at=now + ADMIN_SESSION_TTL,
        )
        self._record(operator, allowed=True, now=now)
        return token

    def record_refused(
        self, operator: Operator, now: datetime, *, reason: str | None = None
    ) -> None:
        """Un secondo fattore rifiutato a chi aveva gia' il primo (S4, D637).

        E' il segnale di un attacco in corso — la casella c'e', la chiave no —
        e prima non lasciava traccia: `passkeys.verify` sollevava prima che
        `open_session` potesse annotare il rifiuto.
        """
        self._store.append_audit(
            operator_id=operator.operator_id,
            role=operator.role,
            power=Power.session_open,
            subject_id=None,
            reason=reason,
            allowed=False,
            now=now,
        )

    def record_passkey(self, operator: Operator, credential_id: bytes, now: datetime) -> None:
        """Una chiave nuova per questo operatore (D637): quale, non di che marca."""
        self._store.append_audit(
            operator_id=operator.operator_id,
            role=operator.role,
            power=Power.passkey_register,
            subject_id=operator.operator_id,
            reason=f"[passkey registrata] {credential_id.hex()}",
            allowed=True,
            now=now,
        )

    def _record(self, operator: Operator, *, allowed: bool, now: datetime) -> None:
        """Annota l'accesso nel registro, riuscito o no (S4).

        **Nessun `subject_id` e nessun motivo**: entrare non e' un'azione su
        qualcuno, e un motivo per accedere sarebbe un campo che si riempie
        sempre uguale. Chi ha provato e quando bastano — e sono la sola traccia
        che un tentativo lascia.
        """
        self._store.append_audit(
            operator_id=operator.operator_id,
            role=operator.role,
            power=Power.session_open,
            subject_id=None,
            reason=None,
            allowed=allowed,
            now=now,
        )

    def operator_for(self, token: str, now: datetime) -> Operator:
        """Chi sta facendo la richiesta. Solleva se il gettone non vale piu'.

        Chiamata a **ogni** richiesta, come `user_for` per l'app: qui trenta
        minuti dopo l'accesso la risposta cambia, ed e' il punto (S7).
        """
        operator = self._store.operator_session(token_hash(token), now)
        if operator is None:
            raise AdminAuthError("sessione non valida")
        return operator

    def close_session(self, token: str) -> None:
        self._store.revoke_operator_session(token_hash(token))


def recover_operator(store: Store, *, email: str, now: datetime) -> Operator:
    """Rimette in grado di entrare chi ha perso la chiave, **dalla macchina**
    (R105). Toglie passkey e sessioni; il link che segue registra la nuova.

    Chi ha accesso alla macchina ha gia' il database: questo non gli da'
    niente in piu', ma lascia una riga nel registro invece di un `DELETE` a
    mano che nessuno vede.
    """
    operator = store.operator_by_email(normalise_email(email))
    if operator is None or not store.reset_operator_keys(
        operator.operator_id,
        role=operator.role,
        power=Power.roles_assign,
        reason="[recupero dalla macchina: chiavi e sessioni tolte]",
        now=now,
    ):
        raise AdminAuthError("nessun operatore in servizio con questo recapito")
    return operator


def install_first_operator(store: Store, *, email: str, role: AdminRole, now: datetime) -> Operator:
    """Insedia il primo operatore, **fuori da ogni endpoint** (S3).

    Vive qui e non in `Store` perche' sia una funzione che si chiama a mano —
    da uno script di messa in opera, come si crea il database — e non un metodo
    che un endpoint possa raggiungere per distrazione.

    **Rifiuta se un Admin e' in servizio** (R105): e' un gesto di insediamento,
    non un modo di aggiungerne. Dal secondo in poi si passa da `Power.roles_assign`,
    che vuole quattro occhi (S6) e un motivo (S7).
    """
    try:
        operator = store.create_first_operator(
            operator_id=str(uuid.uuid4()),
            email=normalise_email(email),
            role=role,
            now=now,
        )
    except sqlite3.IntegrityError as error:
        # Il recapito e' gia' di un operatore, anche revocato (D401).
        raise AdminAuthError("il recapito e' gia' di un operatore") from error
    if operator is None:
        raise AdminAuthError("un Admin e' gia' in servizio: si assegna dalla console")

    # **Anche l'insediamento sta nel registro** (S4, R105): senza, il primo
    # potere della piattaforma nasceva senza traccia.
    store.append_audit(
        operator_id=operator.operator_id,
        role=operator.role,
        power=Power.roles_assign,
        subject_id=operator.operator_id,
        reason="[insediamento dalla macchina]",
        allowed=True,
        now=now,
    )
    return operator
