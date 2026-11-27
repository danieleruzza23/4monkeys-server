"""Il secondo fattore della console: passkey/WebAuthn (D366, attua S2).

Riapre la porta che D409 aveva chiuso, e la riapre **solo** con la prova che
S2 chiede: una credenziale legata all'origine, che il phishing non sa portarsi
dietro. E' l'unico punto del prodotto in cui una firma crittografica decide un
accesso, quindi vale la pena dire cosa lo protegge davvero.

**La verifica non e' scritta qui.** Parsing CBOR, firme ECDSA, attestation e
counter li fa `py_webauthn`. Non e' pigrizia: scrivere a mano la verifica di
una firma e' la classe di codice in cui un errore **non produce un test rosso**
— produce una verifica che accetta tutto, e nessuno se ne accorge finche' non
e' tardi. Questo modulo tiene quel che la libreria **non** puo' sapere: da
quale origine ci si aspetta la risposta, a chi apparteneva la sfida, e quali
esiti vanno rifiutati anche quando la firma torna.

Cinque scelte che vale la pena non lasciare implicite.

*(a)* **`user_verification` e' `required`, non `preferred`.** E' il difetto piu'
facile da introdurre qui, perche' la libreria ha `False` come default: una
passkey che prova solo il **possesso** della chiave — senza PIN, senza
biometria — soddisferebbe la firma e non sarebbe un secondo fattore. Un
portatile rubato e sbloccato entrerebbe in console. Si pretende in tutt'e due i
versi: si chiede all'authenticator **e** si verifica nella risposta, perche' la
richiesta e' solo una preferenza che il client puo' ignorare.

*(b)* **La sfida e' monouso, ha un padrone e scade.** Vive in una riga che si
cancella al primo uso: senza, la stessa risposta firmata rientrerebbe una
seconda volta (replay). E' **legata all'operatore** che l'ha chiesta, o chi ne
ottiene una per se' potrebbe farla firmare a proprio nome e presentarla per
conto di un altro.

*(c)* **L'origine e l'RP ID vengono dalla configurazione, e senza non si
entra.** Sono cio' che rende una passkey resistente al phishing: il browser
firma includendo l'origine, e una pagina su un dominio diverso ottiene una
firma che qui non torna. Un default permissivo cancellerebbe l'unica proprieta'
per cui S2 chiede questa tecnologia — quindi non c'e' nessun default.

*(d)* **Contro la clonazione non basta il contatore: si pretende una chiave che
non sia fatta per essere copiata** (D367). Il contatore lo confronta la
libreria, a cui si passa il valore salvato — **scriverne un secondo qui sarebbe
codice morto**, e un controllo che sembra difendere e non viene mai raggiunto e'
peggio di uno assente. Quel che questo modulo deve fare e' **conservarlo**.

Ma il contatore ha un buco noto: la regola salta il caso `0/0`, altrimenti
rifiuterebbe le chiavi che non lo tengono — e a non tenerlo sono proprio le
**passkey sincronizzate** (iCloud, Google, Windows Hello), che stanno su piu'
dispositivi *per progetto*. Per quelle, una copia non lascerebbe segno.

La risposta non e' recuperare il contatore ma **rifiutare quel tipo di
credenziale**: in console entra solo `single_device`, cioe' una chiave hardware
o il Secure Enclave. E una credenziale che **cambia natura** — nata legata al
dispositivo, un giorno sincronizzata o salvata altrove — e' stata esportata, ed
e' l'unico momento in cui una copia si dichiara da sola: si rifiuta li'.

⚠️ Il prezzo e' dichiarato: **le passkey di iCloud e Google non entrano in
console**. Per una superficie che vale l'intera piattaforma (R17) e' la severita'
che S2 chiede, ma chi amministra deve avere una chiave fisica.

*(e)* **L'attestation e' `none`, e non prova da dove viene la chiave.** Non e'
una dimenticanza: verificarla vorrebbe dire tenere una radice di fiducia per
ogni marca di chiave e decidere quali ammettere, che e' una politica di
approvvigionamento e non una difesa contro il phishing. Qui interessa che la
credenziale sia **legata a questa origine** e verificata dalla persona, non chi
l'ha fabbricata.
"""

from __future__ import annotations

import json
import secrets
from datetime import datetime, timedelta

from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes
from webauthn.helpers.exceptions import (
    InvalidAuthenticationResponse,
    InvalidRegistrationResponse,
)
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from .admin import Credential, Operator
from .admin_auth import SecondFactor
from .store import Store

#: Quanto vive una sfida.
#:
#: **Due minuti**: e' il tempo di toccare una chiave o guardare una fotocamera,
#: non quello di andare a cercarla in un cassetto. Una sfida che aspetta e' una
#: firma che qualcun altro puo' ancora farsi consegnare.
CHALLENGE_TTL = timedelta(minutes=2)

#: Quanti byte di sfida. 32 come raccomanda la specifica: e' l'entropia che
#: rende inutile provare a indovinarla.
CHALLENGE_BYTES = 32


class PasskeyError(Exception):
    """La prova non regge.

    Un tipo solo per ogni motivo — firma sbagliata, origine sbagliata, sfida
    scaduta, utente non verificato — come per il resto dell'accesso: dire
    **quale** controllo ha fallito e' dire a chi prova cosa aggiustare.
    """


class Passkeys:
    """Registrazione e verifica delle passkey della console.

    `rp_id` e `origin` sono **obbligatori e senza default**: chi costruisce
    questo oggetto deve averli presi dalla configurazione, e un server che non
    li dichiara non arriva qui (`Settings.verify`).
    """

    def __init__(self, store: Store, *, rp_id: str, origin: str) -> None:
        if not rp_id or not origin:
            # Difesa in profondita': la configurazione lo impedisce gia', ma
            # costruire questo oggetto senza origine vorrebbe dire accettare
            # firme da qualunque pagina, cioe' perdere l'unica proprieta' per
            # cui si e' scelto WebAuthn.
            raise ValueError("rp_id e origin sono obbligatori: senza, il phishing passa")
        self._store = store
        self._rp_id = rp_id
        self._origin = origin

    # --- registrazione ----------------------------------------------------

    def begin_registration(self, operator: Operator, now: datetime) -> str:
        """Le opzioni da passare al browser per **creare** una passkey.

        `resident_key` e' `required`: la credenziale vive nell'authenticator e
        non serve dire in anticipo chi sta entrando. Toglie di mezzo il passo
        in cui si scrive un indirizzo, che e' anche il passo in cui si dice a
        chi guarda se quell'indirizzo esiste.

        **Esclude le credenziali gia' registrate** da questo operatore: senza,
        la stessa chiave si registrerebbe due volte e la seconda riga
        renderebbe il contatore di clonazione inservibile.
        """
        challenge = secrets.token_bytes(CHALLENGE_BYTES)
        self._store.create_passkey_challenge(
            challenge=challenge,
            operator_id=operator.operator_id,
            purpose="registration",
            now=now,
            expires_at=now + CHALLENGE_TTL,
        )

        options = generate_registration_options(
            rp_id=self._rp_id,
            rp_name="4Monkeys — console",
            user_id=operator.operator_id.encode(),
            # **Non l'email**: il nome che l'authenticator mostra finirebbe nel
            # gestore di password del sistema, e con esso l'indirizzo di un
            # amministratore. L'identificatore basta a distinguere le chiavi.
            user_name=operator.operator_id,
            user_display_name="4Monkeys",
            challenge=challenge,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED,
                user_verification=UserVerificationRequirement.REQUIRED,
                # **Nessun vincolo sull'authenticator** (D438). Chiedere
                # `cross-platform` mandava il dialogo del browser dritto sulla
                # chiavetta USB: chi non ne aveva restava fermo su « inserisci
                # la chiave di sicurezza » — nessun errore, nessuna spiegazione,
                # e Windows Hello nemmeno offerto. Ora la scelta e' di chi
                # registra, e la verifica di sostanza resta dov'era.
            ),
            exclude_credentials=[
                PublicKeyCredentialDescriptor(id=credential.credential_id)
                for credential in self._store.passkeys_of(operator.operator_id)
            ],
        )
        return options_to_json(options)

    def finish_registration(self, operator: Operator, response: str, now: datetime) -> Credential:
        """Verifica la risposta e registra la credenziale.

        La sfida si consuma **prima** di verificare: una risposta che fallisce
        non deve lasciare la sfida in piedi per il tentativo successivo.
        """
        challenge = self._spend_challenge(operator, "registration", now)

        try:
            verified = verify_registration_response(
                credential=response,
                expected_challenge=challenge,
                expected_rp_id=self._rp_id,
                expected_origin=self._origin,
                require_user_presence=True,
                # Vedi *(a)*: senza questo, una chiave che prova il solo
                # possesso passerebbe per secondo fattore.
                require_user_verification=True,
            )
        except InvalidRegistrationResponse as error:
            raise PasskeyError("registrazione rifiutata") from error

        if not verified.user_verified:
            # La libreria lo pretende gia' col parametro sopra; si ricontrolla
            # perche' e' la proprieta' che distingue un secondo fattore da un
            # oggetto in tasca, e non deve dipendere da un solo argomento.
            raise PasskeyError("registrazione rifiutata")

        # **Le passkey sincronizzate entrano** (D438, supera D367). Rifiutarle
        # sorvegliava la clonazione col contatore delle firme, che una chiave
        # copiata per progetto non tiene. Ma quel contatore **rileva** un clone,
        # non lo impedisce, e solo dopo che e' stato usato: contro chi entra nel
        # portachiavi non fa niente. Il prezzo era che senza una chiave hardware
        # **non si entra affatto**, e una console con un solo operatore e nessuna
        # rotta per la seconda chiave si chiude da sola alla prima perdita.
        #
        # **Il vincolo che resta: la console vale quanto l'account che
        # sincronizza la chiave.** Chi lo protegge con la sola password ha
        # spostato li' la piattaforma intera (R17), e nessun controllo di qui
        # puo' saperlo.

        return self._store.create_passkey(
            credential_id=verified.credential_id,
            operator_id=operator.operator_id,
            public_key=verified.credential_public_key,
            sign_count=verified.sign_count,
            device_type=verified.credential_device_type.value,
            now=now,
        )

    # --- accesso ----------------------------------------------------------

    def begin_authentication(self, operator: Operator, now: datetime) -> str:
        """Le opzioni da passare al browser per **usare** una passkey."""
        challenge = secrets.token_bytes(CHALLENGE_BYTES)
        self._store.create_passkey_challenge(
            challenge=challenge,
            operator_id=operator.operator_id,
            purpose="authentication",
            now=now,
            expires_at=now + CHALLENGE_TTL,
        )

        options = generate_authentication_options(
            rp_id=self._rp_id,
            challenge=challenge,
            allow_credentials=[
                PublicKeyCredentialDescriptor(id=credential.credential_id)
                for credential in self._store.passkeys_of(operator.operator_id)
            ],
            user_verification=UserVerificationRequirement.REQUIRED,
        )
        return options_to_json(options)

    def verify(self, operator: Operator, response: str, now: datetime) -> SecondFactor:
        """La prova che `admin_auth.open_session` aspetta.

        **Restituisce `SecondFactor` solo da qui**: e' l'unico costruttore che
        esiste in produzione, ed e' la ragione per cui quel tipo non e' un
        `bool` — non si fabbrica per distrazione.
        """
        challenge = self._spend_challenge(operator, "authentication", now)

        credential_id = _credential_id_of(response)
        stored = self._store.passkey_by_id(credential_id) if credential_id else None
        if stored is None:
            raise PasskeyError("accesso rifiutato")

        if stored.operator_id != operator.operator_id:
            # **La credenziale e' di un altro operatore.** Senza questo
            # controllo, chi possiede una passkey valida qualunque potrebbe
            # firmare la sfida emessa a nome di un altro e presentarsi come
            # lui: la firma tornerebbe, perche' e' una firma buona.
            raise PasskeyError("accesso rifiutato")

        try:
            verified = verify_authentication_response(
                credential=response,
                expected_challenge=challenge,
                expected_rp_id=self._rp_id,
                expected_origin=self._origin,
                credential_public_key=stored.public_key,
                credential_current_sign_count=stored.sign_count,
                require_user_verification=True,
            )
        except InvalidAuthenticationResponse as error:
            raise PasskeyError("accesso rifiutato") from error

        if not verified.user_verified:
            raise PasskeyError("accesso rifiutato")

        # **Quel che si sorveglia non e' il tipo, e' il cambio di tipo** (D438).
        # Una chiave nata sincronizzata e' ammessa; una nata **legata al
        # dispositivo** che un giorno si annuncia sincronizzata e' stata
        # esportata, ed e' l'unico istante in cui una copia si dichiara da se'
        # — al giro dopo sarebbe indistinguibile dall'originale.
        #
        # Il confronto e' col tipo **registrato** (`device_type` sta nel record
        # dal principio), non con una costante: e' la differenza fra chiudere la
        # porta a iCloud e accorgersi che una chiave e' uscita da un chip.
        if stored.device_type == "single_device" and (
            verified.credential_device_type.value != "single_device"
        ):
            raise PasskeyError("accesso rifiutato")

        self._store.touch_passkey(
            credential_id=stored.credential_id,
            sign_count=verified.new_sign_count,
            now=now,
        )

        return SecondFactor(credential_id=stored.credential_id.hex(), verified_at=now)

    # --- interni ----------------------------------------------------------

    def _spend_challenge(self, operator: Operator, purpose: str, now: datetime) -> bytes:
        """Consuma la sfida di questo operatore, o solleva.

        **Monouso, con un padrone e uno scopo.** Lo scopo separa registrazione
        e accesso: una sfida emessa per registrare una chiave non deve poter
        essere spesa per entrare.
        """
        challenge = self._store.spend_passkey_challenge(
            operator_id=operator.operator_id, purpose=purpose, now=now
        )
        if challenge is None:
            raise PasskeyError("sfida non valida o scaduta")
        return challenge


def _credential_id_of(response: str) -> bytes | None:
    """L'id della credenziale dichiarato nella risposta.

    **Dichiarato dal client, quindi non ci si fida**: serve solo a trovare la
    chiave pubblica con cui verificare la firma. Se fosse falso, la verifica
    fallirebbe — e' la firma a decidere, non questo campo.
    """
    try:
        raw = json.loads(response)
        return base64url_to_bytes(raw["id"])
    except (ValueError, KeyError, TypeError):
        return None
