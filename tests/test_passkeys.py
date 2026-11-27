"""Il secondo fattore, provato coi guasti fabbricati (D366).

Non basta che una passkey buona entri: quel che conta e' che le tre strade
realistiche per entrarci **senza** siano chiuse — la pagina di phishing su un
altro dominio, la chiave che prova il possesso e non la persona, la credenziale
clonata. Ognuna ha il suo test, e ognuna nasce da una risposta firmata davvero.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta

import pytest
from fake_authenticator import FakeAuthenticator
from webauthn.helpers import base64url_to_bytes

from four_monkeys_api.admin import AdminRole
from four_monkeys_api.admin_auth import AdminAuth, install_first_operator
from four_monkeys_api.passkeys import CHALLENGE_TTL, PasskeyError, Passkeys
from four_monkeys_api.store import Store

NOW = datetime(2026, 8, 31, 9, 0, tzinfo=UTC)
RP_ID = "console.4monkeys.example"
ORIGIN = f"https://{RP_ID}"


@pytest.fixture
def store() -> Store:
    return Store()


@pytest.fixture
def operator(store: Store):
    return install_first_operator(store, email="capo@example.org", role=AdminRole.admin, now=NOW)


@pytest.fixture
def passkeys(store: Store) -> Passkeys:
    return Passkeys(store, rp_id=RP_ID, origin=ORIGIN)


@pytest.fixture
def key() -> FakeAuthenticator:
    return FakeAuthenticator(rp_id=RP_ID, origin=ORIGIN)


def challenge_of(options: str) -> bytes:
    return base64url_to_bytes(json.loads(options)["challenge"])


def registrata(passkeys: Passkeys, operator, key: FakeAuthenticator):
    """Una passkey gia' registrata, come punto di partenza."""
    options = passkeys.begin_registration(operator, NOW)
    return passkeys.finish_registration(operator, key.register(challenge_of(options)), NOW)


class TestTheConfiguration:
    """Senza origine attesa, WebAuthn non protegge da niente."""

    def test_without_an_origin_it_does_not_build(self, store: Store) -> None:
        """Non c'e' un default permissivo, e non deve nascerne uno.

        Un `Passkeys` senza origine accetterebbe firme da qualunque pagina:
        sarebbe WebAuthn senza l'unica proprieta' per cui lo si e' scelto.
        """
        with pytest.raises(ValueError):
            Passkeys(store, rp_id=RP_ID, origin="")

    def test_without_an_rp_id_it_does_not_build(self, store: Store) -> None:
        with pytest.raises(ValueError):
            Passkeys(store, rp_id="", origin=ORIGIN)


class TestRegistration:
    def test_a_key_registers(self, passkeys: Passkeys, operator, key) -> None:
        credential = registrata(passkeys, operator, key)

        assert credential.operator_id == operator.operator_id
        assert credential.credential_id == key.credential_id

    def test_a_key_that_only_proves_possession_is_refused(
        self, passkeys: Passkeys, operator, key
    ) -> None:
        """**Il difetto piu' facile da introdurre qui.**

        Senza `user_verification` obbligatoria, una chiave che prova solo di
        essere in mano a qualcuno — senza PIN, senza biometria — passerebbe per
        secondo fattore: un portatile rubato e sbloccato entrerebbe in console.
        """
        options = passkeys.begin_registration(operator, NOW)

        with pytest.raises(PasskeyError):
            passkeys.finish_registration(
                operator, key.register(challenge_of(options), user_verified=False), NOW
            )

    def test_the_challenge_is_spent_once(self, passkeys: Passkeys, operator, key) -> None:
        options = passkeys.begin_registration(operator, NOW)
        risposta = key.register(challenge_of(options))
        passkeys.finish_registration(operator, risposta, NOW)

        with pytest.raises(PasskeyError):
            passkeys.finish_registration(operator, risposta, NOW)

    def test_an_expired_challenge_is_refused(self, passkeys: Passkeys, operator, key) -> None:
        options = passkeys.begin_registration(operator, NOW)

        with pytest.raises(PasskeyError):
            passkeys.finish_registration(
                operator,
                key.register(challenge_of(options)),
                NOW + CHALLENGE_TTL + timedelta(seconds=1),
            )

    def test_asking_twice_kills_the_first_challenge(
        self, passkeys: Passkeys, operator, key
    ) -> None:
        """Due sfide vive insieme sarebbero due finestre aperte."""
        prima = passkeys.begin_registration(operator, NOW)
        passkeys.begin_registration(operator, NOW)

        with pytest.raises(PasskeyError):
            passkeys.finish_registration(operator, key.register(challenge_of(prima)), NOW)

    def test_the_same_key_does_not_register_twice(
        self, store: Store, passkeys: Passkeys, operator, key
    ) -> None:
        """Due righe per una chiave darebbero due contatori.

        Il piu' basso accetterebbe per sempre una firma che l'altro rifiuta
        come clonata.
        """
        registrata(passkeys, operator, key)
        options = passkeys.begin_registration(operator, NOW)

        # `IntegrityError` e non un `PasskeyError`: a rifiutare e' la chiave
        # primaria del database, ed e' il posto giusto — una regola tenuta dallo
        # schema non si dimentica di applicare.
        with pytest.raises(sqlite3.IntegrityError):
            passkeys.finish_registration(operator, key.register(challenge_of(options)), NOW)


class TestAuthentication:
    def test_a_good_key_opens(self, passkeys: Passkeys, operator, key) -> None:
        registrata(passkeys, operator, key)
        options = passkeys.begin_authentication(operator, NOW)

        prova = passkeys.verify(operator, key.authenticate(challenge_of(options)), NOW)

        assert prova.credential_id == key.credential_id.hex()
        assert prova.verified_at == NOW

    def test_a_signature_from_another_origin_is_refused(
        self, passkeys: Passkeys, operator, key
    ) -> None:
        """**Il phishing, ed e' il motivo per cui si e' scelto WebAuthn.**

        La firma e' valida: l'ha prodotta la chiave giusta sulla sfida giusta.
        Ma il browser include l'origine in cio' che firma, e una pagina servita
        da un altro dominio ottiene una firma che qui non torna. E' l'unico
        controllo di tutto il prodotto che una persona stanca non puo' aggirare
        sbagliando.
        """
        registrata(passkeys, operator, key)
        options = passkeys.begin_authentication(operator, NOW)

        with pytest.raises(PasskeyError):
            passkeys.verify(
                operator,
                key.authenticate(
                    challenge_of(options), origin="https://console-4monkeys.example.com"
                ),
                NOW,
            )

    def test_a_signature_for_another_rp_is_refused(self, passkeys: Passkeys, operator, key) -> None:
        """Anche l'RP ID e' dentro cio' che si firma."""
        registrata(passkeys, operator, key)
        options = passkeys.begin_authentication(operator, NOW)

        with pytest.raises(PasskeyError):
            passkeys.verify(
                operator,
                key.authenticate(challenge_of(options), rp_id="altro.example"),
                NOW,
            )

    def test_without_user_verification_it_is_refused(
        self, passkeys: Passkeys, operator, key
    ) -> None:
        """Il possesso non e' la persona."""
        registrata(passkeys, operator, key)
        options = passkeys.begin_authentication(operator, NOW)

        with pytest.raises(PasskeyError):
            passkeys.verify(
                operator,
                key.authenticate(challenge_of(options), user_verified=False),
                NOW,
            )

    def test_a_replayed_response_is_refused(self, passkeys: Passkeys, operator, key) -> None:
        """La stessa risposta firmata non entra due volte.

        La sfida si consuma: senza, chi intercetta una risposta valida la
        rigioca e apre una sessione sua.
        """
        registrata(passkeys, operator, key)
        options = passkeys.begin_authentication(operator, NOW)
        risposta = key.authenticate(challenge_of(options))
        passkeys.verify(operator, risposta, NOW)

        with pytest.raises(PasskeyError):
            passkeys.verify(operator, risposta, NOW)

    def test_a_clone_shows_up_in_the_counter(self, passkeys: Passkeys, operator, key) -> None:
        """Il contatore che non cresce dice che due copie firmano.

        E' il solo segnale che WebAuthn dia di una clonazione.
        """
        registrata(passkeys, operator, key)
        options = passkeys.begin_authentication(operator, NOW)
        passkeys.verify(operator, key.authenticate(challenge_of(options)), NOW)

        options = passkeys.begin_authentication(operator, NOW)
        with pytest.raises(PasskeyError):
            passkeys.verify(operator, key.authenticate(challenge_of(options), bump=-1), NOW)

    def test_a_key_of_another_operator_does_not_pass(
        self, store: Store, passkeys: Passkeys, operator, key
    ) -> None:
        """**Una firma buona di qualcun altro resta una firma di qualcun altro.**

        Senza il controllo del proprietario, chi possiede una passkey valida
        qualunque firmerebbe la sfida emessa a nome di un altro e si
        presenterebbe come lui: la verifica crittografica tornerebbe, perche' la
        firma **e'** buona.
        """
        registrata(passkeys, operator, key)
        altro = store.create_operator(
            operator_id="op-2", email="secondo@example.org", role=AdminRole.moderator, now=NOW
        )
        options = passkeys.begin_authentication(altro, NOW)

        with pytest.raises(PasskeyError):
            passkeys.verify(altro, key.authenticate(challenge_of(options)), NOW)

    def test_a_registration_challenge_does_not_open_a_session(
        self, passkeys: Passkeys, operator, key
    ) -> None:
        """Le sfide hanno uno scopo, e non si scambiano.

        Una emessa per aggiungere una chiave non deve poter essere spesa per
        entrare.
        """
        registrata(passkeys, operator, key)
        options = passkeys.begin_registration(operator, NOW)

        with pytest.raises(PasskeyError):
            passkeys.verify(operator, key.authenticate(challenge_of(options)), NOW)

    def test_an_unknown_credential_is_refused(self, passkeys: Passkeys, operator, key) -> None:
        registrata(passkeys, operator, key)
        options = passkeys.begin_authentication(operator, NOW)

        with pytest.raises(PasskeyError):
            passkeys.verify(
                operator,
                key.authenticate(challenge_of(options), credential_id=b"\x99" * 32),
                NOW,
            )

    def test_the_counter_moves_forward(
        self, store: Store, passkeys: Passkeys, operator, key
    ) -> None:
        registrata(passkeys, operator, key)
        options = passkeys.begin_authentication(operator, NOW)
        passkeys.verify(operator, key.authenticate(challenge_of(options)), NOW)

        salvata = store.passkey_by_id(key.credential_id)

        assert salvata is not None
        assert salvata.sign_count == key.sign_count
        assert salvata.last_used_at == NOW


class TestTheDoorIsOpenNow:
    """D409 diceva «chiusa e lo dice»: da qui una passkey la apre."""

    def test_a_passkey_opens_a_console_session(
        self, store: Store, passkeys: Passkeys, operator, key
    ) -> None:
        auth = AdminAuth(store)
        registrata(passkeys, operator, key)
        options = passkeys.begin_authentication(operator, NOW)
        prova = passkeys.verify(operator, key.authenticate(challenge_of(options)), NOW)

        token = auth.open_session(operator, prova, NOW)

        assert auth.operator_for(token, NOW).operator_id == operator.operator_id

    def test_the_login_is_recorded_with_the_credential(
        self, store: Store, passkeys: Passkeys, operator, key
    ) -> None:
        """L'accesso entra nel registro, come ogni altro (D363)."""
        auth = AdminAuth(store)
        registrata(passkeys, operator, key)
        options = passkeys.begin_authentication(operator, NOW)
        prova = passkeys.verify(operator, key.authenticate(challenge_of(options)), NOW)
        auth.open_session(operator, prova, NOW)

        assert [entry.allowed for entry in store.audit_entries(since_seq=1)] == [True]


class TestOnlyDeviceBoundKeys:
    """D438: entrano anche le sincronizzate, ma non chi cambia natura.

    Rifiutarle tutte sorvegliava la clonazione col contatore delle firme, che
    una chiave copiata per progetto non tiene. Il prezzo era che **senza una
    chiave hardware non si entrava affatto**: quel che questi test fissano ora
    e' il confine spostato — il tipo si registra, e a essere rifiutato e' il
    **passaggio** da legata a sincronizzata.
    """

    def test_a_synced_passkey_registers(
        self, store: Store, passkeys: Passkeys, operator, key
    ) -> None:
        """**Una passkey di iCloud o Google entra** (D438).

        Era il caso che chiudeva fuori chi non ha una chiave hardware: un
        operatore solo, nessuna rotta per la seconda chiave, e la console si
        sarebbe chiusa da se' alla prima perdita.
        """
        options = passkeys.begin_registration(operator, NOW)
        passkeys.finish_registration(
            operator, key.register(challenge_of(options), synced=True), NOW
        )

        salvata = store.passkey_by_id(key.credential_id)

        assert salvata is not None
        # **Il tipo si conserva**, e non e' un dettaglio: e' quel che permette
        # di accorgersi domani che una chiave *legata* e' stata esportata.
        assert salvata.device_type == "multi_device"

    def test_a_backed_up_key_registers(self, passkeys: Passkeys, operator, key) -> None:
        """Gia' copiata altrove al momento della registrazione: entra uguale."""
        options = passkeys.begin_registration(operator, NOW)
        passkeys.finish_registration(
            operator, key.register(challenge_of(options), backed_up=True), NOW
        )

    def test_a_device_bound_key_registers_and_says_so(
        self, store: Store, passkeys: Passkeys, operator, key
    ) -> None:
        registrata(passkeys, operator, key)

        salvata = store.passkey_by_id(key.credential_id)

        assert salvata is not None
        assert salvata.device_type == "single_device"

    def test_a_key_that_becomes_synced_is_refused(self, passkeys: Passkeys, operator, key) -> None:
        """**Una credenziale che cambia natura e' stata esportata.**

        E' l'unico momento in cui una copia si dichiara da sola: al giro dopo
        sarebbe indistinguibile dall'originale.
        """
        registrata(passkeys, operator, key)
        options = passkeys.begin_authentication(operator, NOW)

        with pytest.raises(PasskeyError):
            passkeys.verify(operator, key.authenticate(challenge_of(options), synced=True), NOW)

    def test_a_key_that_gets_backed_up_is_refused(self, passkeys: Passkeys, operator, key) -> None:
        """Il backup e' il passo con cui una chiave diventa due.

        Lo ferma **lo stesso controllo** del caso sincronizzato: essere copiata
        implica poterlo essere, quindi una chiave salvata altrove si presenta
        gia' come `multi_device`. Il test resta perche' e' un guasto diverso da
        raccontare, non perche' ci sia un secondo `if` da coprire.
        """
        registrata(passkeys, operator, key)
        options = passkeys.begin_authentication(operator, NOW)

        with pytest.raises(PasskeyError):
            passkeys.verify(operator, key.authenticate(challenge_of(options), backed_up=True), NOW)

    def test_the_options_do_not_demand_a_detachable_key(self, passkeys: Passkeys, operator) -> None:
        """**Non si chiede piu' una chiave staccabile** (D438).

        `cross-platform` mandava il dialogo del browser dritto sulla chiavetta
        USB, e chi non ne aveva restava fermo su « inserisci la chiave » senza
        che niente dicesse perche'. Ora l'authenticator del dispositivo —
        Windows Hello, il Secure Enclave — e' una scelta come le altre.
        """
        options = json.loads(passkeys.begin_registration(operator, NOW))

        assert "authenticatorAttachment" not in options.get("authenticatorSelection", {})
