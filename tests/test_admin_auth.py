"""Come si entra in console, e soprattutto come non si entra (D409).

La prova che conta piu' delle altre: **la porta e' chiusa e lo dice**. Finche'
la passkey non e' scritta nessuna sessione si apre, e non c'e' nessun
interruttore che lo consenta.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from four_monkeys_api.admin import ADMIN_SESSION_TTL, AdminRole, Power
from four_monkeys_api.admin_auth import (
    ADMIN_LINK_MAX,
    ADMIN_LINK_TTL,
    SECOND_FACTOR_FRESHNESS,
    AdminAuth,
    AdminAuthError,
    SecondFactor,
    SecondFactorMissing,
    install_first_operator,
)
from four_monkeys_api.audit import verify_chain
from four_monkeys_api.auth import MAGIC_LINK_TTL, token_hash
from four_monkeys_api.store import Store

NOW = datetime(2026, 8, 31, 9, 0, tzinfo=UTC)
EMAIL = "capo@example.org"


@pytest.fixture
def store() -> Store:
    return Store()


@pytest.fixture
def auth(store: Store) -> AdminAuth:
    return AdminAuth(store)


@pytest.fixture
def insediato(store: Store):
    return install_first_operator(store, email=EMAIL, role=AdminRole.admin, now=NOW)


class TestTheFirstOperator:
    """S3: nessun Admin si crea da solo."""

    def test_the_first_one_is_installed_by_hand(self, store: Store) -> None:
        operator = install_first_operator(store, email=EMAIL, role=AdminRole.admin, now=NOW)

        assert operator.role is AdminRole.admin
        assert store.operator_by_email(EMAIL) is not None

    def test_the_second_one_is_refused(self, store: Store, insediato) -> None:
        """L'insediamento e' un gesto solo, non un modo di aggiungerne.

        Dal secondo in poi si passa da `roles_assign`, che vuole quattro occhi
        e un motivo. Se questa funzione ne facesse due, sarebbe la scala che
        aggira S6.
        """
        with pytest.raises(AdminAuthError):
            install_first_operator(store, email="altro@example.org", role=AdminRole.admin, now=NOW)

    def test_the_email_is_normalised(self, store: Store) -> None:
        install_first_operator(store, email="  Capo@Example.ORG ", role=AdminRole.admin, now=NOW)

        assert store.operator_by_email(EMAIL) is not None


class TestTheLink:
    """Il primo fattore, e cosa la risposta non dice."""

    def test_an_operator_gets_a_link(self, auth: AdminAuth, insediato) -> None:
        assert auth.request_link(EMAIL, NOW) is not None

    def test_a_stranger_gets_nothing_and_no_error(self, auth: AdminAuth, insediato) -> None:
        """`None`, non un'eccezione.

        La domanda «questo indirizzo e' un Admin?» ha una risposta che vale un
        elenco di bersagli (R17): chi chiama risponde uguale in ogni caso, e
        qui non c'e' niente da cui dedurre il contrario.
        """
        assert auth.request_link("nessuno@example.org", NOW) is None

    def test_a_console_link_is_shorter_than_the_app_one(self) -> None:
        """Cinque minuti contro quindici.

        E' il tempo di passare dalla posta al browser avendo gia' deciso di
        entrare, non quello di accorgersi domani di un messaggio.
        """
        assert ADMIN_LINK_TTL < MAGIC_LINK_TTL

    def test_the_cap_stops_the_fourth(self, auth: AdminAuth, insediato) -> None:
        for _ in range(ADMIN_LINK_MAX):
            assert auth.request_link(EMAIL, NOW) is not None

        assert auth.request_link(EMAIL, NOW) is None

    def test_redeeming_says_who_it_is(self, auth: AdminAuth, insediato) -> None:
        token = auth.request_link(EMAIL, NOW)
        assert token is not None

        assert auth.redeem_link(token, NOW).operator_id == insediato.operator_id

    def test_a_link_is_spent_once(self, auth: AdminAuth, insediato) -> None:
        token = auth.request_link(EMAIL, NOW)
        assert token is not None
        auth.redeem_link(token, NOW)

        with pytest.raises(AdminAuthError):
            auth.redeem_link(token, NOW)

    def test_an_expired_link_does_not_open(self, auth: AdminAuth, insediato) -> None:
        token = auth.request_link(EMAIL, NOW)
        assert token is not None

        with pytest.raises(AdminAuthError):
            auth.redeem_link(token, NOW + ADMIN_LINK_TTL + timedelta(seconds=1))

    def test_a_link_in_flight_dies_with_the_role(
        self, store: Store, auth: AdminAuth, insediato
    ) -> None:
        """Revocare un ruolo chiude anche cio' che e' gia' partito.

        Il link porta un indirizzo e non un `operator_id`: vale per chi e'
        adesso, non per chi era quando l'ha chiesto. Se conservasse l'identita',
        togliere le chiavi a qualcuno non gli toglierebbe quella in tasca.
        """
        token = auth.request_link(EMAIL, NOW)
        assert token is not None
        with store._write() as db:
            db.execute("DELETE FROM operators WHERE email = ?", (EMAIL,))

        with pytest.raises(AdminAuthError):
            auth.redeem_link(token, NOW)

    def test_an_app_magic_link_does_not_open_the_console(
        self, store: Store, auth: AdminAuth, insediato
    ) -> None:
        """Le due tabelle non si toccano.

        Il guasto da impedire e' la query che cerca nella tabella sbagliata: un
        link nato per l'app aprirebbe la piattaforma.
        """
        store.create_magic_link(
            code_hash=token_hash("gettone-app"),
            email=EMAIL,
            now=NOW,
            expires_at=NOW + MAGIC_LINK_TTL,
        )

        with pytest.raises(AdminAuthError):
            auth.redeem_link("gettone-app", NOW)


class TestTheDoorIsShut:
    """S2: la console non apre sessioni a un fattore solo."""

    def test_without_a_second_factor_it_refuses(self, auth: AdminAuth, insediato) -> None:
        """**La prova che vale piu' di tutte.**

        Da D366 il verificatore esiste, ma `None` resta un rifiuto: la porta si
        apre con una passkey, **non** perche' qualcuno ha smesso di chiederla.
        """
        with pytest.raises(SecondFactorMissing):
            auth.open_session(insediato, None, NOW)

    def test_a_stale_proof_is_no_proof(self, auth: AdminAuth, insediato) -> None:
        """Una prova di mezz'ora fa non e' una prova di adesso (D366).

        Senza questo, il `SecondFactor` sarebbe un lasciapassare da conservare:
        la parte piu' difficile da rubare diventerebbe la piu' comoda da
        riusare.
        """
        vecchia = SecondFactor(credential_id="chiave-1", verified_at=NOW)

        with pytest.raises(SecondFactorMissing):
            auth.open_session(
                insediato, vecchia, NOW + SECOND_FACTOR_FRESHNESS + timedelta(seconds=1)
            )

    def test_a_proof_from_the_future_is_refused(self, auth: AdminAuth, insediato) -> None:
        """Nel futuro vuol dire fabbricata a mano.

        Se solo il passato contasse, dichiarare un istante non ancora arrivato
        renderebbe la scadenza aggirabile.
        """
        futura = SecondFactor(credential_id="chiave-1", verified_at=NOW + timedelta(hours=1))

        with pytest.raises(SecondFactorMissing):
            auth.open_session(insediato, futura, NOW)

    def test_there_is_no_flag_to_open_it(self, auth: AdminAuth, insediato) -> None:
        """Il secondo fattore non ha un valore di default.

        Chiamare senza passarlo e' un `TypeError`, non una sessione: una firma
        che lo lasciasse omettere sarebbe un fattore solo scritto come se
        fossero due.
        """
        with pytest.raises(TypeError):
            auth.open_session(insediato, NOW)  # type: ignore[call-arg]

    def test_with_a_verified_second_factor_it_opens(self, auth: AdminAuth, insediato) -> None:
        """Quando il verificatore ci sara', la sessione si apre da qui.

        `SecondFactor` si costruisce a mano **solo in un test**: in produzione
        nessuno lo fabbrica, perche' nessun verificatore lo restituisce ancora.
        """
        token = auth.open_session(
            insediato, SecondFactor(credential_id="chiave-1", verified_at=NOW), NOW
        )

        assert auth.operator_for(token, NOW).operator_id == insediato.operator_id


class TestEveryAttemptIsRecorded:
    """S4: entrare lascia una riga, e non entrare pure."""

    def test_a_successful_login_is_written(self, store: Store, auth: AdminAuth, insediato) -> None:
        auth.open_session(insediato, SecondFactor(credential_id="chiave-1", verified_at=NOW), NOW)

        righe = store.audit_entries(since_seq=1)  # la 1 e' l'insediamento (R105)

        assert len(righe) == 1
        assert righe[0].power is Power.session_open
        assert righe[0].allowed is True

    def test_a_refused_login_is_written_too(self, store: Store, auth: AdminAuth, insediato) -> None:
        """**Il rifiuto e' la riga che conta.**

        Un registro dei soli accessi riusciti tace proprio mentre qualcuno sta
        provando a entrare.
        """
        with pytest.raises(SecondFactorMissing):
            auth.open_session(insediato, None, NOW)

        righe = store.audit_entries(since_seq=1)

        assert len(righe) == 1
        assert righe[0].allowed is False

    def test_the_entry_names_nobody_else(self, store: Store, auth: AdminAuth, insediato) -> None:
        """Entrare non e' un'azione su qualcuno.

        `subject_id` vuoto: un accesso che nominasse un terzo direbbe che
        qualcuno e' stato toccato, e non e' vero.
        """
        auth.open_session(insediato, SecondFactor(credential_id="chiave-1", verified_at=NOW), NOW)

        assert store.audit_entries(since_seq=1)[0].subject_id is None

    def test_the_logins_chain_with_everything_else(
        self, store: Store, auth: AdminAuth, insediato
    ) -> None:
        """Un registro solo, non due.

        Gli accessi si incatenano alle azioni: se stessero a parte, spostare
        una riga da un registro all'altro non si vedrebbe.
        """
        with pytest.raises(SecondFactorMissing):
            auth.open_session(insediato, None, NOW)
        auth.open_session(
            insediato,
            SecondFactor(credential_id="chiave-1", verified_at=NOW),
            NOW + timedelta(seconds=1),
        )
        store.append_audit(
            operator_id=insediato.operator_id,
            role=insediato.role,
            power=Power.audit_read,
            subject_id=None,
            reason=None,
            allowed=True,
            now=NOW + timedelta(seconds=2),
        )

        assert verify_chain(store.audit_entries()) is None

    def test_a_link_that_names_nobody_leaves_no_row(
        self, store: Store, auth: AdminAuth, insediato
    ) -> None:
        """Il limite dichiarato: un link inventato non produce una riga.

        Annotarlo vorrebbe dire tenere l'elenco degli indirizzi che hanno
        bussato — esattamente cio' che non si tiene. Quel che qui non si vede
        si vede nei log di rete.
        """
        with pytest.raises(AdminAuthError):
            auth.redeem_link("mai-esistito", NOW)

        assert store.audit_entries(since_seq=1) == []


class TestTheSession:
    """S7: corta, e verificata a ogni richiesta."""

    def open(self, auth: AdminAuth, operator) -> str:
        return auth.open_session(
            operator, SecondFactor(credential_id="chiave-1", verified_at=NOW), NOW
        )

    def test_it_expires(self, auth: AdminAuth, insediato) -> None:
        token = self.open(auth, insediato)

        with pytest.raises(AdminAuthError):
            auth.operator_for(token, NOW + ADMIN_SESSION_TTL + timedelta(seconds=1))

    def test_it_can_be_closed(self, auth: AdminAuth, insediato) -> None:
        token = self.open(auth, insediato)
        auth.close_session(token)

        with pytest.raises(AdminAuthError):
            auth.operator_for(token, NOW)

    def test_an_unknown_token_is_refused_like_an_expired_one(
        self, auth: AdminAuth, insediato
    ) -> None:
        """Chi prova non distingue «scaduto» da «mai esistito»."""
        token = self.open(auth, insediato)

        with pytest.raises(AdminAuthError) as inventato:
            auth.operator_for("mai-esistito", NOW)
        with pytest.raises(AdminAuthError) as scaduto:
            auth.operator_for(token, NOW + ADMIN_SESSION_TTL + timedelta(seconds=1))

        assert str(inventato.value) == str(scaduto.value)

    def test_the_token_is_not_kept_in_the_clear(
        self, store: Store, auth: AdminAuth, insediato
    ) -> None:
        """Un dump del database non fa entrare nessuno.

        Vale per l'app (D69) e a maggior ragione qui: quel che si conserva e'
        l'impronta, e il server non e' piu' in grado di ridire il gettone.
        """
        token = self.open(auth, insediato)

        with store._read() as db:
            righe = db.execute("SELECT token_hash FROM operator_sessions").fetchall()

        assert [row["token_hash"] for row in righe] == [token_hash(token)]
        assert token not in [row["token_hash"] for row in righe]
