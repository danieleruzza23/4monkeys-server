"""La console da una richiesta HTTP vera (D370).

**Chiude il ⚠️ che accompagnava D363-D369**: fin qui la guardia era una
libreria, provata chiamandone i metodi. Qui passa da un client, con gli header
che manderebbe un browser, e si vede cosa risponde davvero a chi prova.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import ClassVar

import access_keys
import pytest
from fake_authenticator import FakeAuthenticator
from fastapi.testclient import TestClient
from webauthn.helpers import base64url_to_bytes

from four_monkeys_api.admin import ADMIN_SESSION_TTL, AdminRole, Power
from four_monkeys_api.admin_app import create_admin_app
from four_monkeys_api.admin_auth import AdminAuth, install_first_operator
from four_monkeys_api.auth import Auth, new_token, token_hash
from four_monkeys_api.config import Settings
from four_monkeys_api.passkeys import Passkeys
from four_monkeys_api.store import Store

NOW = datetime(2026, 8, 31, 9, 0, tzinfo=UTC)
RP_ID = "console.4monkeys.example"
ORIGIN = f"https://{RP_ID}"
MOTIVO = "richiesta art. 17 del 2026-08-30"
BERSAGLIO = "user-da-cancellare"


class Orologio:
    """Un'ora che i test spostano a mano."""

    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture
def store() -> Store:
    return Store()


@pytest.fixture
def orologio() -> Orologio:
    return Orologio()


@pytest.fixture
def settings() -> Settings:
    return Settings(
        database_path=":memory:",
        google_client_id=None,
        dev_mode=False,
        admin_rp_id=RP_ID,
        admin_origin=ORIGIN,
        admin_access_team_domain=access_keys.TEAM,
        admin_access_aud=access_keys.AUD,
    )


@pytest.fixture
def client(store: Store, settings: Settings, orologio: Orologio) -> TestClient:
    # Access vero, firmato dai test (D651): un cancello che accetta tutto
    # renderebbe verdi queste prove anche col cancello rotto.
    return TestClient(
        create_admin_app(
            settings=settings, store=store, now=orologio, access=access_keys.verifier()
        ),
        headers=access_keys.headers(),
    )


@pytest.fixture
def passkeys(store: Store) -> Passkeys:
    return Passkeys(store, rp_id=RP_ID, origin=ORIGIN)


def operatore(store: Store, passkeys: Passkeys, email: str, role: AdminRole, seme: int):
    """Un operatore con la sua passkey registrata davvero."""
    if store.any_operator():
        op = store.create_operator(operator_id=f"op-{seme}", email=email, role=role, now=NOW)
    else:
        op = install_first_operator(store, email=email, role=role, now=NOW)

    key = FakeAuthenticator(rp_id=RP_ID, origin=ORIGIN, credential_id=bytes([seme]) * 32)
    options = passkeys.begin_registration(op, NOW)
    challenge = base64url_to_bytes(json.loads(options)["challenge"])
    passkeys.finish_registration(op, key.register(challenge), NOW)
    return op, key


@pytest.fixture
def admin(store: Store, passkeys: Passkeys):
    return operatore(store, passkeys, "uno@example.org", AdminRole.admin, 1)


@pytest.fixture
def secondo(store: Store, passkeys: Passkeys):
    return operatore(store, passkeys, "due@example.org", AdminRole.admin, 2)


@pytest.fixture
def moderatore(store: Store, passkeys: Passkeys):
    return operatore(store, passkeys, "mod@example.org", AdminRole.moderator, 3)


def entra(client: TestClient, store: Store, passkeys: Passkeys, coppia, orologio) -> str:
    """Il giro d'accesso intero: link, passkey, gettone."""
    op, key = coppia

    # L'email non sta su `Operator` (D363: al server serve chi autorizza, non
    # chi e'): si ripesca dal deposito per chiedere il link.
    with store._read() as db:
        row = db.execute(
            "SELECT email FROM operators WHERE operator_id = ?", (op.operator_id,)
        ).fetchone()
    token = AdminAuth(store).request_link(row["email"], orologio())
    assert token is not None

    options = passkeys.begin_authentication(op, orologio())
    challenge = base64url_to_bytes(json.loads(options)["challenge"])

    risposta = client.post(
        "/session",
        headers={"link-token": token},
        json={"response": key.authenticate(challenge)},
    )
    assert risposta.status_code == 200, risposta.text
    return risposta.json()["token"]


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


_deposito: Store | None = None


@pytest.fixture(autouse=True)
def _ricorda_deposito(store: Store):
    """`con_chiave` emette la prova nel deposito del test (D532a)."""
    global _deposito
    _deposito = store
    yield
    _deposito = None


def con_chiave(token: str, coppia, quando: datetime) -> dict[str, str]:
    """Gli header di chi ha appena ritoccato la chiave (D369).

    **La prova la emette il deposito, non la compone il test** (D532a): e'
    quel che `/step-up` scrive dopo aver verificato la firma. Il giro con la
    chiave vera sta in `test_step_up_produces_a_proof_the_action_accepts`.
    """
    op, key = coppia
    assert _deposito is not None
    prova = new_token()
    _deposito.issue_step_up(
        token_hash=token_hash(prova),
        operator_id=op.operator_id,
        credential_id=key.credential_id.hex(),
        verified_at=quando,
    )
    return bearer(token) | {"x-step-up": prova}


class TestWhatIsAnonymous:
    """Una sola rotta, e non dice niente."""

    def test_health_answers(self, client: TestClient) -> None:
        assert client.get("/health").json() == {"status": "ok"}

    def test_everything_else_needs_a_token(self, client: TestClient) -> None:
        assert client.get("/audit").status_code == 401
        assert client.post("/proposals", json={}).status_code == 401

    def test_asking_for_a_link_says_nothing(self, client: TestClient, admin) -> None:
        """**Risponde uguale per un operatore e per uno sconosciuto** (R17).

        La domanda «questo indirizzo e' un Admin?» vale un elenco di bersagli.
        """
        noto = client.post("/session/link", headers={"email": "uno@example.org"})
        ignoto = client.post("/session/link", headers={"email": "nessuno@example.org"})

        assert noto.status_code == ignoto.status_code == 202
        assert noto.json() == ignoto.json()

    def test_a_known_address_actually_tries_to_be_delivered(
        self, client: TestClient, admin, caplog: pytest.LogCaptureFixture
    ) -> None:
        """**Il gettone tenta il recapito davvero** (D521).

        Prima di D521 nessun endpoint fuori da `dev_mode` chiamava `_deliver`:
        il 202 diceva «il link e' partito» e il gettone restava nel database,
        e nessun test se ne accorgeva perche' nessuno guardava oltre lo status
        code. Qui non c'e' SMTP configurato (fixture `settings`), quindi il
        recapito fallisce **rumorosamente** — ed e' quel fallimento, loggato,
        a provare che il tentativo e' avvenuto.
        """
        with caplog.at_level("ERROR"):
            response = client.post("/session/link", headers={"email": "uno@example.org"})

        assert response.status_code == 202
        assert any("non recapitato" in record.message for record in caplog.records)
        # Senza l'indirizzo (D638): il log di processo non dice chi entra.
        assert "uno@example.org" not in caplog.text

    def test_an_unknown_address_tries_nothing(
        self, client: TestClient, admin, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Un indirizzo che non e' un operatore non genera nessun tentativo di
        recapito: `admin_auth.request_link` torna `None` prima di `_deliver`."""
        with caplog.at_level("ERROR"):
            response = client.post("/session/link", headers={"email": "nessuno@example.org"})

        assert response.status_code == 202
        assert not any("non recapitato" in record.message for record in caplog.records)


class TestGettingIn:
    def test_the_whole_round_trip(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """**Il giro intero da HTTP**: link, passkey, gettone, rotta protetta."""
        token = entra(client, store, passkeys, admin, orologio)

        assert client.get("/audit", headers=bearer(token)).status_code == 200

    def test_an_app_token_does_not_open_the_console(self, client: TestClient, store: Store) -> None:
        """Le due sessioni vivono in tabelle diverse (D363)."""
        user = store.create_user(
            user_id="u-1", email="ragno@example.org", user_tag="ragno", now=NOW
        )
        store.create_session(
            token_hash="finto", user_id=user.user_id, now=NOW, expires_at=NOW + timedelta(days=1)
        )

        assert client.get("/audit", headers=bearer("finto")).status_code == 401

    def test_the_session_expires(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """Trenta minuti dopo, la stessa chiamata risponde 401 (S7)."""
        token = entra(client, store, passkeys, admin, orologio)
        orologio.now = NOW + ADMIN_SESSION_TTL + timedelta(seconds=1)

        assert client.get("/audit", headers=bearer(token)).status_code == 401

    def test_logging_out_kills_the_token(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)

        assert client.delete("/session", headers=bearer(token)).status_code == 204
        assert client.get("/audit", headers=bearer(token)).status_code == 401


class TestTheAuditIsForAdminsOnly:
    def test_an_admin_reads_it(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)

        righe = client.get("/audit", headers=bearer(token)).json()

        # La prima e' l'insediamento (R105).
        assert [r["power"] for r in righe] == ["roles_assign", "session_open"]

    def test_a_moderator_does_not(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, moderatore, orologio
    ) -> None:
        """D56: leggere il registro e' dell'Admin, e il server lo rifiuta (S1)."""
        token = entra(client, store, passkeys, moderatore, orologio)

        assert client.get("/audit", headers=bearer(token)).status_code == 403


class TestTheCeremonyOverHttp:
    """D368 e D369, da una richiesta vera."""

    def test_proposing_without_the_key_is_401(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """**401 e non 403**: il permesso c'e', manca la presenza (D369).

        Chi ha diritto deve sapere che tocca la chiave; a chi non ce l'ha il
        403 lo ha gia' fermato prima.
        """
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.post(
            "/proposals",
            headers=bearer(token),
            json={"power": "account_delete", "subject_id": BERSAGLIO, "reason": MOTIVO},
        )

        assert risposta.status_code == 401
        assert "step_up_required" in risposta.headers.get("www-authenticate", "")

    def test_a_moderator_proposing_is_403(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, moderatore, orologio
    ) -> None:
        """Il ruolo si controlla **prima** della presenza."""
        token = entra(client, store, passkeys, moderatore, orologio)

        risposta = client.post(
            "/proposals",
            headers=con_chiave(token, moderatore, orologio()),
            json={"power": "account_delete", "subject_id": BERSAGLIO, "reason": MOTIVO},
        )

        assert risposta.status_code == 403

    def test_a_moderator_does_not_learn_who_is_an_operator(
        self,
        client: TestClient,
        store: Store,
        passkeys: Passkeys,
        admin,
        secondo,
        moderatore,
        orologio,
    ) -> None:
        """**Codex c13-M7**: 409 per un operatore, 403 per gli altri, e nessuna
        riga di rifiuto — il bersaglio prima del ruolo, come prima di D642."""
        token = entra(client, store, passkeys, moderatore, orologio)

        def prova(email: str) -> int:
            return client.post(
                "/proposals",
                headers=con_chiave(token, moderatore, orologio()),
                json={
                    "power": "roles_assign",
                    "subject_id": email,
                    "reason": MOTIVO,
                    "action": "install:admin",
                },
            ).status_code

        assert prova("due@example.org") == 403
        assert prova("nessuno@example.org") == 403
        with store._read() as db:
            refused = db.execute(
                "SELECT COUNT(*) FROM audit_log WHERE operator_id = ? AND allowed = 0",
                (moderatore[0].operator_id,),
            ).fetchone()[0]
        assert refused == 2

    def test_a_proposal_needs_a_reason(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.post(
            "/proposals",
            headers=con_chiave(token, admin, orologio()),
            json={"power": "account_delete", "subject_id": BERSAGLIO, "reason": "  "},
        )

        assert risposta.status_code == 403

    def test_the_full_ceremony(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, secondo, orologio
    ) -> None:
        """**Due persone, due chiavi, e la proposta passa.**"""
        uno = entra(client, store, passkeys, admin, orologio)
        due = entra(client, store, passkeys, secondo, orologio)

        proposta = client.post(
            "/proposals",
            headers=con_chiave(uno, admin, orologio()),
            json={"power": "account_delete", "subject_id": BERSAGLIO, "reason": MOTIVO},
        )
        assert proposta.status_code == 201

        approvata = client.post(
            f"/proposals/{proposta.json()['proposal_id']}/approval",
            headers=con_chiave(due, secondo, orologio()),
        )

        assert approvata.status_code == 200
        assert approvata.json()["approved_by"] == secondo[0].operator_id

    def test_approving_your_own_is_403(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, secondo, orologio
    ) -> None:
        """**S6 conta le teste**, e da HTTP il conto non cambia: con un secondo
        operatore in servizio non c'e' l'eccezione di D564."""
        token = entra(client, store, passkeys, admin, orologio)
        proposta = client.post(
            "/proposals",
            headers=con_chiave(token, admin, orologio()),
            json={"power": "account_delete", "subject_id": BERSAGLIO, "reason": MOTIVO},
        )

        risposta = client.post(
            f"/proposals/{proposta.json()['proposal_id']}/approval",
            headers=con_chiave(token, admin, orologio()),
        )

        assert risposta.status_code == 403

    def test_the_only_operator_approves_and_it_says_alone(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """Da soli si approva, e la risposta lo dice (D564)."""
        token = entra(client, store, passkeys, admin, orologio)
        proposta = client.post(
            "/proposals",
            headers=con_chiave(token, admin, orologio()),
            json={"power": "account_delete", "subject_id": BERSAGLIO, "reason": MOTIVO},
        )

        risposta = client.post(
            f"/proposals/{proposta.json()['proposal_id']}/approval",
            headers=con_chiave(token, admin, orologio()),
        )

        assert risposta.status_code == 200
        assert risposta.json()["alone"] is True

    def test_somebody_elses_key_does_not_pass(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, secondo, orologio
    ) -> None:
        """**Due operatori nella stessa stanza** (D369).

        Il gettone e' del primo, la chiave del secondo: non passa.
        """
        uno = entra(client, store, passkeys, admin, orologio)

        risposta = client.post(
            "/proposals",
            headers=con_chiave(uno, secondo, orologio()),
            json={"power": "account_delete", "subject_id": BERSAGLIO, "reason": MOTIVO},
        )

        assert risposta.status_code == 401

    def test_a_stale_key_does_not_pass(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        orologio.now = NOW + timedelta(minutes=5)

        risposta = client.post(
            "/proposals",
            headers=con_chiave(token, admin, NOW),
            json={"power": "account_delete", "subject_id": BERSAGLIO, "reason": MOTIVO},
        )

        assert risposta.status_code == 401

    def test_a_power_without_four_eyes_is_422(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """Chiedere la cerimonia dove non serve e' un errore del client."""
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.post(
            "/proposals",
            headers=con_chiave(token, admin, orologio()),
            json={"power": "audit_read", "subject_id": BERSAGLIO, "reason": MOTIVO},
        )

        assert risposta.status_code == 422

    def test_the_body_cannot_say_who_proposes(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, secondo, orologio
    ) -> None:
        """**S1**: chi agisce lo dice il gettone, non il corpo.

        Un `proposed_by` in piu' si ignora, e la proposta resta di chi ha il
        gettone — non di chi si e' scritto nel JSON.
        """
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.post(
            "/proposals",
            headers=con_chiave(token, admin, orologio()),
            json={
                "power": "account_delete",
                "subject_id": BERSAGLIO,
                "reason": MOTIVO,
                "proposed_by": secondo[0].operator_id,
            },
        )

        assert risposta.status_code == 201
        assert risposta.json()["proposed_by"] == admin[0].operator_id


def utente(store: Store, orologio: Orologio, tag: str = "vittima") -> str:
    """Un account da cancellare, con lo `user_id` che la cerimonia bersaglia."""
    utente = store.create_user(
        user_id=f"user-{tag}",
        email=f"{tag}@example.test",
        user_tag=tag,
        now=orologio(),
    )
    return utente.user_id


def approvazione(
    client: TestClient,
    store: Store,
    passkeys: Passkeys,
    admin,
    secondo,
    orologio: Orologio,
    subject_id: str,
    power: str = "account_delete",
    action: str | None = None,
) -> tuple[str, str]:
    """La cerimonia intera, e torna il gettone di chi spende e l'id approvato."""
    uno = entra(client, store, passkeys, admin, orologio)
    due = entra(client, store, passkeys, secondo, orologio)

    proposta = client.post(
        "/proposals",
        headers=con_chiave(uno, admin, orologio()),
        json={"power": power, "subject_id": subject_id, "reason": MOTIVO, "action": action},
    )
    assert proposta.status_code == 201
    proposal_id = proposta.json()["proposal_id"]

    approvata = client.post(
        f"/proposals/{proposal_id}/approval",
        headers=con_chiave(due, secondo, orologio()),
    )
    assert approvata.status_code == 200
    return uno, proposal_id


class TestTheCeremonyAuthorisesSomething:
    """D400: la prima azione irreversibile che **obbedisce** alla cerimonia."""

    def test_the_account_goes_with_a_spent_approval(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, secondo, orologio
    ) -> None:
        """Due teste, due chiavi, **e l'account non c'e' piu'**."""
        bersaglio = utente(store, orologio)
        token, proposal_id = approvazione(
            client, store, passkeys, admin, secondo, orologio, bersaglio
        )

        risposta = client.delete(
            f"/users/{bersaglio}",
            headers=bearer(token),
            params={"proposal_id": proposal_id},
        )

        assert risposta.status_code == 204
        assert store.user_by_id(bersaglio) is None

    def test_without_an_approval_nothing_happens(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """**Il potere da solo non basta**: un Admin non cancella da se' (S6)."""
        bersaglio = utente(store, orologio)
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.delete(
            f"/users/{bersaglio}",
            headers=bearer(token),
            params={"proposal_id": "mai-proposta"},
        )

        assert risposta.status_code == 403
        assert store.user_by_id(bersaglio) is not None

    def test_an_approval_is_spent_once(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, secondo, orologio
    ) -> None:
        """Chi ne ottiene una per un account **non ne cancella dieci** (D368d)."""
        primo = utente(store, orologio, "vittima")
        secondo_utente = utente(store, orologio, "altra")
        token, proposal_id = approvazione(client, store, passkeys, admin, secondo, orologio, primo)

        assert (
            client.delete(
                f"/users/{primo}", headers=bearer(token), params={"proposal_id": proposal_id}
            ).status_code
            == 204
        )

        rispesa = client.delete(
            f"/users/{secondo_utente}",
            headers=bearer(token),
            params={"proposal_id": proposal_id},
        )

        assert rispesa.status_code == 403
        assert store.user_by_id(secondo_utente) is not None

    def test_an_approval_does_not_travel_to_another_account(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, secondo, orologio
    ) -> None:
        """**D368c da HTTP**: approvata su uno, non si spende sull'altro.

        E' il guasto peggiore della serie: far approvare la cancellazione di un
        account di prova per spenderla su quello vero.
        """
        approvato = utente(store, orologio, "vittima")
        vero = utente(store, orologio, "altra")
        token, proposal_id = approvazione(
            client, store, passkeys, admin, secondo, orologio, approvato
        )

        risposta = client.delete(
            f"/users/{vero}", headers=bearer(token), params={"proposal_id": proposal_id}
        )

        assert risposta.status_code == 403
        assert store.user_by_id(vero) is not None
        assert store.user_by_id(approvato) is not None

    def test_an_unknown_subject_does_not_burn_the_approval(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, secondo, orologio
    ) -> None:
        """404 **prima** di spendere: un id sbagliato non costa la cerimonia."""
        bersaglio = utente(store, orologio)
        token, proposal_id = approvazione(
            client, store, passkeys, admin, secondo, orologio, bersaglio
        )

        assert (
            client.delete(
                "/users/user-inesistente",
                headers=bearer(token),
                params={"proposal_id": proposal_id},
            ).status_code
            == 404
        )

        assert (
            client.delete(
                f"/users/{bersaglio}", headers=bearer(token), params={"proposal_id": proposal_id}
            ).status_code
            == 204
        )

    def test_a_moderator_cannot_spend(
        self,
        client: TestClient,
        store: Store,
        passkeys: Passkeys,
        admin,
        secondo,
        moderatore,
        orologio,
    ) -> None:
        """Chi spende deve avere il potere, non solo l'id della proposta."""
        bersaglio = utente(store, orologio)
        _, proposal_id = approvazione(client, store, passkeys, admin, secondo, orologio, bersaglio)
        token = entra(client, store, passkeys, moderatore, orologio)

        risposta = client.delete(
            f"/users/{bersaglio}", headers=bearer(token), params={"proposal_id": proposal_id}
        )

        assert risposta.status_code == 403
        assert store.user_by_id(bersaglio) is not None

    def test_deleting_needs_a_token(
        self, client: TestClient, store: Store, orologio: Orologio
    ) -> None:
        """S1: senza gettone non si arriva nemmeno alla cerimonia."""
        bersaglio = utente(store, orologio)

        risposta = client.delete(f"/users/{bersaglio}", params={"proposal_id": "qualsiasi"})

        assert risposta.status_code == 401
        assert store.user_by_id(bersaglio) is not None


class TestAssigningARole:
    """D401: l'altro potere sotto quattro occhi, e le due porte che non si aprono."""

    def test_a_role_changes_with_a_spent_approval(
        self,
        client: TestClient,
        store: Store,
        passkeys: Passkeys,
        admin,
        secondo,
        moderatore,
        orologio,
    ) -> None:
        """Due teste, due chiavi, **e il ruolo cambia**."""
        bersaglio = moderatore[0].operator_id
        token, proposal_id = approvazione(
            client,
            store,
            passkeys,
            admin,
            secondo,
            orologio,
            bersaglio,
            power="roles_assign",
            action="role:admin",
        )

        risposta = client.put(
            f"/operators/{bersaglio}/role",
            headers=bearer(token),
            params={"proposal_id": proposal_id},
            json={"role": "admin"},
        )

        assert risposta.status_code == 200
        assert risposta.json()["role"] == "admin"
        assert store.operator_by_id(bersaglio).role is AdminRole.admin

    def test_without_an_approval_the_role_holds(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, moderatore, orologio
    ) -> None:
        """**Un Admin non se ne fa un secondo da solo** (S6)."""
        bersaglio = moderatore[0].operator_id
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.put(
            f"/operators/{bersaglio}/role",
            headers=bearer(token),
            params={"proposal_id": "mai-proposta"},
            json={"role": "admin"},
        )

        assert risposta.status_code == 403
        assert store.operator_by_id(bersaglio).role is AdminRole.moderator

    def test_an_approval_does_not_travel_to_another_operator(
        self,
        client: TestClient,
        store: Store,
        passkeys: Passkeys,
        admin,
        secondo,
        moderatore,
        orologio,
    ) -> None:
        """D368c: approvata su uno, non si spende sull'altro."""
        altro = operatore(store, passkeys, "terzo@example.test", AdminRole.moderator, 9)
        token, proposal_id = approvazione(
            client,
            store,
            passkeys,
            admin,
            secondo,
            orologio,
            moderatore[0].operator_id,
            power="roles_assign",
            action="role:admin",
        )

        risposta = client.put(
            f"/operators/{altro[0].operator_id}/role",
            headers=bearer(token),
            params={"proposal_id": proposal_id},
            json={"role": "admin"},
        )

        assert risposta.status_code == 403
        assert store.operator_by_id(altro[0].operator_id).role is AdminRole.moderator


class TestInstallingAnOperator:
    """D717: il secondo operatore entra dalla cerimonia, non da un endpoint libero."""

    EMAIL = "nuovo@example.test"

    def test_an_operator_is_installed_with_a_spent_approval(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, secondo, orologio
    ) -> None:
        """Il recapito arriva maiuscolo: bersaglio e riga stanno sul normalizzato."""
        token, proposal_id = approvazione(
            client,
            store,
            passkeys,
            admin,
            secondo,
            orologio,
            " Nuovo@Example.test ",
            power="roles_assign",
            action="install:moderator",
        )

        risposta = client.post(
            "/operators",
            headers=bearer(token),
            params={"proposal_id": proposal_id},
            json={"email": self.EMAIL, "role": "moderator"},
        )

        assert risposta.status_code == 201
        creato = store.operator_by_email(self.EMAIL)
        assert creato is not None and creato.role is AdminRole.moderator
        assert "email" not in risposta.json()

    def test_without_an_approval_nobody_is_installed(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.post(
            "/operators",
            headers=bearer(token),
            params={"proposal_id": "mai-proposta"},
            json={"email": self.EMAIL, "role": "admin"},
        )

        assert risposta.status_code == 403
        assert store.operator_by_email(self.EMAIL) is None

    def test_an_approval_for_a_moderator_does_not_install_an_admin(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, secondo, orologio
    ) -> None:
        token, proposal_id = approvazione(
            client,
            store,
            passkeys,
            admin,
            secondo,
            orologio,
            self.EMAIL,
            power="roles_assign",
            action="install:moderator",
        )

        risposta = client.post(
            "/operators",
            headers=bearer(token),
            params={"proposal_id": proposal_id},
            json={"email": self.EMAIL, "role": "admin"},
        )

        assert risposta.status_code == 403
        assert store.operator_by_email(self.EMAIL) is None

    def test_an_approval_does_not_travel_to_another_address(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, secondo, orologio
    ) -> None:
        token, proposal_id = approvazione(
            client,
            store,
            passkeys,
            admin,
            secondo,
            orologio,
            self.EMAIL,
            power="roles_assign",
            action="install:admin",
        )

        risposta = client.post(
            "/operators",
            headers=bearer(token),
            params={"proposal_id": proposal_id},
            json={"email": "altro@example.test", "role": "admin"},
        )

        assert risposta.status_code == 403
        assert store.operator_by_email("altro@example.test") is None

    def test_an_existing_address_is_a_conflict(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, secondo, orologio
    ) -> None:
        """Gia' alla proposta, e anche per un revocato: la riga resta (D401)."""
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.post(
            "/proposals",
            headers=con_chiave(token, admin, orologio()),
            json={
                "power": "roles_assign",
                "subject_id": "  DUE@EXAMPLE.ORG",
                "reason": MOTIVO,
                "action": "install:moderator",
            },
        )

        assert risposta.status_code == 409
        assert risposta.json()["detail"] == "already_an_operator"


class TestNobodyIsLeftWithoutAnAdmin:
    """Le due porte che non si aprono: da li' non si rimedia da dentro."""

    def test_the_last_admin_cannot_be_demoted(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, secondo, orologio
    ) -> None:
        """**409 e non 403**: il permesso c'e', lo stato del sistema dice di no.

        Si parte da due Admin (`admin` e `secondo`). Declassare `secondo`
        **passa**, perche' ne resta uno; declassare l'ultimo **non passa**, e la
        differenza fra le due risposte e' tutto il test: da un sistema senza
        Admin non si rimedia da dentro.
        """
        uno = entra(client, store, passkeys, admin, orologio)
        due = entra(client, store, passkeys, secondo, orologio)

        def declassa(
            bersaglio: str, chi_propone, token_propone: str, chi_approva, token_approva: str
        ):
            proposta = client.post(
                "/proposals",
                headers=con_chiave(token_propone, chi_propone, orologio()),
                json={
                    "power": "roles_assign",
                    "subject_id": bersaglio,
                    "reason": MOTIVO,
                    "action": "role:moderator",
                },
            )
            assert proposta.status_code == 201
            proposal_id = proposta.json()["proposal_id"]
            assert (
                client.post(
                    f"/proposals/{proposal_id}/approval",
                    headers=con_chiave(token_approva, chi_approva, orologio()),
                ).status_code
                == 200
            )
            return client.put(
                f"/operators/{bersaglio}/role",
                headers=bearer(token_propone),
                params={"proposal_id": proposal_id},
                json={"role": "moderator"},
            )

        assert store.active_admins() == 2

        # Il penultimo si declassa: ne resta uno.
        assert declassa(secondo[0].operator_id, admin, uno, secondo, due).status_code == 200
        assert store.active_admins() == 1

        # L'ultimo no. Serve un secondo paio d'occhi che abbia il potere: il
        # `secondo` ora e' Moderator, quindi si insedia un Admin nuovo per
        # approvare — e resta il fatto che gli Admin in servizio sarebbero due.
        terzo = operatore(store, passkeys, "terzo@example.test", AdminRole.admin, 9)
        tre = entra(client, store, passkeys, terzo, orologio)
        assert store.active_admins() == 2

        # Si revoca `terzo` **dopo** aver ottenuto l'approvazione, cosi' al
        # momento della spesa `admin` e' davvero l'ultimo.
        proposta = client.post(
            "/proposals",
            headers=con_chiave(uno, admin, orologio()),
            json={
                "power": "roles_assign",
                "subject_id": admin[0].operator_id,
                "reason": MOTIVO,
                "action": "role:moderator",
            },
        )
        proposal_id = proposta.json()["proposal_id"]
        assert (
            client.post(
                f"/proposals/{proposal_id}/approval",
                headers=con_chiave(tre, terzo, orologio()),
            ).status_code
            == 200
        )
        store.revoke_operator(operator_id=terzo[0].operator_id, now=orologio())
        assert store.active_admins() == 1

        risposta = client.put(
            f"/operators/{admin[0].operator_id}/role",
            headers=bearer(uno),
            params={"proposal_id": proposal_id},
            json={"role": "moderator"},
        )

        assert risposta.status_code == 409
        assert risposta.json()["detail"] == "last_admin"
        assert store.operator_by_id(admin[0].operator_id).role is AdminRole.admin

    def test_the_last_admin_cannot_be_revoked(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, secondo, orologio
    ) -> None:
        """Stessa porta, dall'altro verso: l'ultimo resta.

        Chi spende qui e' diventato Moderator, quindi cade sul 403 **prima**
        del 409 (D642): il ruolo si guarda prima del bersaglio. Un Admin che
        spende non puo' trovare l'ultimo Admin in un altro — sarebbe se stesso,
        cioe' `self_revocation`; la `WHERE` di `revoke_operator` resta la
        difesa contro le corse (`test_hardening_d617.py`).
        """
        uno = entra(client, store, passkeys, admin, orologio)
        due = entra(client, store, passkeys, secondo, orologio)

        # `secondo` propone di revocare `admin`, e `admin` approva: le teste
        # sono due, e chi spende e' `secondo`.
        proposta = client.post(
            "/proposals",
            headers=con_chiave(due, secondo, orologio()),
            json={
                "power": "roles_assign",
                "subject_id": admin[0].operator_id,
                "reason": MOTIVO,
                "action": "revoke",
            },
        )
        proposal_id = proposta.json()["proposal_id"]
        assert (
            client.post(
                f"/proposals/{proposal_id}/approval",
                headers=con_chiave(uno, admin, orologio()),
            ).status_code
            == 200
        )

        # Ora `secondo` smette di essere Admin: `admin` resta l'ultimo.
        store.set_operator_role(operator_id=secondo[0].operator_id, role=AdminRole.moderator)
        assert store.active_admins() == 1

        risposta = client.delete(
            f"/operators/{admin[0].operator_id}",
            headers=bearer(due),
            params={"proposal_id": proposal_id},
        )

        assert risposta.status_code == 403
        assert store.active_admins() == 1
        assert store.operator_by_id(admin[0].operator_id).is_active

    def test_you_cannot_revoke_yourself(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, secondo, orologio
    ) -> None:
        """**E' il solo gesto che toglie la console a chi lo fa.**"""
        token, proposal_id = approvazione(
            client,
            store,
            passkeys,
            admin,
            secondo,
            orologio,
            admin[0].operator_id,
            power="roles_assign",
            action="revoke",
        )

        risposta = client.delete(
            f"/operators/{admin[0].operator_id}",
            headers=bearer(token),
            params={"proposal_id": proposal_id},
        )

        assert risposta.status_code == 409
        assert risposta.json()["detail"] == "self_revocation"
        assert store.operator_by_id(admin[0].operator_id).is_active


class TestRevoking:
    """Si revoca, non si cancella — e vale subito."""

    def test_the_row_stays_and_the_audit_keeps_the_name(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, secondo, orologio
    ) -> None:
        """**`audit_log` nomina `operator_id`**: la riga non puo' sparire (S4)."""
        bersaglio = secondo[0].operator_id
        token, proposal_id = approvazione(
            client,
            store,
            passkeys,
            admin,
            secondo,
            orologio,
            bersaglio,
            power="roles_assign",
            action="revoke",
        )

        risposta = client.delete(
            f"/operators/{bersaglio}",
            headers=bearer(token),
            params={"proposal_id": proposal_id},
        )

        assert risposta.status_code == 200
        revocato = store.operator_by_id(bersaglio)
        assert revocato is not None
        assert not revocato.is_active
        assert any(
            riga.operator_id == bersaglio for riga in store.audit_entries(since_seq=0, limit=500)
        )

    def test_a_revoked_operator_cannot_act_with_a_fresh_token(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, secondo, orologio
    ) -> None:
        """**Il gettone e' ancora fresco, e non vale piu'** (D401).

        Preso il gettone *prima* della revoca: un ruolo tolto che valesse fino
        alla scadenza sarebbe mezz'ora di poteri dopo la revoca.
        """
        suo = entra(client, store, passkeys, secondo, orologio)
        assert client.get("/audit", headers=bearer(suo)).status_code == 200

        token, proposal_id = approvazione(
            client,
            store,
            passkeys,
            admin,
            secondo,
            orologio,
            secondo[0].operator_id,
            power="roles_assign",
            action="revoke",
        )
        assert (
            client.delete(
                f"/operators/{secondo[0].operator_id}",
                headers=bearer(token),
                params={"proposal_id": proposal_id},
            ).status_code
            == 200
        )

        assert client.get("/audit", headers=bearer(suo)).status_code == 401

    def test_the_guard_refuses_a_revoked_operator_on_its_own(
        self, client: TestClient, store: Store, passkeys: Passkeys, secondo, orologio
    ) -> None:
        """**La revoca vale anche se una sessione sopravvive.**

        `revoke_operator` cancella le sessioni aperte, quindi il 401 arriverebbe
        comunque — e proprio per questo il test non passa di li': si revoca
        **dopo** aver preso il gettone, scrivendo la colonna direttamente, e si
        guarda cosa fa la guardia da sola. Senza `is_active` in `authorise()`
        una sessione dimenticata varrebbe fino alla scadenza, e questo e' il
        solo test che se ne accorge.
        """
        suo = entra(client, store, passkeys, secondo, orologio)
        assert client.get("/audit", headers=bearer(suo)).status_code == 200

        # La colonna soltanto: le sessioni restano dove sono.
        with store._write() as db:
            db.execute(
                "UPDATE operators SET revoked_at = ? WHERE operator_id = ?",
                (orologio().isoformat(), secondo[0].operator_id),
            )

        assert client.get("/audit", headers=bearer(suo)).status_code == 403

    def test_revoking_twice_is_404(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, secondo, orologio
    ) -> None:
        """Revocare due volte non e' un gesto riuscito."""
        bersaglio = secondo[0].operator_id
        token, proposal_id = approvazione(
            client,
            store,
            passkeys,
            admin,
            secondo,
            orologio,
            bersaglio,
            power="roles_assign",
            action="revoke",
        )
        assert (
            client.delete(
                f"/operators/{bersaglio}",
                headers=bearer(token),
                params={"proposal_id": proposal_id},
            ).status_code
            == 200
        )

        terzo = operatore(store, passkeys, "terzo@example.test", AdminRole.admin, 9)
        uno = entra(client, store, passkeys, admin, orologio)
        due = entra(client, store, passkeys, terzo, orologio)
        proposta = client.post(
            "/proposals",
            headers=con_chiave(uno, admin, orologio()),
            json={
                "power": "roles_assign",
                "subject_id": bersaglio,
                "reason": MOTIVO,
                "action": "revoke",
            },
        )
        client.post(
            f"/proposals/{proposta.json()['proposal_id']}/approval",
            headers=con_chiave(due, terzo, orologio()),
        )

        risposta = client.delete(
            f"/operators/{bersaglio}",
            headers=bearer(uno),
            params={"proposal_id": proposta.json()["proposal_id"]},
        )

        assert risposta.status_code == 404


class TestVerifyingARefuge:
    """D403: il terzo potere con un endpoint, e il primo **senza cerimonia**."""

    def test_a_refuge_is_verified_and_read_back(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """Un gesto solo, da una persona sola: `refuge_verify` non e' a quattro
        occhi perche' **si disfa**."""
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.put(
            "/refuges/rifbrioschi",
            headers=con_chiave(token, admin, orologio()),
            json={
                "tag": "rifbrioschi",
                "email": "gestione@brioschi.it",
                "reason": "documenti verificati il 2026-09-01",
            },
        )

        assert risposta.status_code == 200
        assert risposta.json() == {
            "tag": "rifbrioschi",
            "email": "gestione@brioschi.it",
            "user_role": False,
        }
        assert store.refuge_registry()["rifbrioschi"] == "gestione@brioschi.it"

    def test_it_needs_a_reason(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """S7: senza il motivo l'audit direbbe *cosa* senza *perche'*."""
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.put(
            "/refuges/rifbrioschi",
            headers=con_chiave(token, admin, orologio()),
            json={"tag": "rifbrioschi", "email": "gestione@brioschi.it", "reason": "   "},
        )

        assert risposta.status_code == 403
        assert "rifbrioschi" not in store.refuge_registry()

    def test_the_tag_in_the_path_and_in_the_body_must_agree(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """Verificare un tag guardandone un altro e' D368c senza cerimonia."""
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.put(
            "/refuges/rifbrioschi",
            headers=con_chiave(token, admin, orologio()),
            json={"tag": "rifporta", "email": "gestione@brioschi.it", "reason": MOTIVO},
        )

        assert risposta.status_code == 422
        assert store.refuge_registry() == {}

    def test_a_moderator_cannot_verify(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        """D56: i rifugi sono piattaforma, non contenuti."""
        token = entra(client, store, passkeys, moderatore, orologio)

        risposta = client.put(
            "/refuges/rifbrioschi",
            headers=con_chiave(token, moderatore, orologio()),
            json={"tag": "rifbrioschi", "email": "gestione@brioschi.it", "reason": MOTIVO},
        )

        assert risposta.status_code == 403
        assert store.refuge_registry() == {}

    def test_verifying_needs_a_token(self, client: TestClient, store: Store) -> None:
        """S1: nascondere un pulsante non e' sicurezza."""
        risposta = client.put(
            "/refuges/rifbrioschi",
            json={"tag": "rifbrioschi", "email": "gestione@brioschi.it", "reason": MOTIVO},
        )

        assert risposta.status_code == 401
        assert store.refuge_registry() == {}

    def test_reassigning_is_not_an_error(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """Un rifugio cambia gestione, e la casella con lui (D196)."""
        token = entra(client, store, passkeys, admin, orologio)
        for email in ("vecchia@brioschi.it", "nuova@brioschi.it"):
            risposta = client.put(
                "/refuges/rifbrioschi",
                headers=con_chiave(token, admin, orologio()),
                json={"tag": "rifbrioschi", "email": email, "reason": MOTIVO},
            )
            assert risposta.status_code == 200

        assert store.refuge_registry()["rifbrioschi"] == "nuova@brioschi.it"

    def test_a_refuge_is_removed(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        store.verify_refuge(
            tag="rifbrioschi", email="gestione@brioschi.it", verified_by=None, now=orologio()
        )

        risposta = client.request(
            "DELETE",
            "/refuges/rifbrioschi",
            headers=con_chiave(token, admin, orologio()),
            json={"reason": MOTIVO},
        )

        assert risposta.status_code == 204
        assert store.refuge_registry() == {}

    def test_removing_one_that_is_not_there_is_404(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.request(
            "DELETE",
            "/refuges/mai-esistito",
            headers=con_chiave(token, admin, orologio()),
            json={"reason": MOTIVO},
        )

        assert risposta.status_code == 404

    def test_the_list_is_for_who_can_write_it(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, moderatore, orologio
    ) -> None:
        """**Un elenco di recapiti e' quel che serve a chi prepara un phishing**
        (R17): chi non puo' verificare non ha ragione di leggerlo."""
        store.verify_refuge(
            tag="rifbrioschi", email="gestione@brioschi.it", verified_by=None, now=orologio()
        )
        suo = entra(client, store, passkeys, admin, orologio)
        altrui = entra(client, store, passkeys, moderatore, orologio)

        assert client.get("/refuges", headers=bearer(altrui)).status_code == 403

        risposta = client.get("/refuges", headers=bearer(suo))
        assert risposta.status_code == 200
        assert risposta.json() == [
            {"tag": "rifbrioschi", "email": "gestione@brioschi.it", "user_role": False}
        ]


class TestVerifyingACompany:
    """D454a: il gemello dei rifugi, con un campo in piu' e un rifiuto in piu'."""

    def test_a_company_is_verified_and_read_back(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.put(
            "/companies/marchiox",
            headers=con_chiave(token, admin, orologio()),
            json={
                "tag": "marchiox",
                "email": "vetrina@marchiox.it",
                "name": "Marchio X S.r.l.",
                "reason": "visura camerale verificata il 2026-09-01",
            },
        )

        assert risposta.status_code == 200
        assert risposta.json() == {
            "tag": "marchiox",
            "email": "vetrina@marchiox.it",
            "name": "Marchio X S.r.l.",
            # Nessuna vetrina finche' l'Admin non le apre (D832e).
            "kinds": [],
            "user_role": False,
        }
        assert store.company_registry()["marchiox"] == "vetrina@marchiox.it"
        assert store.company_name("marchiox") == "Marchio X S.r.l."

    def test_it_needs_a_reason(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """S7, come per i rifugi."""
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.put(
            "/companies/marchiox",
            headers=con_chiave(token, admin, orologio()),
            json={
                "tag": "marchiox",
                "email": "vetrina@marchiox.it",
                "name": "Marchio X S.r.l.",
                "reason": "   ",
            },
        )

        assert risposta.status_code == 403
        assert "marchiox" not in store.company_registry()

    def test_the_tag_in_the_path_and_in_the_body_must_agree(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.put(
            "/companies/marchiox",
            headers=con_chiave(token, admin, orologio()),
            json={
                "tag": "marchioy",
                "email": "vetrina@marchiox.it",
                "name": "Marchio X S.r.l.",
                "reason": MOTIVO,
            },
        )

        assert risposta.status_code == 422
        assert store.company_registry() == {}

    def test_a_moderator_cannot_verify(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        """D56: chi e' un'azienda e' piattaforma, non contenuto."""
        token = entra(client, store, passkeys, moderatore, orologio)

        risposta = client.put(
            "/companies/marchiox",
            headers=con_chiave(token, moderatore, orologio()),
            json={
                "tag": "marchiox",
                "email": "vetrina@marchiox.it",
                "name": "Marchio X S.r.l.",
                "reason": MOTIVO,
            },
        )

        assert risposta.status_code == 403
        assert store.company_registry() == {}

    def test_verifying_needs_a_token(self, client: TestClient, store: Store) -> None:
        """S1: nascondere un pulsante non e' sicurezza."""
        risposta = client.put(
            "/companies/marchiox",
            json={
                "tag": "marchiox",
                "email": "vetrina@marchiox.it",
                "name": "Marchio X S.r.l.",
                "reason": MOTIVO,
            },
        )

        assert risposta.status_code == 401
        assert store.company_registry() == {}

    def test_reassigning_is_not_an_error(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """Un marchio cambia di mano, e con lui la casella e il nome."""
        token = entra(client, store, passkeys, admin, orologio)
        for email, nome in (
            ("vecchia@marchiox.it", "Marchio X S.n.c."),
            ("nuova@marchiox.it", "Marchio X S.r.l."),
        ):
            risposta = client.put(
                "/companies/marchiox",
                headers=con_chiave(token, admin, orologio()),
                json={
                    "tag": "marchiox",
                    "email": email,
                    "name": nome,
                    "reason": MOTIVO,
                },
            )
            assert risposta.status_code == 200

        assert store.company_registry()["marchiox"] == "nuova@marchiox.it"
        assert store.company_name("marchiox") == "Marchio X S.r.l."

    def test_anche_utente_si_accende_dalla_verifica(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.put(
            "/companies/alfa",
            headers=con_chiave(token, admin, orologio()),
            json={
                "tag": "alfa",
                "email": "vetrina@alfa.it",
                "name": "Alfa S.r.l.",
                "reason": MOTIVO,
                "user_role": True,
            },
        )

        assert risposta.status_code == 200
        assert risposta.json()["user_role"] is True
        assert store.user_role_of("vetrina@alfa.it") is True
        righe = store.audit_entries(since_seq=0, limit=500)
        assert [r for r in righe if r.power.value == "company_verify" and r.allowed]

    def test_anche_utente_risponde_la_riga_non_la_mail(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """Acceso sull'azienda, spento dal rifugio: la scheda del rifugio dice
        spento (quel che ha scritto), la mail resta Utente per l'azienda."""
        token = entra(client, store, passkeys, admin, orologio)
        store.verify_company(
            tag="alfa",
            email="x@alfa.it",
            name="Alfa",
            verified_by="op",
            now=orologio(),
            user_role=True,
        )

        risposta = client.put(
            "/refuges/rifalfa",
            headers=con_chiave(token, admin, orologio()),
            json={"tag": "rifalfa", "email": "x@alfa.it", "reason": MOTIVO, "user_role": False},
        )

        assert risposta.status_code == 200
        assert risposta.json()["user_role"] is False
        assert store.user_role_of("x@alfa.it") is True
        elenco = client.get("/companies", headers=con_chiave(token, admin, orologio())).json()
        assert [c["user_role"] for c in elenco if c["tag"] == "alfa"] == [True]

    def test_una_mail_puo_essere_rifugio_e_azienda(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        store.verify_refuge(
            tag="rifbrioschi", email="gestione@brioschi.it", verified_by=None, now=orologio()
        )

        risposta = client.put(
            "/companies/alfa",
            headers=con_chiave(token, admin, orologio()),
            json={
                "tag": "alfa",
                "email": "gestione@brioschi.it",
                "name": "Alfa S.r.l.",
                "reason": MOTIVO,
            },
        )

        assert risposta.status_code == 200
        assert store.company_registry()["alfa"] == "gestione@brioschi.it"
        assert store.refuge_registry()["rifbrioschi"] == "gestione@brioschi.it"

    def test_un_tag_di_una_persona_non_si_sposta(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """409 `tag_in_use` su entrambi i registri; la stessa mail non confligge."""
        token = entra(client, store, passkeys, admin, orologio)
        store.create_user(user_id="u-p", email="persona@example.org", user_tag="alfa", now=NOW)

        for percorso, extra in (("companies", {"name": "Alfa"}), ("refuges", {})):
            risposta = client.put(
                f"/{percorso}/alfa",
                headers=con_chiave(token, admin, orologio()),
                json={"tag": "alfa", "email": "altro@example.org", "reason": MOTIVO, **extra},
            )
            assert risposta.status_code == 409
            assert risposta.json()["detail"] == "tag_in_use"
        assert store.company_registry() == {}
        assert store.refuge_registry() == {}

        risposta = client.put(
            "/companies/alfa",
            headers=con_chiave(token, admin, orologio()),
            json={"tag": "alfa", "email": "Persona@example.org", "name": "Alfa", "reason": MOTIVO},
        )
        assert risposta.status_code == 200

    def test_un_rifugio_di_prima_di_d842_si_riassegna(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """c16-M2 (D897): la gestione vecchia portava il tag del registro (D442).
        Il cambio di gestione le da' un tag di passaggio, non un 409."""
        store.verify_refuge(
            tag="rifbrioschi", email="vecchia@brioschi.it", verified_by=None, now=NOW
        )
        store.create_user(
            user_id="u-old", email="vecchia@brioschi.it", user_tag="rifbrioschi", now=NOW
        )
        token = entra(client, store, passkeys, admin, orologio)
        risposta = client.put(
            "/refuges/rifbrioschi",
            headers=con_chiave(token, admin, orologio()),
            json={"tag": "rifbrioschi", "email": "nuova@brioschi.it", "reason": MOTIVO},
        )
        assert risposta.status_code == 200, risposta.text
        assert store.refuge_registry()["rifbrioschi"] == "nuova@brioschi.it"
        vecchia = store.user_by_id("u-old")
        assert vecchia is not None
        assert vecchia.user_tag != "rifbrioschi"
        assert store.user_by_tag("rifbrioschi") is None

    def test_a_company_is_removed(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        store.verify_company(
            tag="marchiox",
            email="vetrina@marchiox.it",
            name="Marchio X S.r.l.",
            verified_by=None,
            now=orologio(),
        )

        risposta = client.request(
            "DELETE",
            "/companies/marchiox",
            headers=con_chiave(token, admin, orologio()),
            json={"reason": MOTIVO},
        )

        assert risposta.status_code == 204
        assert store.company_registry() == {}

    def test_removing_one_that_is_not_there_is_404(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.request(
            "DELETE",
            "/companies/mai-esistita",
            headers=con_chiave(token, admin, orologio()),
            json={"reason": MOTIVO},
        )

        assert risposta.status_code == 404

    def test_the_list_is_for_who_can_write_it(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, moderatore, orologio
    ) -> None:
        """R17, come per i rifugi: e' un elenco di recapiti."""
        store.verify_company(
            tag="marchiox",
            email="vetrina@marchiox.it",
            name="Marchio X S.r.l.",
            verified_by=None,
            now=orologio(),
        )
        suo = entra(client, store, passkeys, admin, orologio)
        altrui = entra(client, store, passkeys, moderatore, orologio)

        assert client.get("/companies", headers=bearer(altrui)).status_code == 403

        risposta = client.get("/companies", headers=bearer(suo))
        assert risposta.status_code == 200
        assert risposta.json() == [
            {
                "tag": "marchiox",
                "email": "vetrina@marchiox.it",
                "name": "Marchio X S.r.l.",
                "kinds": [],
                "user_role": False,
            }
        ]

    def test_verifying_is_recorded(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """S4, come per i rifugi: fuori dalla cerimonia il registro va scritto
        lo stesso."""
        token = entra(client, store, passkeys, admin, orologio)

        client.put(
            "/companies/marchiox",
            headers=con_chiave(token, admin, orologio()),
            json={
                "tag": "marchiox",
                "email": "vetrina@marchiox.it",
                "name": "Marchio X S.r.l.",
                "reason": MOTIVO,
            },
        )

        righe = store.audit_entries(since_seq=0, limit=500)
        scritte = [r for r in righe if r.power.value == "company_verify" and r.allowed]
        assert scritte, "il gesto non e' entrato nel registro"
        assert scritte[-1].subject_id == "marchiox"
        assert scritte[-1].reason == MOTIVO

    def test_reading_the_list_is_not_recorded(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """D369d: un registro che annota le consultazioni seppellisce i gesti."""
        token = entra(client, store, passkeys, admin, orologio)
        prima = len(store.audit_entries(since_seq=0, limit=500))

        assert client.get("/companies", headers=bearer(token)).status_code == 200

        assert len(store.audit_entries(since_seq=0, limit=500)) == prima


class TestTheRegisterOutsideTheCeremony:
    """**Un potere esercitato senza lasciare traccia e' cio' che S4 esclude.**

    La cerimonia scriveva nel registro da se' (`FourEyes._record`); le rotte che
    non ci passano non avevano nessuno che lo facesse — e il buco non si vedeva
    perche' fin qui nessuna rotta usciva dalla cerimonia.
    """

    def test_verifying_is_recorded(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)

        client.put(
            "/refuges/rifbrioschi",
            headers=con_chiave(token, admin, orologio()),
            json={"tag": "rifbrioschi", "email": "gestione@brioschi.it", "reason": MOTIVO},
        )

        righe = store.audit_entries(since_seq=0, limit=500)
        scritte = [r for r in righe if r.power.value == "refuge_verify" and r.allowed]
        assert scritte, "il gesto non e' entrato nel registro"
        assert scritte[-1].subject_id == "rifbrioschi"
        assert scritte[-1].reason == MOTIVO

    def test_a_refusal_is_recorded_too(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        """**Chi prova un potere che non ha e' un fatto che vale la pena
        vedere** (D363): un registro dei soli successi direbbe che nessuno ci
        ha provato."""
        token = entra(client, store, passkeys, moderatore, orologio)

        client.put(
            "/refuges/rifbrioschi",
            headers=con_chiave(token, moderatore, orologio()),
            json={"tag": "rifbrioschi", "email": "gestione@brioschi.it", "reason": MOTIVO},
        )

        righe = store.audit_entries(since_seq=0, limit=500)
        rifiuti = [r for r in righe if r.power.value == "refuge_verify" and not r.allowed]
        assert rifiuti, "il rifiuto non e' entrato nel registro"

    def test_reading_the_list_is_not_recorded(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """**Leggere non si registra**, come `/audit` (D369d): un registro che
        annota le consultazioni seppellisce i gesti sotto le occhiate."""
        token = entra(client, store, passkeys, admin, orologio)
        prima = len(store.audit_entries(since_seq=0, limit=500))

        assert client.get("/refuges", headers=bearer(token)).status_code == 200

        assert len(store.audit_entries(since_seq=0, limit=500)) == prima


SHA = "f310bd0413e2e4512b27f4046d418664e8e1d3bf31603c2a70e23de06c167e4d"


LETTURE = [
    "/showcase/categories",
    "/showcase/items",
    "/screens",
    "/parameters",
    "/refuges",
    "/companies",
    "/suspensions",
    "/login-lockouts",
    "/reports",
    "/takedowns",
    "/catalogs",
    "/disciplines",
    "/audit",
    "/audit/chain",
]


class TestAReadingRefusalIsRecorded:
    @pytest.mark.parametrize("path", LETTURE)
    def test_a_refused_read_leaves_a_row(
        self,
        client: TestClient,
        store: Store,
        passkeys: Passkeys,
        admin,
        moderatore,
        orologio,
        path,
    ) -> None:
        """**Il rifiuto si registra anche sulle letture** (S4, D363): non
        registrare le consultazioni riuscite e' una scelta, tacere su chi
        prova un elenco che non puo' leggere no. Chi non ha il potere —
        Admin o Moderator — deve lasciare una riga."""
        rifiutati = 0
        for coppia in (admin, moderatore):
            token = entra(client, store, passkeys, coppia, orologio)
            prima = [r for r in store.audit_entries(since_seq=0, limit=500) if not r.allowed]
            risposta = client.get(path, headers=bearer(token))
            if risposta.status_code != 403:
                continue
            rifiutati += 1
            dopo = [r for r in store.audit_entries(since_seq=0, limit=500) if not r.allowed]
            assert len(dopo) == len(prima) + 1, f"{path}: rifiuto non registrato"
        assert rifiutati, f"{path}: nessuno dei due ruoli e' rifiutato, il test non prova niente"


def pacchetto(**extra):
    """Una voce del listino, nella forma del corpo."""
    return {
        "zone": "IT-25",
        "kind": "maps",
        "version": "3",
        "url": "https://esempio.invalid/it-25.pmtiles",
        "sha256": SHA,
        "reason": MOTIVO,
        **extra,
    }


def disciplina(**extra):
    return {
        "id": "canyoning",
        "name": "Canyoning",
        "colour": "#2E6DA4",
        "icon": "water",
        "reason": MOTIVO,
        **extra,
    }


class TestPublishingACatalog:
    """D404: il listino esce dall'ambiente, e `catalogs_publish` ha un endpoint."""

    def test_a_package_is_published_and_read_back(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.put("/catalogs", headers=bearer(token), json=pacchetto())

        assert risposta.status_code == 200
        assert risposta.json()["zone"] == "IT-25"
        assert store.catalog_packages()[0]["sha256"] == SHA

    def test_a_kind_the_app_does_not_know_is_refused(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """**Annunciarlo sarebbe un tasto che non fa niente** sulla schermata
        Database: nessun device scaricherebbe mai quella voce."""
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.put("/catalogs", headers=bearer(token), json=pacchetto(kind="poster"))

        assert risposta.status_code == 422
        assert store.catalog_packages() == []

    def test_without_a_fingerprint_it_does_not_even_parse(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """**Senza impronta il device non puo' verificare** (D272c): l'unica
        difesa non diventa facoltativa passando dalla console."""
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.put("/catalogs", headers=bearer(token), json=pacchetto(sha256="corta"))

        assert risposta.status_code == 422
        assert store.catalog_packages() == []

    @pytest.mark.parametrize("zona", ["../..", "..", "IT-25/../..", "it-25", ""])
    def test_a_zone_that_is_a_path_is_refused(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio, zona: str
    ) -> None:
        """**La zona diventa un percorso sul telefono** (D631): `../..` faceva
        cancellare all'installatore la cartella del database."""
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.put("/catalogs", headers=bearer(token), json=pacchetto(zone=zona))

        assert risposta.status_code == 422
        assert store.catalog_packages() == []

    def test_the_reason_travels_but_is_not_demanded(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """**`catalogs_publish` non e' in `REASON_REQUIRED`**, ed e' giusto: quel
        elenco copre cio' che tocca il contenuto o l'account **di qualcuno**
        (S7), e un pacchetto pubblico non e' il dato di nessuno (D272).

        Il motivo si manda lo stesso e **finisce nel registro**: dice *perche'*
        un listino e' cambiato, che a un audit serve — ma non e' una condizione
        per agire, o si scriverebbe a caso per superarla.
        """
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.put("/catalogs", headers=bearer(token), json=pacchetto(reason="  "))

        assert risposta.status_code == 200
        righe = [
            r
            for r in store.audit_entries(since_seq=0, limit=500)
            if r.power.value == "catalogs_publish"
        ]
        assert righe, "il gesto non e' entrato nel registro"

    def test_a_moderator_cannot_publish(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        token = entra(client, store, passkeys, moderatore, orologio)

        risposta = client.put("/catalogs", headers=bearer(token), json=pacchetto())

        assert risposta.status_code == 403
        assert store.catalog_packages() == []

    def test_publishing_needs_a_token(self, client: TestClient, store: Store) -> None:
        assert client.put("/catalogs", json=pacchetto()).status_code == 401
        assert store.catalog_packages() == []

    def test_a_package_is_withdrawn_and_the_row_goes(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """**Si cancella, al contrario di una disciplina**: chi ce l'ha se lo
        tiene, e chi non ce l'ha non deve vederlo."""
        token = entra(client, store, passkeys, admin, orologio)
        client.put("/catalogs", headers=bearer(token), json=pacchetto())

        risposta = client.request(
            "DELETE",
            "/catalogs",
            headers=bearer(token),
            params={"zone": "IT-25", "kind": "maps"},
            json={"reason": MOTIVO},
        )

        assert risposta.status_code == 204
        assert store.catalog_packages() == []

    def test_withdrawing_what_is_not_there_is_404(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.request(
            "DELETE",
            "/catalogs",
            headers=bearer(token),
            params={"zone": "IT-99", "kind": "maps"},
            json={"reason": MOTIVO},
        )

        assert risposta.status_code == 404


class TestRegisteringADiscipline:
    """D404: `disciplines_register`, e **si spegne invece di sparire** (D383)."""

    def test_a_discipline_is_registered(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.put("/disciplines/canyoning", headers=bearer(token), json=disciplina())

        assert risposta.status_code == 200
        assert risposta.json()["enabled"] is True
        assert store.registered_disciplines()[0]["id"] == "canyoning"

    def test_the_four_core_ones_cannot_be_registered(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """**Due sorgenti per la stessa disciplina si contraddirebbero** senza
        che nessuno se ne accorga: le quattro stanno nel catalogo chiuso del
        device (D334)."""
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.put(
            "/disciplines/climbing",
            headers=bearer(token),
            json=disciplina(id="climbing", name="Arrampicata"),
        )

        assert risposta.status_code == 422
        assert store.registered_disciplines() == []

    def test_the_id_in_the_path_and_in_the_body_must_agree(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.put(
            "/disciplines/canyoning", headers=bearer(token), json=disciplina(id="ferrata")
        )

        assert risposta.status_code == 422
        assert store.registered_disciplines() == []

    def test_a_malformed_id_is_refused(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.put(
            "/disciplines/Canyoning!", headers=bearer(token), json=disciplina(id="Canyoning!")
        )

        assert risposta.status_code == 422

    def test_withdrawing_turns_it_off_and_keeps_the_row(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """**Il vincolo di D383**: l'indice e' l'elenco intero, e una riga
        cancellata non direbbe ai telefoni che e' stata ritirata."""
        token = entra(client, store, passkeys, admin, orologio)
        client.put("/disciplines/canyoning", headers=bearer(token), json=disciplina())

        risposta = client.request(
            "DELETE", "/disciplines/canyoning", headers=bearer(token), json={"reason": MOTIVO}
        )

        assert risposta.status_code == 204
        righe = store.registered_disciplines()
        assert len(righe) == 1, "la riga e' sparita: l'indice non e' piu' l'elenco intero"
        assert righe[0]["enabled"] is False

    def test_the_reason_travels_in_the_body_not_the_query(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """In query il motivo finiva nei log d'accesso (S7): la query non basta piu'."""
        token = entra(client, store, passkeys, admin, orologio)
        client.put("/disciplines/canyoning", headers=bearer(token), json=disciplina())

        in_query = client.delete(
            "/disciplines/canyoning", headers=bearer(token), params={"reason": MOTIVO}
        )

        assert in_query.status_code == 422
        assert store.registered_disciplines()[0]["enabled"] is True

    def test_withdrawing_twice_is_404(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        client.put("/disciplines/canyoning", headers=bearer(token), json=disciplina())
        client.request(
            "DELETE", "/disciplines/canyoning", headers=bearer(token), json={"reason": MOTIVO}
        )

        risposta = client.request(
            "DELETE", "/disciplines/canyoning", headers=bearer(token), json={"reason": MOTIVO}
        )

        assert risposta.status_code == 404

    def test_the_lists_are_for_who_can_write_them(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, moderatore, orologio
    ) -> None:
        suo = entra(client, store, passkeys, admin, orologio)
        altrui = entra(client, store, passkeys, moderatore, orologio)

        assert client.get("/catalogs", headers=bearer(altrui)).status_code == 403
        assert client.get("/disciplines", headers=bearer(altrui)).status_code == 403
        assert client.get("/catalogs", headers=bearer(suo)).status_code == 200
        assert client.get("/disciplines", headers=bearer(suo)).status_code == 200

    def test_both_powers_are_recorded(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """S4: fuori dalla cerimonia registra `_guard`, e vale per tutti."""
        token = entra(client, store, passkeys, admin, orologio)

        client.put("/catalogs", headers=bearer(token), json=pacchetto())
        client.put("/disciplines/canyoning", headers=bearer(token), json=disciplina())

        poteri = [r.power.value for r in store.audit_entries(since_seq=0, limit=500) if r.allowed]
        assert "catalogs_publish" in poteri
        assert "disciplines_register" in poteri


class TestSuspendingFromTheCommunity:
    """D397: **il primo potere del Moderator con un endpoint.**"""

    def test_a_moderator_suspends(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        bersaglio = utente(store, orologio, "sospeso")
        token = entra(client, store, passkeys, moderatore, orologio)

        risposta = client.put(
            f"/suspensions/{bersaglio}",
            headers=con_chiave(token, moderatore, orologio()),
            json={"reason": "bio segnalata da tre persone"},
        )

        assert risposta.status_code == 200
        assert store.is_suspended(bersaglio) is True

    def test_an_admin_cannot(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """**D56: i poteri sono disgiunti**, e sospendere e' contenuto.

        Non e' una gerarchia: l'Admin non e' un Moderator con qualcosa in piu'.
        """
        bersaglio = utente(store, orologio, "sospeso")
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.put(
            f"/suspensions/{bersaglio}",
            headers=con_chiave(token, admin, orologio()),
            json={"reason": MOTIVO},
        )

        assert risposta.status_code == 403
        assert store.is_suspended(bersaglio) is False

    def test_it_needs_a_reason(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        """`community_suspend` sta in `REASON_REQUIRED` (S7): tocca l'account
        di qualcuno."""
        bersaglio = utente(store, orologio, "sospeso")
        token = entra(client, store, passkeys, moderatore, orologio)

        risposta = client.put(
            f"/suspensions/{bersaglio}",
            headers=con_chiave(token, moderatore, orologio()),
            json={"reason": "  "},
        )

        assert risposta.status_code == 403
        assert store.is_suspended(bersaglio) is False

    def test_an_unknown_subject_is_404(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        token = entra(client, store, passkeys, moderatore, orologio)

        risposta = client.put(
            "/suspensions/mai-esistito",
            headers=con_chiave(token, moderatore, orologio()),
            json={"reason": MOTIVO},
        )

        assert risposta.status_code == 404

    def test_suspending_needs_a_token(self, client: TestClient, store: Store, orologio) -> None:
        bersaglio = utente(store, orologio, "sospeso")

        risposta = client.put(f"/suspensions/{bersaglio}", json={"reason": MOTIVO})

        assert risposta.status_code == 401
        assert store.is_suspended(bersaglio) is False

    def test_it_is_lifted_and_the_list_shows_who_is_out(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        """**L'elenco e' da dove si revoca**: senza, una sospensione dimenticata
        sarebbe perpetua — e D56 dice «temporaneamente»."""
        bersaglio = utente(store, orologio, "sospeso")
        token = entra(client, store, passkeys, moderatore, orologio)
        client.put(
            f"/suspensions/{bersaglio}",
            headers=con_chiave(token, moderatore, orologio()),
            json={"reason": MOTIVO},
        )

        elenco = client.get("/suspensions", headers=bearer(token))
        assert elenco.status_code == 200
        assert [r["user_id"] for r in elenco.json()] == [bersaglio]

        tolta = client.request(
            "DELETE",
            f"/suspensions/{bersaglio}",
            headers=con_chiave(token, moderatore, orologio()),
            json={"reason": MOTIVO},
        )

        assert tolta.status_code == 204
        assert store.is_suspended(bersaglio) is False
        assert client.get("/suspensions", headers=bearer(token)).json() == []

    def test_lifting_one_that_is_not_there_is_404(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        bersaglio = utente(store, orologio, "sospeso")
        token = entra(client, store, passkeys, moderatore, orologio)

        risposta = client.request(
            "DELETE",
            f"/suspensions/{bersaglio}",
            headers=con_chiave(token, moderatore, orologio()),
            json={"reason": MOTIVO},
        )

        assert risposta.status_code == 404

    def test_both_gestures_are_recorded(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        """S4: sospendere e revocare sono due fatti che il registro deve avere."""
        bersaglio = utente(store, orologio, "sospeso")
        token = entra(client, store, passkeys, moderatore, orologio)

        client.put(
            f"/suspensions/{bersaglio}",
            headers=con_chiave(token, moderatore, orologio()),
            json={"reason": MOTIVO},
        )
        client.request(
            "DELETE",
            f"/suspensions/{bersaglio}",
            headers=con_chiave(token, moderatore, orologio()),
            json={"reason": MOTIVO},
        )

        righe = [
            r
            for r in store.audit_entries(since_seq=0, limit=500)
            if r.power.value == "community_suspend" and r.allowed
        ]
        assert len(righe) == 2, "un gesto non e' entrato nel registro"

    def test_the_list_is_for_who_can_write_it(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, moderatore, orologio
    ) -> None:
        suo = entra(client, store, passkeys, moderatore, orologio)
        altrui = entra(client, store, passkeys, admin, orologio)

        assert client.get("/suspensions", headers=bearer(altrui)).status_code == 403
        assert client.get("/suspensions", headers=bearer(suo)).status_code == 200


class TestTheReportQueue:
    """D408: quel che arriva **verso** un Moderator, non da lui."""

    def segnalano(
        self, store: Store, orologio, chi: list[str], bersaglio: str, what: str = "photo"
    ) -> None:
        for indice, nome in enumerate(chi):
            store.report(
                reporter_id=utente(store, orologio, nome),
                subject_id=bersaglio,
                what=what,
                reason="inappropriate",
                now=orologio(),
            )

    def test_the_queue_says_how_many_and_who(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        """**Il Moderator vede chi ha segnalato**: serve a pesare — dieci
        persone diverse non sono una che insiste."""
        bersaglio = utente(store, orologio, "segnalato")
        self.segnalano(store, orologio, ["primo", "secondo"], bersaglio)
        token = entra(client, store, passkeys, moderatore, orologio)

        risposta = client.get("/reports", headers=bearer(token))

        assert risposta.status_code == 200
        voce = risposta.json()[0]
        assert voce["subject_id"] == bersaglio
        assert voce["reports"] == 2
        assert len(voce["reporters"]) == 2

    def test_the_heaviest_comes_first(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        """**Ordinata per quante**, non per data: dieci segnalazioni su una
        carta e' il caso da guardare per primo, e l'ordine cronologico lo
        seppellirebbe sotto le ultime arrivate."""
        poco = utente(store, orologio, "poco-segnalato")
        molto = utente(store, orologio, "molto-segnalato")
        self.segnalano(store, orologio, ["b", "c", "d"], molto)
        # **La leggera arriva dopo**: con le date tutte uguali l'ordine per data
        # e quello per peso coinciderebbero, e il test passerebbe comunque.
        orologio.now = orologio.now + timedelta(hours=1)
        self.segnalano(store, orologio, ["a"], poco)
        token = entra(client, store, passkeys, moderatore, orologio)

        coda = client.get("/reports", headers=bearer(token)).json()

        assert [v["subject_id"] for v in coda] == [molto, poco]

    def test_an_admin_does_not_see_it(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """**D56**: le segnalazioni sono contenuto, e i poteri sono disgiunti."""
        token = entra(client, store, passkeys, admin, orologio)

        assert client.get("/reports", headers=bearer(token)).status_code == 403

    def test_the_queue_needs_a_token(self, client: TestClient) -> None:
        assert client.get("/reports").status_code == 401

    def test_clearing_empties_it(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        """**Una coda che non si svuota e' una coda che nessuno rilegge.**"""
        bersaglio = utente(store, orologio, "segnalato")
        self.segnalano(store, orologio, ["primo", "secondo"], bersaglio)
        token = entra(client, store, passkeys, moderatore, orologio)

        svuotata = client.request(
            "DELETE",
            f"/reports/{bersaglio}",
            headers=con_chiave(token, moderatore, orologio()),
            params={"what": "photo"},
            json={"reason": "guardata, la foto va bene"},
        )

        assert svuotata.status_code == 204
        assert client.get("/reports", headers=bearer(token)).json() == []

    def test_clearing_leaves_the_other_content(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        """Foto e bio sono **due code**, come sono due rimozioni (D407b)."""
        bersaglio = utente(store, orologio, "segnalato")
        self.segnalano(store, orologio, ["primo"], bersaglio, what="photo")
        self.segnalano(store, orologio, ["secondo"], bersaglio, what="bio")
        token = entra(client, store, passkeys, moderatore, orologio)

        client.request(
            "DELETE",
            f"/reports/{bersaglio}",
            headers=con_chiave(token, moderatore, orologio()),
            params={"what": "photo"},
            json={"reason": MOTIVO},
        )

        coda = client.get("/reports", headers=bearer(token)).json()
        assert [v["what"] for v in coda] == ["bio"]

    def test_clearing_an_empty_queue_is_404(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        bersaglio = utente(store, orologio, "mai-segnalato")
        token = entra(client, store, passkeys, moderatore, orologio)

        risposta = client.request(
            "DELETE",
            f"/reports/{bersaglio}",
            headers=con_chiave(token, moderatore, orologio()),
            params={"what": "photo"},
            json={"reason": MOTIVO},
        )

        assert risposta.status_code == 404

    def test_clearing_needs_a_reason(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        """**«Guardata, va bene» e' la riga che serve** il giorno che qualcuno
        chiede perche' non e' stato fatto niente."""
        bersaglio = utente(store, orologio, "segnalato")
        self.segnalano(store, orologio, ["primo"], bersaglio)
        token = entra(client, store, passkeys, moderatore, orologio)

        risposta = client.request(
            "DELETE",
            f"/reports/{bersaglio}",
            headers=con_chiave(token, moderatore, orologio()),
            params={"what": "photo"},
            json={"reason": "   "},
        )

        assert risposta.status_code == 403
        assert client.get("/reports", headers=bearer(token)).json() != []

    def test_clearing_does_not_remove_the_content(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        """**Sono due gesti**: questo chiude la coda, non toglie niente."""
        bersaglio = utente(store, orologio, "segnalato")
        self.segnalano(store, orologio, ["primo"], bersaglio)
        token = entra(client, store, passkeys, moderatore, orologio)

        client.request(
            "DELETE",
            f"/reports/{bersaglio}",
            headers=con_chiave(token, moderatore, orologio()),
            params={"what": "photo"},
            json={"reason": MOTIVO},
        )

        assert store.taken_down(bersaglio) == frozenset()

    def test_the_deed_is_recorded(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        """S4: anche «guardata e lasciata stare» e' una decisione da registrare."""
        bersaglio = utente(store, orologio, "segnalato")
        self.segnalano(store, orologio, ["primo"], bersaglio)
        token = entra(client, store, passkeys, moderatore, orologio)

        client.request(
            "DELETE",
            f"/reports/{bersaglio}",
            headers=con_chiave(token, moderatore, orologio()),
            params={"what": "photo"},
            json={"reason": "guardata, va bene"},
        )

        righe = [
            r
            for r in store.audit_entries(since_seq=0, limit=500)
            if r.power.value == "reports_handle" and r.allowed
        ]
        assert len(righe) == 1
        assert righe[0].reason == "guardata, va bene"


class TestTakingDownAPhotoOrABio:
    """D407: **`reports_handle` esce dalla coda che non esiste** (attua R14)."""

    def test_a_moderator_takes_down_a_photo(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        bersaglio = utente(store, orologio, "moderato")
        token = entra(client, store, passkeys, moderatore, orologio)

        risposta = client.put(
            f"/takedowns/{bersaglio}",
            headers=con_chiave(token, moderatore, orologio()),
            json={"what": "photo", "reason": "non ritrae una persona"},
        )

        assert risposta.status_code == 200
        assert store.taken_down(bersaglio) == frozenset({"photo"})

    def test_photo_and_bio_are_two_separate_removals(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        """**Una faccia inadatta non rende inadatte le parole.**

        Se fossero una riga sola con due colonne, revocarne una vorrebbe dire
        rileggere l'altra per non cancellarla — e prima o poi non si rilegge.
        """
        bersaglio = utente(store, orologio, "moderato")
        token = entra(client, store, passkeys, moderatore, orologio)

        for cosa in ("photo", "bio"):
            client.put(
                f"/takedowns/{bersaglio}",
                headers=con_chiave(token, moderatore, orologio()),
                json={"what": cosa, "reason": MOTIVO},
            )
        assert store.taken_down(bersaglio) == frozenset({"photo", "bio"})

        client.request(
            "DELETE",
            f"/takedowns/{bersaglio}",
            headers=con_chiave(token, moderatore, orologio()),
            params={"what": "photo"},
            json={"reason": MOTIVO},
        )

        assert store.taken_down(bersaglio) == frozenset({"bio"}), (
            "revocare una rimozione ha portato via anche l'altra"
        )

    def test_an_admin_cannot(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """**D56: i poteri sono disgiunti**, e rimuovere un contenuto e' contenuto."""
        bersaglio = utente(store, orologio, "moderato")
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.put(
            f"/takedowns/{bersaglio}",
            headers=con_chiave(token, admin, orologio()),
            json={"what": "bio", "reason": MOTIVO},
        )

        assert risposta.status_code == 403
        assert store.taken_down(bersaglio) == frozenset()

    def test_it_needs_a_reason(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        """`reports_handle` sta in `REASON_REQUIRED` (S7): tocca il contenuto
        di qualcuno."""
        bersaglio = utente(store, orologio, "moderato")
        token = entra(client, store, passkeys, moderatore, orologio)

        risposta = client.put(
            f"/takedowns/{bersaglio}",
            headers=con_chiave(token, moderatore, orologio()),
            json={"what": "bio", "reason": "   "},
        )

        # **403 e non 422**: i soli spazi passano `min_length=1`, e a fermarli e'
        # `authorise()` — cioe' la guardia, non la forma del corpo. E' quel che
        # si vuole: il motivo e' una condizione per *agire*, non un campo.
        assert risposta.status_code == 403
        assert store.taken_down(bersaglio) == frozenset()

    def test_an_unknown_content_is_refused(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        """**Elenco chiuso**: un `what` sconosciuto sarebbe una rimozione che
        nessuna lettura applica — cioe' un 200 che non toglie niente."""
        bersaglio = utente(store, orologio, "moderato")
        token = entra(client, store, passkeys, moderatore, orologio)

        risposta = client.put(
            f"/takedowns/{bersaglio}",
            headers=con_chiave(token, moderatore, orologio()),
            json={"what": "nome", "reason": MOTIVO},
        )

        assert risposta.status_code == 422

    def test_an_unknown_subject_is_404(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        token = entra(client, store, passkeys, moderatore, orologio)

        risposta = client.put(
            "/takedowns/mai-esistito",
            headers=con_chiave(token, moderatore, orologio()),
            json={"what": "bio", "reason": MOTIVO},
        )

        assert risposta.status_code == 404

    def test_it_needs_a_token(self, client: TestClient, store: Store, orologio) -> None:
        bersaglio = utente(store, orologio, "moderato")

        risposta = client.put(f"/takedowns/{bersaglio}", json={"what": "bio", "reason": MOTIVO})

        assert risposta.status_code == 401
        assert store.taken_down(bersaglio) == frozenset()

    def test_the_list_is_where_one_puts_it_back(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        """**Senza l'elenco una rimozione temporanea diventa definitiva.**"""
        bersaglio = utente(store, orologio, "moderato")
        token = entra(client, store, passkeys, moderatore, orologio)
        client.put(
            f"/takedowns/{bersaglio}",
            headers=con_chiave(token, moderatore, orologio()),
            json={"what": "photo", "reason": MOTIVO},
        )

        elenco = client.get("/takedowns", headers=bearer(token))
        assert elenco.status_code == 200
        assert [(r["user_id"], r["what"]) for r in elenco.json()] == [(bersaglio, "photo")]

        rimessa = client.request(
            "DELETE",
            f"/takedowns/{bersaglio}",
            headers=con_chiave(token, moderatore, orologio()),
            params={"what": "photo"},
            json={"reason": MOTIVO},
        )

        assert rimessa.status_code == 204
        assert store.taken_down(bersaglio) == frozenset()
        assert client.get("/takedowns", headers=bearer(token)).json() == []

    def test_putting_back_what_was_not_taken_is_404(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        bersaglio = utente(store, orologio, "moderato")
        token = entra(client, store, passkeys, moderatore, orologio)

        risposta = client.request(
            "DELETE",
            f"/takedowns/{bersaglio}",
            headers=con_chiave(token, moderatore, orologio()),
            params={"what": "bio"},
            json={"reason": MOTIVO},
        )

        assert risposta.status_code == 404

    def test_both_gestures_are_recorded(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        """S4: togliere e rimettere sono due fatti che il registro deve avere."""
        bersaglio = utente(store, orologio, "moderato")
        token = entra(client, store, passkeys, moderatore, orologio)

        client.put(
            f"/takedowns/{bersaglio}",
            headers=con_chiave(token, moderatore, orologio()),
            json={"what": "bio", "reason": MOTIVO},
        )
        client.request(
            "DELETE",
            f"/takedowns/{bersaglio}",
            headers=con_chiave(token, moderatore, orologio()),
            params={"what": "bio"},
            json={"reason": MOTIVO},
        )

        righe = [
            r
            for r in store.audit_entries(since_seq=0, limit=500)
            if r.power.value == "reports_handle" and r.allowed
        ]
        assert len(righe) == 2, "un gesto non e' entrato nel registro"

    def test_the_list_is_for_who_can_write_it(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, moderatore, orologio
    ) -> None:
        suo = entra(client, store, passkeys, moderatore, orologio)
        altrui = entra(client, store, passkeys, admin, orologio)

        assert client.get("/takedowns", headers=bearer(altrui)).status_code == 403
        assert client.get("/takedowns", headers=bearer(suo)).status_code == 200


class TestWhatTheAnswersDoNotSay:
    def test_an_unknown_proposal_is_403_like_a_forbidden_one(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """Non 404: l'esistenza di una proposta e' essa stessa un'informazione."""
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.post(
            "/proposals/mai-esistita/approval", headers=con_chiave(token, admin, orologio())
        )

        assert risposta.status_code == 403

    def test_the_proposal_does_not_carry_emails(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """**Nessun recapito di amministratore esce da qui** (R17)."""
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.post(
            "/proposals",
            headers=con_chiave(token, admin, orologio()),
            json={"power": "account_delete", "subject_id": BERSAGLIO, "reason": MOTIVO},
        )

        assert "@" not in json.dumps(risposta.json())

    def test_a_role_without_the_power_learns_nothing_about_the_target(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, moderatore, orologio
    ) -> None:
        """**403 prima del 404 e del 409** (D642): chi non ha il potere non
        scopre se un account o un operatore esiste, ne' se e' l'ultimo Admin."""
        store.create_user(user_id="u-vero", email="vero@example.org", user_tag="@vero", now=NOW)
        admin_id = admin[0].operator_id
        mod = entra(client, store, passkeys, moderatore, orologio)

        for target in ("u-vero", "u-mai-esistito"):
            assert (
                client.delete(f"/users/{target}?proposal_id=x", headers=bearer(mod)).status_code
                == 403
            )
        for target in (admin_id, "op-mai-esistito"):
            assert (
                client.put(
                    f"/operators/{target}/role?proposal_id=x",
                    headers=bearer(mod),
                    json={"role": "moderator"},
                ).status_code
                == 403
            )
            assert (
                client.delete(f"/operators/{target}?proposal_id=x", headers=bearer(mod)).status_code
                == 403
            )

        adm = entra(client, store, passkeys, admin, orologio)
        for target in ("u-vero", "u-mai-esistito"):
            assert (
                client.put(
                    f"/suspensions/{target}", headers=bearer(adm), json={"reason": MOTIVO}
                ).status_code
                == 403
            )

        with store._read() as db:
            rifiuti = db.execute(
                "SELECT count(*) AS n FROM audit_log WHERE allowed = 0 AND power IN "
                "('account_delete', 'roles_assign', 'community_suspend')"
            ).fetchone()["n"]
        assert rifiuti == 8


class TestTheTwoAppsAreSeparate:
    """D55: deploy e host separati, non un prefisso.

    **Il guasto da impedire e' la rotta di amministrazione servita dall'app
    dell'utente**, che finirebbe sullo stesso dominio del web e dietro lo stesso
    CORS. Non e' improbabile: basta un `include_router` aggiunto per comodita'.
    """

    def test_the_user_app_serves_no_console_route(self, store: Store) -> None:
        from four_monkeys_api.app import create_app

        utente = create_app(
            settings=Settings(database_path=":memory:", google_client_id=None, dev_mode=True),
            store=store,
        )
        percorsi = {r.path for r in utente.routes if hasattr(r, "path")}

        assert "/proposals" not in percorsi
        assert "/audit" not in percorsi
        assert not any(p.startswith("/admin") for p in percorsi)

    def test_the_console_serves_no_user_route(self, client: TestClient) -> None:
        """E il contrario: dalla console non si tocca un'attivita'."""
        assert client.get("/activities/qualunque").status_code == 404
        assert client.post("/crowding", json={}).status_code == 404


class TestEnrolment:
    """La maniglia che mancava alla porta.

    `begin_registration` esisteva e non la chiamava nessuna rotta: un operatore
    insediato non poteva registrare la chiave, quindi non entrava **mai**.
    Questi test provano che la maniglia c'e' e che apre solo a chi deve.
    """

    def insediato(self, store: Store, email: str = "nuovo@example.org"):
        """Un operatore appena insediato: esiste, non ha ancora nessuna chiave."""
        return install_first_operator(store, email=email, role=AdminRole.admin, now=NOW)

    def link(self, store: Store, email: str, orologio) -> str:
        token = AdminAuth(store).request_link(email, orologio())
        assert token is not None
        return token

    def test_a_fresh_operator_can_register_a_key_and_get_in(
        self, client: TestClient, store: Store, passkeys: Passkeys, orologio
    ) -> None:
        """**Il giro dell'insediamento, da HTTP**: link, chiave nuova, poi si entra.

        E' cio' che lo script di `tools/insedia_operatore.py` prepara e che
        nessun test copriva: fin qui la console si provava con operatori la cui
        passkey era stata scritta chiamando la libreria da dentro.
        """
        operatore_nuovo = self.insediato(store)
        chiave = FakeAuthenticator(rp_id=RP_ID, origin=ORIGIN, credential_id=b"\x09" * 32)

        token = self.link(store, "nuovo@example.org", orologio)
        opzioni = client.post("/enrolment", headers={"link-token": token})
        assert opzioni.status_code == 200, opzioni.text

        sfida = base64url_to_bytes(json.loads(opzioni.json()["options"])["challenge"])
        fatto = client.post(
            "/enrolment/credential",
            headers={"link-token": token},
            json={"response": chiave.register(sfida)},
        )
        assert fatto.status_code == 201, fatto.text

        # E adesso entra davvero: registrare non fa entrare, si passa da /session.
        entrata = self.link(store, "nuovo@example.org", orologio)
        auth = passkeys.begin_authentication(operatore_nuovo, orologio())
        sfida2 = base64url_to_bytes(json.loads(auth)["challenge"])
        sessione = client.post(
            "/session",
            headers={"link-token": entrata},
            json={"response": chiave.authenticate(sfida2)},
        )
        assert sessione.status_code == 200, sessione.text

    def test_beginning_does_not_burn_the_link(
        self, client: TestClient, store: Store, orologio
    ) -> None:
        """Le opzioni si chiedono **senza consumare** il primo fattore.

        Bruciarlo alla prima chiamata lascerebbe chi ha gia' toccato la chiave
        senza nulla con cui completare la seconda.
        """
        self.insediato(store)
        token = self.link(store, "nuovo@example.org", orologio)

        assert client.post("/enrolment", headers={"link-token": token}).status_code == 200
        assert client.post("/enrolment", headers={"link-token": token}).status_code == 200

    def test_finishing_burns_the_link(self, client: TestClient, store: Store, orologio) -> None:
        """Registrata la chiave, quel gettone ha finito il suo mestiere."""
        self.insediato(store)
        chiave = FakeAuthenticator(rp_id=RP_ID, origin=ORIGIN, credential_id=b"\x0a" * 32)
        token = self.link(store, "nuovo@example.org", orologio)

        opzioni = client.post("/enrolment", headers={"link-token": token})
        sfida = base64url_to_bytes(json.loads(opzioni.json()["options"])["challenge"])
        client.post(
            "/enrolment/credential",
            headers={"link-token": token},
            json={"response": chiave.register(sfida)},
        )

        assert client.post("/enrolment", headers={"link-token": token}).status_code == 401

    def test_a_key_is_not_a_way_to_add_a_second_one(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """**Chi ha gia' una chiave non se ne aggiunge una col solo magic link.**

        E' il controllo che impedisce al primo fattore di diventare il modo per
        procurarsi il secondo: chi ha la posta di un operatore gia' attrezzato
        non entra passando di qui.
        """
        token = self.link(store, "uno@example.org", orologio)

        risposta = client.post("/enrolment", headers={"link-token": token})

        # **401 e non 409**: un codice diverso direbbe che quell'indirizzo e' di
        # un operatore con la console gia' in uso.
        assert risposta.status_code == 401

    def test_an_unknown_link_gets_nothing(self, client: TestClient, admin) -> None:
        assert client.post("/enrolment", headers={"link-token": "inventato"}).status_code == 401

    def test_an_expired_link_gets_nothing(self, client: TestClient, store: Store, orologio) -> None:
        """Cinque minuti, come per entrare: guardare non allunga la vita al link."""
        self.insediato(store)
        token = self.link(store, "nuovo@example.org", orologio)

        orologio.now = NOW + timedelta(minutes=6)

        assert client.post("/enrolment", headers={"link-token": token}).status_code == 401

    def test_a_synced_key_registers_here_too(
        self, client: TestClient, store: Store, orologio
    ) -> None:
        """D438 vale sulla rotta, non solo nella libreria.

        Una passkey di iCloud o Google **entra**: il contatore delle firme che
        non tiene rileva un clone, non lo impedisce, mentre il prezzo del
        rifiuto era che senza chiave hardware non si entrava affatto. Quel che
        resta sorvegliato e' il **cambio** di natura, in `verify`.
        """
        self.insediato(store)
        chiave = FakeAuthenticator(rp_id=RP_ID, origin=ORIGIN, credential_id=b"\x0b" * 32)
        token = self.link(store, "nuovo@example.org", orologio)

        opzioni = client.post("/enrolment", headers={"link-token": token})
        sfida = base64url_to_bytes(json.loads(opzioni.json()["options"])["challenge"])

        risposta = client.post(
            "/enrolment/credential",
            headers={"link-token": token},
            json={"response": chiave.register(sfida, synced=True, backed_up=True)},
        )

        assert risposta.status_code == 201

    def test_enrolment_is_shut_when_the_console_has_no_second_factor(
        self, store: Store, orologio
    ) -> None:
        """Senza RP ID la console e' **spenta**, e lo dice: 503, non 401.

        Qui la distinzione e' giusta e non e' una fuga di notizie: non riguarda
        chi bussa ma la configurazione del server, e chi mette in opera deve
        sapere che manca una variabile invece di cercare un guasto d'accesso.
        """
        spenta = TestClient(
            create_admin_app(
                settings=Settings(database_path=":memory:", google_client_id=None, dev_mode=False),
                store=store,
                now=orologio,
            )
        )
        self.insediato(store)
        token = self.link(store, "nuovo@example.org", orologio)

        assert spenta.post("/enrolment", headers={"link-token": token}).status_code == 503


class TestChallengesFromABrowser:
    """Le sfide, che un browser deve poter chiedere.

    `begin_authentication` esisteva senza rotta: i test la chiamavano come
    libreria, quindi il buco non si vedeva — ma nessun browser aveva modo di
    ottenere una sfida, ne' per entrare ne' per ritoccare la chiave (D369).
    """

    def test_a_browser_can_get_a_challenge_and_sign_in(
        self, client: TestClient, store: Store, admin, orologio
    ) -> None:
        """**Il giro d'accesso senza toccare la libreria**, com'e' da un browser."""
        _, key = admin
        token = AdminAuth(store).request_link("uno@example.org", orologio())
        assert token is not None

        opzioni = client.post("/session/challenge", headers={"link-token": token})
        assert opzioni.status_code == 200, opzioni.text

        sfida = base64url_to_bytes(json.loads(opzioni.json()["options"])["challenge"])
        sessione = client.post(
            "/session",
            headers={"link-token": token},
            json={"response": key.authenticate(sfida)},
        )
        assert sessione.status_code == 200, sessione.text

    def test_asking_for_a_challenge_does_not_burn_the_link(
        self, client: TestClient, store: Store, admin, orologio
    ) -> None:
        """La sfida non consuma il primo fattore: `/session` lo vuole ancora."""
        token = AdminAuth(store).request_link("uno@example.org", orologio())
        assert token is not None

        assert client.post("/session/challenge", headers={"link-token": token}).status_code == 200
        assert client.post("/session/challenge", headers={"link-token": token}).status_code == 200

    def test_someone_without_a_key_gets_no_challenge(
        self, client: TestClient, store: Store, orologio
    ) -> None:
        """**401, non una sfida vuota.**

        `allow_credentials` vuoto direbbe «usa una chiave qualunque», e
        manderebbe chi si e' appena insediato a toccarne una che il server non
        riconoscerebbe.
        """
        install_first_operator(store, email="nudo@example.org", role=AdminRole.admin, now=NOW)
        token = AdminAuth(store).request_link("nudo@example.org", orologio())
        assert token is not None

        assert client.post("/session/challenge", headers={"link-token": token}).status_code == 401

    def test_step_up_needs_a_session_not_a_link(self, client: TestClient) -> None:
        """Ritoccare la chiave e' cosa di chi e' gia' dentro (D369)."""
        assert client.post("/step-up/challenge").status_code == 401
        assert client.post("/step-up", json={"response": "x"}).status_code == 401

    def test_step_up_produces_a_proof_the_action_accepts(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, secondo, orologio
    ) -> None:
        """**La prova composta dal server e' quella che l'azione vuole.**

        E' il giro che nessun test copriva: fin qui l'header `x-step-up` lo
        scrivevano i test a mano (`con_chiave`), quindi combaciava per
        costruzione. Qui lo compone il server e lo spende un endpoint vero.
        """
        _, key = admin
        token = entra(client, store, passkeys, admin, orologio)

        sfida = client.post("/step-up/challenge", headers=bearer(token))
        assert sfida.status_code == 200, sfida.text
        challenge = base64url_to_bytes(json.loads(sfida.json()["options"])["challenge"])

        prova = client.post(
            "/step-up",
            headers=bearer(token),
            json={"response": key.authenticate(challenge)},
        )
        assert prova.status_code == 200, prova.text

        proposta = client.post(
            "/proposals",
            headers=bearer(token) | {"x-step-up": prova.json()["proof"]},
            json={
                "power": "account_delete",
                "subject_id": BERSAGLIO,
                "reason": MOTIVO,
            },
        )
        assert proposta.status_code == 201, proposta.text

    def test_a_proof_written_by_hand_does_not_work(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """**La prova non si scrive, si riceve** (D532a).

        Chi ha solo il gettone legge l'id della credenziale da
        `/step-up/challenge` e ci mette accanto l'ora: era una prova valida.
        """
        _, key = admin
        token = entra(client, store, passkeys, admin, orologio)
        artigianale = f"{key.credential_id.hex()}:{orologio().isoformat()}"

        risposta = client.post(
            "/proposals",
            headers=bearer(token) | {"x-step-up": artigianale},
            json={"power": "account_delete", "subject_id": BERSAGLIO, "reason": MOTIVO},
        )

        assert risposta.status_code == 401

    def test_a_proof_is_spent_once(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """Vale per un gesto solo (D369b): la seconda volta e' 401."""
        token = entra(client, store, passkeys, admin, orologio)
        headers = con_chiave(token, admin, orologio())
        corpo = {"tag": "rifbrioschi", "email": "gestione@brioschi.it", "reason": MOTIVO}

        prima = client.put("/refuges/rifbrioschi", headers=headers, json=corpo)
        seconda = client.put("/refuges/rifbrioschi", headers=headers, json=corpo)

        assert prima.status_code == 200, prima.text
        assert seconda.status_code == 401

    def test_verifying_a_refuge_without_the_key_is_401(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """`refuge_verify` e' in `STEP_UP_REQUIRED`: la rotta lo chiede (D532a)."""
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.put(
            "/refuges/rifbrioschi",
            headers=bearer(token),
            json={"tag": "rifbrioschi", "email": "gestione@brioschi.it", "reason": MOTIVO},
        )

        assert risposta.status_code == 401
        assert "step_up_required" in risposta.headers.get("www-authenticate", "")
        assert "rifbrioschi" not in store.refuge_registry()

    def test_a_proof_from_another_operator_does_not_work(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, secondo, orologio
    ) -> None:
        """Due operatori nella stessa stanza: la chiave dell'uno non spende per l'altro.

        `belongs_to` (D369c) lo dice gia' come libreria; qui si vede da HTTP,
        con una prova che il server stesso ha composto — quindi ben formata.
        """
        _, chiave_del_secondo = secondo
        mio = entra(client, store, passkeys, admin, orologio)
        suo = entra(client, store, passkeys, secondo, orologio)

        sfida = client.post("/step-up/challenge", headers=bearer(suo))
        challenge = base64url_to_bytes(json.loads(sfida.json()["options"])["challenge"])
        prova_altrui = client.post(
            "/step-up",
            headers=bearer(suo),
            json={"response": chiave_del_secondo.authenticate(challenge)},
        ).json()["proof"]

        risposta = client.post(
            "/proposals",
            headers=bearer(mio) | {"x-step-up": prova_altrui},
            json={"power": "account_delete", "subject_id": BERSAGLIO, "reason": MOTIVO},
        )

        assert risposta.status_code == 401


class TestAddingAKey:
    """Una chiave in piu' da dentro la console (D847)."""

    def nuova(self, client: TestClient, headers: dict[str, str], seme: int):
        chiave = FakeAuthenticator(rp_id=RP_ID, origin=ORIGIN, credential_id=bytes([seme]) * 32)
        opzioni = client.post("/passkeys/challenge", headers=headers)
        return chiave, opzioni

    def test_with_the_key_touched_now_a_second_key_registers_and_opens(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """Il giro intero: step-up, chiave nuova, e poi si entra **con quella**."""
        op, _ = admin
        token = entra(client, store, passkeys, admin, orologio)

        telefono, opzioni = self.nuova(client, con_chiave(token, admin, orologio()), 0x31)
        assert opzioni.status_code == 200, opzioni.text
        sfida = base64url_to_bytes(json.loads(opzioni.json()["options"])["challenge"])
        fatto = client.post(
            "/passkeys",
            headers=bearer(token),
            json={"response": telefono.register(sfida, synced=True, backed_up=True)},
        )
        assert fatto.status_code == 201, fatto.text
        assert len(store.passkeys_of(op.operator_id)) == 2

        # Si entra col telefono: la seconda chiave e' una chiave, non un ricordo.
        entra(client, store, passkeys, (op, telefono), orologio)

        righe = [
            r
            for r in store.audit_entries(since_seq=0, limit=500)
            if r.power == Power.passkey_register
        ]
        assert any(r.allowed and telefono.credential_id.hex() in (r.reason or "") for r in righe)

    def test_the_session_alone_adds_nothing_and_the_refusal_is_recorded(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """Un gettone rubato non si procura il secondo fattore (D847b, S4)."""
        token = entra(client, store, passkeys, admin, orologio)

        _, opzioni = self.nuova(client, bearer(token), 0x32)

        assert opzioni.status_code == 401
        assert "step_up_required" in opzioni.headers.get("www-authenticate", "")
        righe = [
            r
            for r in store.audit_entries(since_seq=0, limit=500)
            if r.power == Power.passkey_register
        ]
        assert righe and not righe[-1].allowed

    def test_a_stale_proof_does_not_work(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        vecchia = con_chiave(token, admin, orologio() - timedelta(minutes=3))

        _, opzioni = self.nuova(client, vecchia, 0x33)

        assert opzioni.status_code == 401

    def test_another_operators_proof_does_not_work(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, secondo, orologio
    ) -> None:
        """Due operatori nella stessa stanza (D369c)."""
        mio = entra(client, store, passkeys, admin, orologio)
        suo = entra(client, store, passkeys, secondo, orologio)
        prova_altrui = con_chiave(suo, secondo, orologio())["x-step-up"]

        _, opzioni = self.nuova(client, bearer(mio) | {"x-step-up": prova_altrui}, 0x34)

        assert opzioni.status_code == 401

    def test_without_a_challenge_nothing_registers(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """`/passkeys` senza la sfida di `/passkeys/challenge` non registra."""
        op, _ = admin
        token = entra(client, store, passkeys, admin, orologio)
        chiave = FakeAuthenticator(rp_id=RP_ID, origin=ORIGIN, credential_id=b"5" * 32)

        risposta = client.post(
            "/passkeys", headers=bearer(token), json={"response": chiave.register(b"\x00" * 32)}
        )

        assert risposta.status_code == 401
        assert len(store.passkeys_of(op.operator_id)) == 1

    def test_five_keys_and_no_more(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        for seme in range(0x40, 0x44):
            chiave, opzioni = self.nuova(client, con_chiave(token, admin, orologio()), seme)
            sfida = base64url_to_bytes(json.loads(opzioni.json()["options"])["challenge"])
            fatto = client.post(
                "/passkeys", headers=bearer(token), json={"response": chiave.register(sfida)}
            )
            assert fatto.status_code == 201, fatto.text

        _, sesta = self.nuova(client, con_chiave(token, admin, orologio()), 0x45)

        assert sesta.status_code == 409

    def test_a_moderator_adds_one_too(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, moderatore, orologio
    ) -> None:
        """Non e' un potere di ruolo (D847a): ognuno per se'."""
        token = entra(client, store, passkeys, moderatore, orologio)

        _, opzioni = self.nuova(client, con_chiave(token, moderatore, orologio()), 0x36)

        assert opzioni.status_code == 200, opzioni.text


class TestWhatTheSessionSaysAboutYou:
    """Ruolo e scadenza escono col gettone, l'email no."""

    def test_the_token_comes_with_role_and_expiry(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """Servono alla console per mostrare le azioni giuste — non a concedere."""
        op, key = admin
        token = AdminAuth(store).request_link("uno@example.org", orologio())
        sfida = client.post("/session/challenge", headers={"link-token": token})
        challenge = base64url_to_bytes(json.loads(sfida.json()["options"])["challenge"])

        corpo = client.post(
            "/session",
            headers={"link-token": token},
            json={"response": key.authenticate(challenge)},
        ).json()

        assert corpo["role"] == "admin"
        assert corpo["operator_id"] == op.operator_id
        assert datetime.fromisoformat(corpo["expires_at"]) == NOW + ADMIN_SESSION_TTL

    def test_no_email_comes_back(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """Un recapito di amministratore e' cio' che serve a un phishing (R17)."""
        _, key = admin
        token = AdminAuth(store).request_link("uno@example.org", orologio())
        sfida = client.post("/session/challenge", headers={"link-token": token})
        challenge = base64url_to_bytes(json.loads(sfida.json()["options"])["challenge"])

        grezzo = client.post(
            "/session",
            headers={"link-token": token},
            json={"response": key.authenticate(challenge)},
        ).text

        assert "@" not in grezzo
        assert "example.org" not in grezzo


# -- il solo link non apre la console (D677, era il ponteggio di D383) ------


def test_il_solo_link_non_apre_niente(client: TestClient, store: Store):
    """**Spento, un corpo senza firma cade come una firma sbagliata.**

    E' la meta' che conta: se questo test diventasse verde per il motivo
    sbagliato, la console sarebbe a un fattore solo **in produzione** senza che
    nessuno l'abbia deciso.
    """
    install_first_operator(store, email="solo@example.org", role=AdminRole.admin, now=NOW)
    token = AdminAuth(store).request_link("solo@example.org", NOW)

    risposta = client.post("/session", headers={"link-token": token}, json={})

    assert risposta.status_code == 401


class TestLookingUpAPerson:
    """Cercare una persona e leggerne il foglio (D439)."""

    def _iscritto(self, store: Store, *, tag: str = "@rossi") -> str:
        utente = store.create_user(user_id="u-1", email="rossi@example.org", user_tag=tag, now=NOW)
        return utente.user_id

    def test_a_moderator_cannot_look(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        """**I poteri sono disgiunti** (D56): l'anagrafica e' della piattaforma."""
        self._iscritto(store)
        token = entra(client, store, passkeys, moderatore, orologio)
        risposta = client.get("/people", params={"q": "rossi"}, headers=bearer(token))
        assert risposta.status_code == 403

    def test_searching_finds_by_tag_and_by_email(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        self._iscritto(store)
        token = entra(client, store, passkeys, admin, orologio)

        per_tag = client.get("/people", params={"q": "rossi"}, headers=bearer(token))
        assert per_tag.status_code == 200, per_tag.text
        assert [t["user_tag"] for t in per_tag.json()] == ["@rossi"]

        per_email = client.get("/people", params={"q": "example.org"}, headers=bearer(token))
        assert [t["user_id"] for t in per_email.json()] == ["u-1"]

    def test_an_empty_query_lists_nobody(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """**Non c'e' un « mostra tutti »**: sarebbe l'anagrafica intera (R17)."""
        self._iscritto(store)
        token = entra(client, store, passkeys, admin, orologio)
        vuota = client.get("/people", params={"q": "   "}, headers=bearer(token))
        assert vuota.status_code == 200
        assert vuota.json() == []

    def test_wildcards_and_short_queries_list_nobody(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """**`%` e `_` sono lettere, e servono tre caratteri** (D642): `q=%`
        dava 25 persone qualunque, cioe' l'anagrafica a pagine."""
        self._iscritto(store)
        store.create_user(user_id="u-2", email="a_b@example.org", user_tag="@a_b", now=NOW)
        token = entra(client, store, passkeys, admin, orologio)

        for q in ("%", "%%%", "___", "ro", "@ro", "%os"):
            trovati = client.get("/people", params={"q": q}, headers=bearer(token)).json()
            assert trovati == [], q

        letterale = client.get("/people", params={"q": "a_b"}, headers=bearer(token)).json()
        assert [t["user_id"] for t in letterale] == ["u-2"]

    def test_the_sheet_says_what_the_server_knows(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        user_id = self._iscritto(store)
        token = entra(client, store, passkeys, admin, orologio)

        foglio = client.get(f"/people/{user_id}", headers=bearer(token))
        assert foglio.status_code == 200, foglio.text
        letto = foglio.json()

        assert letto["user_tag"] == "@rossi"
        assert letto["suspension"] is None
        assert letto["shared_activities"] == 0
        assert letto["in_community"] is False

    def test_an_unknown_person_is_a_404(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        assert client.get("/people/nessuno", headers=bearer(token)).status_code == 404

    def test_reading_leaves_a_trace(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """**Guardare chi e' qualcuno e' un gesto** (D439d), e sta nel registro."""
        user_id = self._iscritto(store)
        token = entra(client, store, passkeys, admin, orologio)
        client.get(f"/people/{user_id}", headers=bearer(token))

        righe = client.get("/audit", headers=bearer(token)).json()
        letture = [r for r in righe if r["power"] == "users_read"]
        assert letture, "una lettura dell'anagrafica non ha lasciato traccia"
        assert letture[0]["subject_id"] == user_id
        assert letture[0]["allowed"] is True

    def test_a_refused_look_is_written_too(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        """Un rifiuto e' come si presenta chi prova poteri che non ha (D363)."""
        user_id = self._iscritto(store)
        token = entra(client, store, passkeys, moderatore, orologio)
        assert client.get(f"/people/{user_id}", headers=bearer(token)).status_code == 403

        with store._read() as db:
            righe = db.execute(
                "SELECT allowed FROM audit_log WHERE power = 'users_read'"
            ).fetchall()
        assert [r["allowed"] for r in righe] == [0]

    def test_the_sheet_never_names_a_position(self) -> None:
        """**Il vincolo di D439a, e il solo test che lo tiene.**

        Non si legge la risposta ma **la query**: un foglio che oggi non porta
        la posizione perche' nessun utente ne ha una passerebbe lo stesso, e il
        giorno che una colonna entra da sola nessuno se ne accorgerebbe. Qui
        l'elenco e' positivo per costruzione, e questo test dice che resta tale.
        """
        import inspect

        sorgente = inspect.getsource(Store.person_sheet)

        for vietata in ("latitude", "longitude", "position", "crowding"):
            assert vietata not in sorgente, (
                f"il foglio di D439 nomina «{vietata}»: la posizione di D207 "
                "non entra nell'anagrafica (S5)"
            )

        for tabella in ("users", "sessions", "community_suspensions", "community_profiles"):
            assert tabella in sorgente


class TestTheShowcase:
    """Pubblicare una vetrina dalla console (D440, attua D412)."""

    CATEGORIA: ClassVar[dict] = {
        "id": "alpinismo",
        "kind": "courses",
        "label": "Alpinismo",
        "logo": "logo-alpinismo",
        "enabled": True,
        "position": 0,
    }

    def _voce(self, **over) -> dict:
        voce = {
            "id": "corso-1",
            "kind": "courses",
            "category_id": "alpinismo",
            "title": "Corso base di alpinismo",
            "link": "https://example.org/corso",
            "price": 25000,
            "seats": 12,
            "places": ["Grignetta", "Antimedale"],
            "enabled": True,
            "position": 0,
        }
        voce.update(over)
        return voce

    def _pubblica_categoria(self, client: TestClient, token: str) -> None:
        risposta = client.put(
            "/showcase/categories/alpinismo", json=self.CATEGORIA, headers=bearer(token)
        )
        assert risposta.status_code == 200, risposta.text

    def test_a_moderator_does_not_publish(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        """**Una vetrina non e' contenuto da moderare** (D56, D440e)."""
        token = entra(client, store, passkeys, moderatore, orologio)
        risposta = client.put(
            "/showcase/categories/alpinismo", json=self.CATEGORIA, headers=bearer(token)
        )
        assert risposta.status_code == 403

    def test_publishing_and_reading_back(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        self._pubblica_categoria(client, token)

        messa = client.put("/showcase/items/corso-1", json=self._voce(), headers=bearer(token))
        assert messa.status_code == 200, messa.text
        assert messa.json()["price"] == 25000
        # **I luoghi tornano lista**, non la stringa separata da `;` del filo.
        assert messa.json()["places"] == ["Grignetta", "Antimedale"]

    def test_a_link_that_does_not_open_is_refused(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """**Il vincolo di D440b**, e il test che lo tiene.

        Un `javascript:` pubblicato da console arriverebbe a ogni telefono:
        validare solo dove si apre vuol dire fidarsi che ogni futuro lettore
        rifaccia il controllo.
        """
        token = entra(client, store, passkeys, admin, orologio)
        self._pubblica_categoria(client, token)

        for cattivo in (
            "javascript:alert(1)",
            "data:text/html,<script>",
            "file:///etc/passwd",
            "mailto:qualcuno@example.org",
            "due parole",
            "",
            # **Questi quattro hanno un host valido**, e senza il controllo
            # dello schema passerebbero: il primo e' un vettore XSS vero, dove
            # `%0a` chiude il commento e quel che segue viene eseguito. Gli
            # altri superano ogni controllo tranne quello sullo schema.
            "javascript://example.com/%0aalert(1)",
            "data://example.com/x",
            "file://example.com/etc/passwd",
            "ftp://example.com/f",
        ):
            risposta = client.put(
                "/showcase/items/corso-1",
                json=self._voce(link=cattivo),
                headers=bearer(token),
            )
            assert risposta.status_code == 422, f"il link «{cattivo}» e' stato pubblicato"

    def test_an_item_needs_a_category_of_its_own_showcase(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """Una voce dei Corsi appesa a una pastiglia delle Notizie **starebbe in
        un filtro che non la mostra mai**: la FK tiene l'esistenza, non questo.
        """
        token = entra(client, store, passkeys, admin, orologio)
        self._pubblica_categoria(client, token)

        assente = client.put(
            "/showcase/items/corso-1",
            json=self._voce(category_id="nessuna"),
            headers=bearer(token),
        )
        assert assente.status_code == 422
        assert assente.json()["detail"] == "unknown_category"

        altrove = client.put(
            "/showcase/items/corso-1", json=self._voce(kind="news"), headers=bearer(token)
        )
        assert altrove.status_code == 422
        assert altrove.json()["detail"] == "category_elsewhere"

    def test_an_unknown_showcase_is_refused(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """**Le cinque sono un elenco chiuso**: pubblicare in una sesta vetrina
        vorrebbe dire scrivere dove nessun device guarda.
        """
        token = entra(client, store, passkeys, admin, orologio)
        risposta = client.put(
            "/showcase/categories/x",
            json={**self.CATEGORIA, "id": "x", "kind": "attrezzatura"},
            headers=bearer(token),
        )
        assert risposta.status_code == 422

    def test_withdrawing_a_category_takes_its_items_with_it(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """**Spegnere il contenitore spegne il contenuto** (D440a).

        Senza, resterebbero voci in una vetrina senza la pastiglia che le
        filtra: righe che nessun filtro raggiunge piu'.
        """
        token = entra(client, store, passkeys, admin, orologio)
        self._pubblica_categoria(client, token)
        client.put("/showcase/items/corso-1", json=self._voce(), headers=bearer(token))

        spenta = client.delete("/showcase/categories/alpinismo", headers=bearer(token))
        assert spenta.status_code == 204

        # **Spenta, non sparita**: l'indice e' l'elenco intero (D383).
        categorie = client.get("/showcase/categories", headers=bearer(token)).json()
        assert [c["enabled"] for c in categorie] == [False]

        voci = client.get("/showcase/items", headers=bearer(token)).json()
        assert [v["enabled"] for v in voci] == [False]

    def test_withdrawing_twice_is_a_404(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        self._pubblica_categoria(client, token)

        prima = client.delete("/showcase/categories/alpinismo", headers=bearer(token))
        assert prima.status_code == 204
        seconda = client.delete("/showcase/categories/alpinismo", headers=bearer(token))
        assert seconda.status_code == 404

    def test_publishing_is_written_down(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """Ogni gesto sta nel registro, anche fuori dai quattro occhi (S4)."""
        token = entra(client, store, passkeys, admin, orologio)
        self._pubblica_categoria(client, token)

        righe = client.get("/audit", headers=bearer(token)).json()
        pubblicazioni = [r for r in righe if r["power"] == "showcase_publish"]
        assert pubblicazioni and pubblicazioni[0]["subject_id"] == "alpinismo"

    def test_no_column_names_a_reader(self) -> None:
        """**Il vincolo di D412**: nessuna riga lega un contenuto a chi guarda.

        Si legge **lo schema**, non una risposta: un contatore aggiunto domani
        non farebbe fallire nessun altro test, comparirebbe e basta.
        """
        from four_monkeys_api import store as store_module

        schema = store_module._SCHEMA
        inizio = schema.index("CREATE TABLE IF NOT EXISTS showcase_categories")
        vetrine = schema[inizio:]

        for vietata in ("user_id", "viewed", "views", "seen_by", "reader", "opened_by"):
            assert vietata not in vetrine, (
                f"una tabella della Vetrina nomina «{vietata}»: nessuna riga lega "
                "un contenuto a chi l'ha guardato (D412)"
            )

    def test_places_cannot_carry_the_separator(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """Un luogo col `;` dentro **si spaccherebbe in due rileggendolo** (D300)."""
        token = entra(client, store, passkeys, admin, orologio)
        self._pubblica_categoria(client, token)

        risposta = client.put(
            "/showcase/items/corso-1",
            json=self._voce(places=["Grignetta;Antimedale"]),
            headers=bearer(token),
        )
        assert risposta.status_code == 422


class TestVetrineSpegnibili:
    """Le cinque vetrine di « Altro » si spengono dalla console (D586)."""

    def test_all_five_are_listed_and_on_by_default(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        risposta = client.get("/screens", headers=bearer(token))
        assert risposta.status_code == 200
        assert {r["kind"]: r["enabled"] for r in risposta.json()} == {
            "courses": True,
            "library": True,
            "news": True,
            "products": True,
            "tips": True,
        }

    def test_switching_off_and_on_is_reflected(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        off = client.put(
            "/screens/news",
            json={"enabled": False, "reason": "manutenzione"},
            headers=con_chiave(token, admin, orologio()),
        )
        assert off.status_code == 200 and off.json()["enabled"] is False
        stato = {
            r["kind"]: r["enabled"] for r in client.get("/screens", headers=bearer(token)).json()
        }
        assert stato["news"] is False and stato["tips"] is True

        on = client.put(
            "/screens/news",
            json={"enabled": True, "reason": "ripristino"},
            headers=con_chiave(token, admin, orologio()),
        )
        assert on.json()["enabled"] is True
        assert store.screen_switches()["news"]["enabled"] is True

    def test_reason_is_required(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        chiave = con_chiave(token, admin, orologio())
        senza = client.put("/screens/news", json={"enabled": False}, headers=chiave)
        assert senza.status_code == 422
        vuoto = client.put("/screens/news", json={"enabled": False, "reason": ""}, headers=chiave)
        assert vuoto.status_code == 422
        assert store.screen_switches() == {}

    def test_only_the_five_exist(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """**Elenco chiuso** (D586a): nessun'altra schermata ha una riga."""
        token = entra(client, store, passkeys, admin, orologio)
        for chiave in ("overdue", "privacy", "account", "profile"):
            r = client.put(
                f"/screens/{chiave}",
                json={"enabled": False, "reason": "prova"},
                headers=con_chiave(token, admin, orologio()),
            )
            assert r.status_code == 404
        assert store.screen_switches() == {}

    def test_a_moderator_cannot(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        """Dell'Admin, non del Moderator (D56)."""
        token = entra(client, store, passkeys, moderatore, orologio)
        assert client.get("/screens", headers=bearer(token)).status_code == 403
        r = client.put(
            "/screens/news", json={"enabled": False, "reason": "no"}, headers=bearer(token)
        )
        assert r.status_code == 403
        assert store.screen_switches() == {}

    def test_it_is_written_down_and_refusals_too(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        client.put(
            "/screens/tips",
            json={"enabled": False, "reason": "bozza"},
            headers=con_chiave(token, admin, orologio()),
        )
        righe = client.get("/audit", headers=bearer(token)).json()
        scritte = [r for r in righe if r["power"] == "screen_switch"]
        assert scritte and scritte[0]["subject_id"] == "tips" and scritte[0]["reason"] == "bozza"

    def test_without_the_key_nothing_changes(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """Spegnere toglie qualcosa a ogni telefono: vuole la chiave (S7)."""
        token = entra(client, store, passkeys, admin, orologio)
        r = client.put(
            "/screens/news", json={"enabled": False, "reason": "x"}, headers=bearer(token)
        )
        assert r.status_code == 401
        assert store.screen_switches() == {}


class TestParametriDiPiattaforma:
    """`platform_configure` governa il tetto globale dei magic link (D614)."""

    def test_without_a_console_value_the_seed_holds(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        risposta = client.get("/parameters", headers=bearer(token))
        assert risposta.status_code == 200
        righe = {riga["key"]: riga for riga in risposta.json()}
        assert set(righe) == {
            "magic_link_global_max",
            "crowding_party_max",
            "shares_per_day",
            "login_code_format",
            "login_code_failures_max",
            "import_file_max_mb",
            "map_zone_max_mb",
            "pro_plan_enforced",
        }
        assert all(riga["source"] == "seed" for riga in righe.values())
        # I limiti del Base partono spenti (D869).
        assert righe["pro_plan_enforced"]["value"] == 0
        assert righe["magic_link_global_max"]["value"] == 2000
        # I due tetti di D640 partono dal seme del codice.
        assert righe["crowding_party_max"]["value"] == 20
        assert righe["shares_per_day"]["value"] == 5
        # Il codice d'accesso (D687): 6 cifre, 2000 errori in 15 minuti.
        assert righe["login_code_format"]["value"] == 2
        assert righe["login_code_failures_max"]["value"] == 2000
        assert righe["login_code_format"]["choices"] == {
            "1": "token",
            "2": "digits6",
            "3": "digits8",
            "4": "alnum6",
            "5": "alnum8",
        }
        assert righe["shares_per_day"]["choices"] is None

    def test_the_code_format_from_the_console_reaches_the_email(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """Scritto qui, il prossimo codice nasce nel formato nuovo (D687)."""
        token = entra(client, store, passkeys, admin, orologio)
        scritto = client.put(
            "/parameters/login_code_format",
            json={"value": 5, "reason": "otto alfanumerici"},
            headers=con_chiave(token, admin, orologio()),
        )
        assert scritto.status_code == 200, scritto.text

        code = Auth(store).request_magic_link("chi@example.com", orologio())

        assert len(code) == 8
        assert set(code) <= set("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

    def test_writing_needs_the_key_and_a_reason(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        senza_chiave = client.put(
            "/parameters/magic_link_global_max",
            json={"value": 5000, "reason": "lancio"},
            headers=bearer(token),
        )
        assert senza_chiave.status_code == 401
        senza_motivo = client.put(
            "/parameters/magic_link_global_max",
            json={"value": 5000, "reason": ""},
            headers=con_chiave(token, admin, orologio()),
        )
        assert senza_motivo.status_code == 422
        assert store.platform_parameters() == {}

    def test_an_admin_writes_it_and_it_is_audited(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        scritto = client.put(
            "/parameters/magic_link_global_max",
            json={"value": 5000, "reason": "lancio"},
            headers=con_chiave(token, admin, orologio()),
        )
        assert scritto.status_code == 200, scritto.text
        assert scritto.json()["source"] == "console"
        assert store.platform_parameter("magic_link_global_max") == 5000
        registro = client.get("/audit", headers=bearer(token)).json()
        assert any(
            r["power"] == "platform_configure" and r["subject_id"] == "magic_link_global_max=5000"
            for r in registro
        )

    @pytest.mark.parametrize("valore", [0, -1, 20_001])
    def test_out_of_bounds_is_refused(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio, valore
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        risposta = client.put(
            "/parameters/magic_link_global_max",
            json={"value": valore, "reason": "prova"},
            headers=con_chiave(token, admin, orologio()),
        )
        assert risposta.status_code == 422
        assert store.platform_parameters() == {}

    def test_only_the_listed_keys_exist(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        risposta = client.put(
            "/parameters/like_cap",
            json={"value": 30, "reason": "prova"},
            headers=con_chiave(token, admin, orologio()),
        )
        assert risposta.status_code == 404

    def test_a_moderator_cannot(
        self, client: TestClient, store: Store, passkeys: Passkeys, moderatore, orologio
    ) -> None:
        token = entra(client, store, passkeys, moderatore, orologio)
        assert client.get("/parameters", headers=bearer(token)).status_code == 403

    def test_the_app_obeys_the_console_value(self, store: Store, orologio) -> None:
        from four_monkeys_api.app import create_app

        store.set_platform_parameter(
            "magic_link_global_max", value=2, reason="prova", by="op", now=orologio()
        )
        app = create_app(
            settings=Settings(database_path=":memory:", google_client_id=None, dev_mode=True),
            store=store,
            now=orologio,
        )
        with TestClient(app) as utente:
            codici = [
                utente.post("/auth/magic-link", json={"email": f"p{i}@example.invalid"}).status_code
                for i in range(3)
            ]
        assert codici == [202, 202, 429]


class TestTheCredentialEventsLeaveATrace:
    """S4, D637, D638: il registro vede le chiavi, non le ricerche."""

    def _righe(self, store: Store, power: Power):
        return [riga for riga in store.audit_entries() if riga.power is power]

    def test_a_wrong_key_at_the_door_is_written(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """Chi ha la casella e non la chiave: **e' il tentativo da vedere**."""
        op, _ = admin
        token = AdminAuth(store).request_link("uno@example.org", orologio())
        sfida = base64url_to_bytes(
            json.loads(passkeys.begin_authentication(op, orologio()))["challenge"]
        )
        falsa = FakeAuthenticator(rp_id=RP_ID, origin=ORIGIN, credential_id=b"\x01" * 32)

        risposta = client.post(
            "/session", headers={"link-token": token}, json={"response": falsa.authenticate(sfida)}
        )

        assert risposta.status_code == 401
        rifiuti = [r for r in self._righe(store, Power.session_open) if not r.allowed]
        assert [r.operator_id for r in rifiuti] == [op.operator_id]

    def test_a_wrong_key_at_the_step_up_is_written(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        sfida = client.post("/step-up/challenge", headers=bearer(token))
        assert sfida.status_code == 200, sfida.text
        challenge = base64url_to_bytes(json.loads(sfida.json()["options"])["challenge"])
        falsa = FakeAuthenticator(rp_id=RP_ID, origin=ORIGIN, credential_id=b"\x01" * 32)

        risposta = client.post(
            "/step-up", headers=bearer(token), json={"response": falsa.authenticate(challenge)}
        )

        assert risposta.status_code == 401
        rifiuti = [r for r in self._righe(store, Power.session_open) if not r.allowed]
        assert [r.reason for r in rifiuti] == ["[step-up]"]

    def test_registering_a_key_is_written(self, client: TestClient, store: Store, orologio) -> None:
        nuovo = install_first_operator(
            store, email="nuovo@example.org", role=AdminRole.admin, now=NOW
        )
        chiave = FakeAuthenticator(rp_id=RP_ID, origin=ORIGIN, credential_id=b"\x09" * 32)
        token = AdminAuth(store).request_link("nuovo@example.org", orologio())
        opzioni = client.post("/enrolment", headers={"link-token": token})
        sfida = base64url_to_bytes(json.loads(opzioni.json()["options"])["challenge"])

        fatto = client.post(
            "/enrolment/credential",
            headers={"link-token": token},
            json={"response": chiave.register(sfida)},
        )

        assert fatto.status_code == 201, fatto.text
        [riga] = self._righe(store, Power.passkey_register)
        assert riga.subject_id == nuovo.operator_id
        assert ("09" * 32) in (riga.reason or "")

    def test_what_was_searched_is_not_written(
        self, client: TestClient, store: Store, passkeys: Passkeys, admin, orologio
    ) -> None:
        """**L'email cercata sopravviverebbe all'account** (D638)."""
        token = entra(client, store, passkeys, admin, orologio)

        client.get("/people", params={"q": "rossi@example.org"}, headers=bearer(token))

        [riga] = self._righe(store, Power.users_read)
        assert riga.subject_id is None
        assert "rossi" not in (riga.reason or "")
