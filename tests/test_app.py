"""Gli endpoint: che traducano, e che non decidano niente per conto loro."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from four_monkeys_api.app import create_app
from four_monkeys_api.auth import MAGIC_LINK_MAX, Auth, AuthError, GoogleIdentity
from four_monkeys_api.config import Settings
from four_monkeys_api.operations import DECLINED, OperationKind
from four_monkeys_api.store import Store

CLIENT_ID = "123456.apps.googleusercontent.com"
CODE_KEY = "chiave-dei-codici-di-prova-lunga-abbastanza"
NOW_FOR_PARAMS = datetime(2026, 7, 31, 8, 0, tzinfo=UTC)
ACTIVITY = "activity-sigaro-dones"

NOW = datetime(2026, 7, 31, 8, 0, tzinfo=UTC)


class FakeGoogle:
    """Google che dice quel che gli si fa dire, senza toccare la rete."""

    def __init__(self) -> None:
        self.by_token: dict[str, GoogleIdentity] = {}

    def add(self, id_token: str, email: str, at: datetime = NOW) -> None:
        self.by_token[id_token] = GoogleIdentity(
            email=email,
            email_verified=True,
            audience=CLIENT_ID,
            issuer="https://accounts.google.com",
            expires_at=at + timedelta(minutes=30),
        )

    def verify(self, id_token: str) -> GoogleIdentity:
        identity = self.by_token.get(id_token)
        if identity is None:
            raise AuthError("token sconosciuto")
        return identity


class Now:
    """Un orologio che si sposta a mano: le scadenze si provano solo cosi'."""

    def __init__(self, at: datetime = NOW) -> None:
        self.at = at

    def __call__(self) -> datetime:
        return self.at


@pytest.fixture
def clock() -> Now:
    return Now()


@pytest.fixture
def google() -> FakeGoogle:
    return FakeGoogle()


@pytest.fixture
def store() -> Store:
    created = Store()
    yield created
    created.close()


@pytest.fixture
def client(store: Store, google: FakeGoogle, clock: Now) -> TestClient:
    app = create_app(
        settings=Settings(
            database_path=":memory:",
            google_client_id=CLIENT_ID,
            dev_mode=True,
            login_code_key=CODE_KEY,
        ),
        store=store,
        verifier=google,
        now=clock,
    )
    with TestClient(app, client=("127.0.0.1", 50000)) as created:
        store.verify_refuge(
            tag="rifprova",
            email="rifprova@example.org",
            verified_by=None,
            now=clock(),
        )
        yield created


def sign_in(
    client: TestClient, google: FakeGoogle, email: str, at: datetime = NOW
) -> dict[str, str]:
    """Entra, con un ID token valido all'ora [at] dell'orologio del test."""
    google.add(f"id-{email}", email, at=at)
    response = client.post("/auth/google", json={"id_token": f"id-{email}"})
    assert response.status_code == 200
    return response.json()


def bearer(session: dict[str, str]) -> dict[str, str]:
    return {"Authorization": f"Bearer {session['token']}"}


class TestHealth:
    def test_it_answers(self, client: TestClient) -> None:
        assert client.get("/health").json() == {"status": "ok"}


class TestLocalDebug:
    def test_it_shows_a_minimal_snapshot_to_loopback_in_dev(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        session = sign_in(client, google, "autore@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(session))
        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(session),
            json={
                "op_id": "op-debug",
                "kind": OperationKind.plan_updated.value,
                "payload": {"route": "Sigaro Dones"},
            },
        )

        response = client.get("/debug/overview")

        assert response.status_code == 200
        body = response.json()
        assert body["active_sessions"] == 1
        assert body["users"] == [
            {
                "user_id": session["user_id"],
                "user_tag": "autore",
                "email": "autore@example.com",
                # Come lo serializza FastAPI: `...Z`, non `+00:00`.
                "created_at": NOW.isoformat().replace("+00:00", "Z"),
                "active_sessions": 1,
            }
        ]
        assert body["activities"][0]["activity_id"] == ACTIVITY
        assert body["activities"][0]["operation_count"] == 1
        # `author_tag` lo scrive il server (D615c).
        assert body["recent_operations"][0]["payload_keys"] == ["author_tag", "route"]
        assert "Sigaro Dones" not in response.text

    def test_it_is_hidden_outside_dev_mode(
        self, store: Store, google: FakeGoogle, clock: Now
    ) -> None:
        app = create_app(
            settings=Settings(database_path=":memory:", google_client_id=CLIENT_ID, dev_mode=False),
            store=store,
            verifier=google,
            now=clock,
        )

        with TestClient(app, client=("127.0.0.1", 50000)) as local:
            assert local.get("/debug/overview").status_code == 404

    def test_it_rejects_a_lan_client(self, store: Store, google: FakeGoogle, clock: Now) -> None:
        app = create_app(
            settings=Settings(database_path=":memory:", google_client_id=CLIENT_ID, dev_mode=True),
            store=store,
            verifier=google,
            now=clock,
        )

        with TestClient(app, client=("192.168.1.55", 50000)) as lan:
            assert lan.get("/debug/overview").status_code == 404


class TestClaimingATag:
    """Lo `@userTag` lo sceglie l'utente, e il server dice si' o no (D145)."""

    def test_a_free_tag_is_granted(self, client: TestClient, google: FakeGoogle) -> None:
        session = sign_in(client, google, "riccardo@example.com")

        response = client.put("/me/tag", headers=bearer(session), json={"user_tag": "@Ragno"})

        assert response.status_code == 200
        assert response.json()["user_tag"] == "ragno"
        # E da quel momento e' con quello che ti si trova: e' tutto il punto.
        assert client.get("/me", headers=bearer(session)).json()["user_tag"] == "ragno"

    def test_a_taken_tag_is_refused_and_says_so(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        first = sign_in(client, google, "riccardo@example.com")
        second = sign_in(client, google, "chiodo@example.com")
        client.put("/me/tag", headers=bearer(first), json={"user_tag": "ragno"})

        response = client.put("/me/tag", headers=bearer(second), json={"user_tag": "ragno"})

        # 409 e non 404: qui la domanda la fa chi vuole **essere trovato**, e un
        # no senza motivo lo lascerebbe a indovinare per sempre.
        assert response.status_code == 409

    def test_asking_for_the_one_you_have_is_not_a_conflict(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        session = sign_in(client, google, "riccardo@example.com")
        client.put("/me/tag", headers=bearer(session), json={"user_tag": "ragno"})

        again = client.put("/me/tag", headers=bearer(session), json={"user_tag": "ragno"})

        # Su una rete che va e viene ritentare e' il caso normale.
        assert again.status_code == 200

    @pytest.mark.parametrize("tag", ["ab", "sedici_caratteri", "Con Spazi", "chiodo!", "chio-do"])
    def test_a_malformed_tag_is_refused(
        self, client: TestClient, google: FakeGoogle, tag: str
    ) -> None:
        session = sign_in(client, google, "riccardo@example.com")

        response = client.put("/me/tag", headers=bearer(session), json={"user_tag": tag})

        assert response.status_code == 422

    def test_nobody_renames_somebody_else(self, client: TestClient) -> None:
        assert client.put("/me/tag", json={"user_tag": "ragno"}).status_code == 401


class TestTheSessionSaysWhetherTheTagIsChosen:
    """Mail gia' registrata o nuova: l'accesso lo dice (D563).

    Il tag inventato al primo accesso (D145) esiste solo perche' la colonna e'
    `NOT NULL`: l'app non lo deve adottare, e senza questo campo non lo
    distinguerebbe da uno scelto.
    """

    def test_a_new_mailbox_has_no_chosen_tag(self, client: TestClient, google: FakeGoogle) -> None:
        session = sign_in(client, google, "riccardo@example.com")

        assert session["tag_confirmed"] is False

    def test_after_claiming_it_the_next_access_brings_it(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        first = sign_in(client, google, "riccardo@example.com")
        client.put("/me/tag", headers=bearer(first), json={"user_tag": "ragno"})

        again = sign_in(client, google, "riccardo@example.com")

        assert again["tag_confirmed"] is True
        assert again["user_tag"] == "ragno"

    def test_asking_again_for_the_invented_one_confirms_it(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """Chi c'era prima di D563 riscrive il suo tag, e passa."""
        first = sign_in(client, google, "riccardo@example.com")
        client.put("/me/tag", headers=bearer(first), json={"user_tag": first["user_tag"]})

        assert sign_in(client, google, "riccardo@example.com")["tag_confirmed"] is True

    def test_a_pure_refuge_has_no_personal_tag_to_choose(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """Il tag del registro arriva come ruolo, non come `@usertag` (spec ruoli).
        Senza ruolo Utente non c'e' un `@usertag` da scegliere: confermato."""
        session = sign_in(client, google, "rifprova@example.org")

        assert session["tag_confirmed"] is True
        assert session["user_tag"] != "rifprova"
        assert {"role": "refuge", "tag": "rifprova"} in session["roles"]

    def test_the_refuge_access_does_not_move_who_holds_the_tag(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        """Riscrive D532d: l'accesso del rifugio non sposta piu' nessuno."""
        squatter = sign_in(client, google, "riccardo@example.com")
        store.rename_user(user_id=squatter["user_id"], user_tag="rifprova")

        refuge = sign_in(client, google, "rifprova@example.org")
        after = sign_in(client, google, "riccardo@example.com")

        assert refuge["user_tag"] != "rifprova"
        assert after["user_tag"] == "rifprova"


class TestTheAccountKindComesFromTheServer:
    """Che tipo di account sia lo dice **chi entra**, non il telefono (D210).

    E' quel che permette di usare lo stesso dispositivo per entrare come
    persona e come rifugio: si cambia casella, non impostazione.
    """

    def test_a_refuge_mailbox_signs_in_as_a_refuge(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        session = sign_in(client, google, "rifprova@example.org")
        assert session["account_kind"] == "refuge"

    def test_anybody_else_signs_in_as_a_person(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        session = sign_in(client, google, "riccardo@example.com")
        assert session["account_kind"] == "user"

    def test_it_does_not_depend_on_having_claimed_the_tag_yet(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """Il tipo si sa **entrando**, senza che il tag sia stato chiesto.

        Deve valere subito: e' con questo che l'app sceglie quale guscio
        aprire, e a quel punto nessuno ha rivendicato niente. Il tag del
        registro arriva **nei ruoli**, non come `@usertag` (spec ruoli).
        """
        session = sign_in(client, google, "rifprova@example.org")
        me = client.get("/me", headers=bearer(session)).json()

        assert me["account_kind"] == "refuge"
        assert me["user_tag"] != "rifprova"
        assert {"role": "refuge", "tag": "rifprova"} in me["roles"]

    def test_the_magic_link_says_it_too(self, client: TestClient, store: Store, clock: Now) -> None:
        """Le due strade d'accesso devono rispondere uguale (D69).

        Entrare per posta e entrare con Google sono lo stesso ingresso: se
        solo una delle due dicesse il tipo, aprire l'app in un modo o
        nell'altro darebbe due schermate diverse alla stessa persona.

        Il codice si chiede a `Auth` sullo stesso store e con la stessa chiave
        del server: dalla `POST` non esce — va per posta, ed e' il punto.
        """
        auth = Auth(store, login_code_key=CODE_KEY.encode())
        code = auth.request_magic_link("rifprova@example.org", clock.at)

        session = client.post(
            "/auth/magic-link/redeem",
            json={"email": "rifprova@example.org", "code": code},
        ).json()

        assert session["account_kind"] == "refuge"


class TestForcingTheKindToTryBothFaces:
    """Con una casella sola si provano tutte e due le facce dell'app (D211)."""

    def _client(self, store: Store, google: FakeGoogle, clock: Now, forced: str) -> TestClient:
        app = create_app(
            settings=Settings(
                database_path=":memory:",
                google_client_id=CLIENT_ID,
                dev_mode=True,
                force_roles=(forced,),
            ),
            store=store,
            verifier=google,
            now=clock,
        )
        return TestClient(app, client=("127.0.0.1", 50000))

    def test_an_ordinary_mailbox_signs_in_as_a_refuge(
        self, store: Store, google: FakeGoogle, clock: Now
    ) -> None:
        # Una casella qualunque, che non e' quella di nessun rifugio.
        with self._client(store, google, clock, "refuge") as client:
            session = sign_in(client, google, "prova@example.org")

        assert session["account_kind"] == "refuge"

    def test_and_a_refuge_mailbox_can_be_a_person(
        self, store: Store, google: FakeGoogle, clock: Now
    ) -> None:
        """Vale nei due versi: e' quel che serve per rifare la prova al
        contrario senza cambiare casella."""
        with self._client(store, google, clock, "user") as client:
            session = sign_in(client, google, "rifprova@example.org")

        assert session["account_kind"] == "user"

    def test_it_does_not_hand_out_a_refuge_tag(
        self, store: Store, google: FakeGoogle, clock: Now
    ) -> None:
        """**Cambia la faccia, non i permessi.**

        Entrare come rifugio per prova non deve dare il tag di un rifugio
        vero: un tag di registro non e' mai un `@usertag` (spec ruoli).
        """
        with self._client(store, google, clock, "refuge") as client:
            store.verify_refuge(
                tag="rifprova", email="rifprova@example.org", verified_by=None, now=clock()
            )
            session = sign_in(client, google, "prova@example.org")

            response = client.put("/me/tag", headers=bearer(session), json={"user_tag": "rifprova"})

        assert response.status_code == 409
        assert response.json()["detail"] == "tag_is_registry"


class TestARegistryTagIsNeverAUserTag:
    """Riscrive D196/D442: il tag di un rifugio vive nel registro e **nessuno**
    lo prende come `@usertag`, neanche la casella intestataria (spec ruoli)."""

    def _also_user(self, store: Store, clock: Now) -> None:
        store.verify_refuge(
            tag="rifprova",
            email="rifprova@example.org",
            verified_by=None,
            now=clock(),
            user_role=True,
        )

    def test_not_even_the_registered_email_gets_it(
        self, client: TestClient, google: FakeGoogle, store: Store, clock: Now
    ) -> None:
        self._also_user(store, clock)
        session = sign_in(client, google, "rifprova@example.org")

        response = client.put("/me/tag", headers=bearer(session), json={"user_tag": "rifprova"})

        assert response.status_code == 409
        assert response.json()["detail"] == "tag_is_registry"

    def test_the_refuge_is_found_from_the_registry(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """Il tag non si chiede: il rifugio lo porta nei ruoli dal primo accesso."""
        session = sign_in(client, google, "rifprova@example.org")

        me = client.get("/me", headers=bearer(session)).json()
        assert {"role": "refuge", "tag": "rifprova"} in me["roles"]
        assert me["user_tag"] != "rifprova"

    def test_a_pure_refuge_does_not_choose_a_user_tag(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """Senza «Anche Utente» il `@usertag` non e' suo da scegliere."""
        session = sign_in(client, google, "rifprova@example.org")

        response = client.put("/me/tag", headers=bearer(session), json={"user_tag": "ragno"})

        assert response.status_code == 403
        assert response.json()["detail"] == "role_not_enabled"

    def test_a_refuge_that_is_also_a_user_chooses_its_own(
        self, client: TestClient, google: FakeGoogle, store: Store, clock: Now
    ) -> None:
        self._also_user(store, clock)
        session = sign_in(client, google, "rifprova@example.org")

        response = client.put("/me/tag", headers=bearer(session), json={"user_tag": "ragno"})

        assert response.status_code == 200
        me = client.get("/me", headers=bearer(session)).json()
        assert me["user_tag"] == "ragno"
        assert {"role": "refuge", "tag": "rifprova"} in me["roles"]

    def test_anybody_else_is_refused(self, client: TestClient, google: FakeGoogle) -> None:
        session = sign_in(client, google, "riccardo@example.com")

        response = client.put("/me/tag", headers=bearer(session), json={"user_tag": "rifprova"})

        assert response.status_code == 409
        assert response.json()["detail"] == "tag_is_registry"

    def test_the_case_of_the_letters_does_not_matter(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        # Chi scrive da un telefono con la maiuscola automatica sta chiedendo
        # lo stesso tag.
        session = sign_in(client, google, "riccardo@example.com")

        response = client.put("/me/tag", headers=bearer(session), json={"user_tag": "@RifProva"})

        assert response.status_code == 409

    def test_an_ordinary_tag_stays_free_for_everybody(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        # Il registro non tocca i tag di tutti gli altri.
        session = sign_in(client, google, "riccardo@example.com")

        response = client.put("/me/tag", headers=bearer(session), json={"user_tag": "ragno"})

        assert response.status_code == 200

    def test_holding_it_is_not_enough(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        """Il controllo viene **prima** della scorciatoia del ritentare.

        Senza, chi avesse gia' il tag del registro addosso se lo terrebbe per
        sempre: la richiesta ripetuta passerebbe dal ramo che risponde 200.
        """
        intruso = sign_in(client, google, "chiodo@example.com")
        store.rename_user(user_id=intruso["user_id"], user_tag="rifprova")

        response = client.put("/me/tag", headers=bearer(intruso), json={"user_tag": "rifprova"})

        assert response.status_code == 409


class TestSignIn:
    def test_google_opens_a_session(self, client: TestClient, google: FakeGoogle) -> None:
        session = sign_in(client, google, "riccardo@example.com")
        me = client.get("/me", headers=bearer(session))

        assert me.status_code == 200
        assert me.json()["email"] == "riccardo@example.com"

    def test_a_token_google_does_not_know_is_refused(self, client: TestClient) -> None:
        response = client.post("/auth/google", json={"id_token": "me-lo-sono-inventato"})

        assert response.status_code == 401

    def test_without_a_session_me_is_refused(self, client: TestClient) -> None:
        assert client.get("/me").status_code == 401

    def test_a_made_up_bearer_is_refused(self, client: TestClient) -> None:
        response = client.get("/me", headers={"Authorization": "Bearer inventato"})

        assert response.status_code == 401
        assert response.headers["WWW-Authenticate"] == "Bearer"

    def test_logout_closes_it(self, client: TestClient, google: FakeGoogle) -> None:
        session = sign_in(client, google, "riccardo@example.com")

        assert client.post("/auth/logout", headers=bearer(session)).status_code == 204
        assert client.get("/me", headers=bearer(session)).status_code == 401

    def test_logging_out_twice_is_fine(self, client: TestClient, google: FakeGoogle) -> None:
        session = sign_in(client, google, "riccardo@example.com")
        client.post("/auth/logout", headers=bearer(session))

        # Chiudere una porta gia' chiusa non e' un errore.
        assert client.post("/auth/logout", headers=bearer(session)).status_code == 204


class TestMagicLink:
    def test_an_unknown_address_answers_like_a_known_one(self, client: TestClient) -> None:
        known = client.post("/auth/magic-link", json={"email": "riccardo@example.com"})
        unknown = client.post("/auth/magic-link", json={"email": "nessuno@example.com"})

        # Se le due risposte differissero, questo endpoint direbbe chi e' iscritto.
        assert known.status_code == unknown.status_code == 202
        assert known.json() == unknown.json()

    def test_what_is_not_an_address_is_refused(self, client: TestClient) -> None:
        assert client.post("/auth/magic-link", json={"email": "riccardo"}).status_code == 422

    def test_the_ceiling_answers_429(self, client: TestClient) -> None:
        for _ in range(MAGIC_LINK_MAX):
            client.post("/auth/magic-link", json={"email": "riccardo@example.com"})

        response = client.post("/auth/magic-link", json={"email": "riccardo@example.com"})
        assert response.status_code == 429

    def test_a_made_up_link_is_refused(self, client: TestClient) -> None:
        response = client.post(
            "/auth/magic-link/redeem", json={"email": "riccardo@example.com", "code": "123456"}
        )

        assert response.status_code == 401

    def test_the_request_says_the_format(self, client: TestClient, store: Store) -> None:
        """Uguale per chiunque, e il telefono sa che tastiera aprire (D687)."""
        seme = client.post("/auth/magic-link", json={"email": "riccardo@example.com"}).json()
        assert seme == {"status": "accepted", "code_kind": "digits", "code_length": "6"}

        store.set_platform_parameter(
            "login_code_format", value=1, reason="prova", by="op", now=NOW_FOR_PARAMS
        )
        gettone = client.post("/auth/magic-link", json={"email": "altro@example.com"}).json()
        assert gettone["code_kind"] == "token"
        assert gettone["code_length"] == "43"

    def test_too_many_failures_answer_429(self, client: TestClient, store: Store) -> None:
        store.set_platform_parameter(
            "login_code_failures_max", value=10, reason="prova", by="op", now=NOW_FOR_PARAMS
        )
        for _ in range(10):
            client.post(
                "/auth/magic-link/redeem",
                json={"email": "riccardo@example.com", "code": "000000"},
            )

        response = client.post(
            "/auth/magic-link/redeem", json={"email": "altro@example.com", "code": "123456"}
        )

        assert response.status_code == 429

    def test_the_old_token_shape_is_refused(self, client: TestClient) -> None:
        """Un'app vecchia che manda `{token}` riceve 422, non un 500 (D686)."""
        response = client.post("/auth/magic-link/redeem", json={"token": "inventato"})

        assert response.status_code == 422


class TestSharing:
    def test_the_author_shares_and_pushes(self, client: TestClient, google: FakeGoogle) -> None:
        session = sign_in(client, google, "autore@example.com")

        shared = client.put(f"/activities/{ACTIVITY}/share", headers=bearer(session))
        assert shared.status_code == 200
        assert shared.json()["author_id"] == session["user_id"]

        pushed = client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(session),
            json={
                "op_id": "op-1",
                "kind": OperationKind.plan_updated.value,
                "payload": {"obiettivo": "Sigaro Dones"},
            },
        )
        assert pushed.status_code == 201
        assert pushed.json()["seq"] == 1
        # L'attore e' chi ha il gettone, non un campo del corpo.
        assert pushed.json()["actor_id"] == session["user_id"]

    def test_sharing_again_renews_without_duplicating(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        session = sign_in(client, google, "autore@example.com")
        first = client.put(f"/activities/{ACTIVITY}/share", headers=bearer(session))
        again = client.put(f"/activities/{ACTIVITY}/share", headers=bearer(session))

        assert first.json() == again.json()

    def test_a_stranger_does_not_even_know_it_exists(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        author = sign_in(client, google, "autore@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))

        stranger = sign_in(client, google, "estraneo@example.com")
        response = client.get(f"/activities/{ACTIVITY}/operations", headers=bearer(stranger))

        # 404 e non 403: 403 direbbe "esiste, ma non e' affar tuo", e
        # permetterebbe di scoprire quali attivita' esistono provando.
        assert response.status_code == 404

    def test_a_member_cannot_change_the_plan(self, client: TestClient, google: FakeGoogle) -> None:
        author = sign_in(client, google, "autore@example.com")
        member = sign_in(client, google, "compagno@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        # L'invito ha la sua rotta (D615f).
        invite(client, author, member["user_tag"])

        response = client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(member),
            json={
                "op_id": "op-2",
                "kind": OperationKind.plan_updated.value,
                "payload": {"obiettivo": "un'altra via"},
            },
        )

        assert response.status_code == 403

    def test_a_member_declares_their_own_status(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        author = sign_in(client, google, "autore@example.com")
        member = sign_in(client, google, "compagno@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        # L'invito ha la sua rotta (D615f).
        invite(client, author, member["user_tag"])

        response = client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(member),
            json={
                "op_id": "op-2",
                "kind": OperationKind.member_status_set.value,
                "payload": {"stato": "in-parete"},
                "subject_id": member["user_id"],
            },
        )

        assert response.status_code == 201

    def test_a_member_declares_departure_and_return_but_not_the_rest(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """L'eccezione a D70 (D144, allargata da D254).

        Serve quando chi ha organizzato ha il telefono scarico: partenza e
        rientro sono **fatti**, e chi era in cordata li ha visti. Annullare e'
        una decisione, e resta sua.
        """
        author = sign_in(client, google, "autore@example.com")
        member = sign_in(client, google, "compagno@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        # L'invito ha la sua rotta (D615f).
        invite(client, author, member["user_tag"])
        _member_answers(client, member, OperationKind.member_joined, "op-join")

        returned = client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(member),
            json={
                "op_id": "op-2",
                "kind": OperationKind.activity_status_set.value,
                "payload": {"status": "returned"},
            },
        )
        started = client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(member),
            json={
                "op_id": "op-3",
                "kind": OperationKind.activity_status_set.value,
                "payload": {"status": "started"},
            },
        )
        cancelled = client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(member),
            json={
                "op_id": "op-4",
                "kind": OperationKind.activity_status_set.value,
                "payload": {"status": "cancelled"},
            },
        )

        assert returned.status_code == 201
        assert started.status_code == 201
        assert cancelled.status_code == 403

    def test_an_invitation_alone_does_not_declare_the_return(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """Chi non ha ancora risposto non era in cordata (D634).

        Altrimenti un invitato muto spegneva `overdue` a chi non e' rientrato.
        """
        author = sign_in(client, google, "autore@example.com")
        member = sign_in(client, google, "compagno@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        invite(client, author, member["user_tag"])

        assert _declare_return(client, member, "op-2").status_code == 403

    def test_whoever_declined_does_not_declare_the_return(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        author = sign_in(client, google, "autore@example.com")
        member = sign_in(client, google, "compagno@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        invite(client, author, member["user_tag"])
        _member_answers(client, member, OperationKind.member_joined, "op-join")
        _member_answers(client, member, OperationKind.member_status_set, "op-no")

        assert _declare_return(client, member, "op-2").status_code == 403

    def test_whoever_declined_and_then_joined_declares_it(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        # Cambiare idea si puo' (D396): conta l'ultima parola.
        author = sign_in(client, google, "autore@example.com")
        member = sign_in(client, google, "compagno@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        invite(client, author, member["user_tag"])
        _member_answers(client, member, OperationKind.member_status_set, "op-no")
        _member_answers(client, member, OperationKind.member_joined, "op-join")

        assert _declare_return(client, member, "op-2").status_code == 201

    def test_an_invitation_op_id_cannot_be_squatted(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """D641: chi occupava `invite:<aid>:<id>` chiudeva fuori quella persona.

        Con un id d'attivita' corto l'`op_id` sta nei 64 caratteri.
        """
        short = "a1"
        author = sign_in(client, google, "autore@example.com")
        member = sign_in(client, google, "compagno@example.com")
        victim = sign_in(client, google, "vittima@example.com")
        client.put(f"/activities/{short}/share", headers=bearer(author))
        client.post(
            f"/activities/{short}/invitations",
            headers=bearer(author),
            json={"user_tag": member["user_tag"]},
        )

        squat = client.post(
            f"/activities/{short}/operations",
            headers=bearer(member),
            json={
                "op_id": f"invite:{short}:{victim['user_id']}",
                "kind": OperationKind.member_status_set.value,
                "payload": {"stato": "in-parete"},
                "subject_id": member["user_id"],
            },
        )
        invited = client.post(
            f"/activities/{short}/invitations",
            headers=bearer(author),
            json={"user_tag": victim["user_tag"]},
        )

        assert squat.status_code == 403
        assert invited.status_code == 202

    def test_a_notified_one_cannot_declare_the_return(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        # Un avviso resta un avviso (D98): chi legge e basta non muove la
        # macchina a stati di nessuno, nemmeno per il rientro.
        author = sign_in(client, google, "autore@example.com")
        watcher = sign_in(client, google, "rifugio@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        client.post(
            f"/activities/{ACTIVITY}/notifications",
            headers=bearer(author),
            json={"user_tag": watcher["user_tag"]},
        )

        response = client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(watcher),
            json={
                "op_id": "op-2",
                "kind": OperationKind.activity_status_set.value,
                "payload": {"status": "returned"},
            },
        )

        assert response.status_code == 403

    def test_pushing_to_something_unshared_is_a_404(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        session = sign_in(client, google, "autore@example.com")

        response = client.post(
            "/activities/mai-condivisa/operations",
            headers=bearer(session),
            json={"op_id": "op-1", "kind": OperationKind.plan_updated.value, "payload": {}},
        )

        assert response.status_code == 404


class TestConverging:
    """La DoD di F3, in piccolo: uno resta indietro e recupera senza duplicati."""

    def test_the_one_who_was_offline_catches_up(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        author = sign_in(client, google, "autore@example.com")
        member = sign_in(client, google, "compagno@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        # L'invito ha la sua rotta (D615f).
        invite(client, author, member["user_tag"])

        # Il compagno legge fin qui, poi resta senza rete.
        seen = client.get(f"/activities/{ACTIVITY}/operations", headers=bearer(member)).json()
        last_seen = seen[-1]["seq"]

        for index in range(3):
            client.post(
                f"/activities/{ACTIVITY}/operations",
                headers=bearer(author),
                json={
                    "op_id": f"op-{index}",
                    "kind": OperationKind.plan_updated.value,
                    "payload": {"obiettivo": f"cambio {index}"},
                },
            )

        missed = client.get(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(member),
            params={"after": last_seen},
        ).json()

        assert [o["op_id"] for o in missed] == ["op-0", "op-1", "op-2"]

    def test_a_retried_push_lands_once(self, client: TestClient, google: FakeGoogle) -> None:
        session = sign_in(client, google, "autore@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(session))
        body = {
            "op_id": "op-1",
            "kind": OperationKind.plan_updated.value,
            "payload": {"obiettivo": "Sigaro Dones"},
        }

        first = client.post(
            f"/activities/{ACTIVITY}/operations", headers=bearer(session), json=body
        )
        again = client.post(
            f"/activities/{ACTIVITY}/operations", headers=bearer(session), json=body
        )

        # Rete che va e viene: ritentare deve essere sempre sicuro.
        assert first.json() == again.json()
        assert (
            len(client.get(f"/activities/{ACTIVITY}/operations", headers=bearer(session)).json())
            == 1
        )

    def test_a_revoked_share_answers_410(self, client: TestClient, google: FakeGoogle) -> None:
        session = sign_in(client, google, "autore@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(session))
        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(session),
            json={"op_id": "op-1", "kind": OperationKind.activity_revoked.value, "payload": {}},
        )

        response = client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(session),
            json={"op_id": "op-2", "kind": OperationKind.plan_updated.value, "payload": {}},
        )

        assert response.status_code == 410

    def test_an_expired_session_stops_answering(
        self, client: TestClient, google: FakeGoogle, clock: Now
    ) -> None:
        session = sign_in(client, google, "autore@example.com")
        clock.at = NOW + timedelta(days=365)

        assert client.get("/me", headers=bearer(session)).status_code == 401


def invite(client: TestClient, author: dict[str, str], user_tag: str):
    return client.post(
        f"/activities/{ACTIVITY}/invitations",
        headers=bearer(author),
        json={"user_tag": user_tag},
    )


def _member_answers(client: TestClient, member: dict[str, str], kind: OperationKind, op_id: str):
    """Entra (`member_joined`) o rifiuta (`member_status_set` declined)."""
    payload = (
        {"status": DECLINED, "user_tag": member["user_tag"]}
        if kind is OperationKind.member_status_set
        else {"user_tag": member["user_tag"]}
    )
    response = client.post(
        f"/activities/{ACTIVITY}/operations",
        headers=bearer(member),
        json={
            "op_id": op_id,
            "kind": kind.value,
            "payload": payload,
            "subject_id": member["user_id"],
        },
    )
    assert response.status_code == 201, response.text
    return response


def _declare_return(client: TestClient, member: dict[str, str], op_id: str):
    return client.post(
        f"/activities/{ACTIVITY}/operations",
        headers=bearer(member),
        json={
            "op_id": op_id,
            "kind": OperationKind.activity_status_set.value,
            "payload": {"status": "returned"},
        },
    )


class TestInvitations:
    """L'invito via @userTag, e il giro che lo fa arrivare (D80)."""

    def test_joining_after_a_notice_lifts_the_read_only(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """**Chi e' stato avvisato e poi entra davvero, scrive** (D98).

        Il guasto preso da due telefoni il 2026-08-31: l'autore **avvisa** un
        compagno e **poi** lo invita; il compagno accetta, preme «Avvia», e sul
        suo telefono restano **due operazioni ferme** — `member_joined` e
        `activity_status_set` — che il server rifiuta con 403 per sempre.

        La riga di `activity_members` esisteva gia' con `read_only = 1`, posata
        dall'avviso; `member_joined` faceva `DO UPDATE SET joined_at, left_at`
        e **non toccava `read_only`**. Entrare in cordata non lo cancellava,
        quindi ogni scrittura successiva cadeva su `is_read_only`.

        Il gemello `test_notifying_a_member_does_not_demote_them` provava il
        verso opposto — avvisare non retrocede chi e' gia' dentro — e passava:
        **un verso solo di una regola a due versi non e' la regola**.
        """
        author = sign_in(client, google, "autore@example.com")
        guest = sign_in(client, google, "compagno@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))

        # Prima l'avviso, poi l'invito: e' l'ordine che rompe.
        notify(client, author, guest["user_tag"])
        invite(client, author, guest["user_tag"])

        joined = client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(guest),
            json={
                "op_id": "entro",
                "kind": "member_joined",
                "payload": {},
                "subject_id": guest["user_id"],
            },
        )
        assert joined.status_code == 201, joined.text

        # E adesso avvia: e' un **fatto** che ha visto chi era in cordata
        # (D144, D254), e un membro lo dichiara col proprio telefono.
        started = client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(guest),
            json={
                "op_id": "parto",
                "kind": "activity_status_set",
                "payload": {"status": "started"},
            },
        )
        assert started.status_code == 201, started.text

    def test_a_refused_invitation_does_not_come_back(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """**Un invito rifiutato smette di essere in sospeso** (D375).

        Il guasto preso da due telefoni il 2026-08-31: si premeva «Rifiuta», la
        carta spariva, e alla sincronizzazione dopo **tornava** — di nuovo, e di
        nuovo, finche' non la si accettava. L'unico modo di far smettere un
        invito era dirgli di si'.

        D374 aveva tolto il `member_left` da dietro al rifiuto, perche' sul
        telefono dell'autore si traduceva in `forgetMember` e cancellava la riga
        che il rosso doveva colorare. Restava `member_status_set(declined)`, che
        pero' non toccava ne' `joined_at` ne' `left_at`: per
        `pending_invitations` quella persona **non aveva ancora risposto**.

        Una risposta c'era, e adesso il server la scrive in `declined_at`.
        **Senza far uscire nessuno**: il compagno resta in cordata e continua a
        leggere il canale — e' il prezzo di D374, ed e' voluto.
        """
        author = sign_in(client, google, "autore@example.com")
        guest = sign_in(client, google, "compagno@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        invite(client, author, guest["user_tag"])

        pending = client.get("/invitations", headers=bearer(guest))
        assert [row["activity_id"] for row in pending.json()] == [ACTIVITY]

        refused = client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(guest),
            json={
                "op_id": "no-grazie",
                "kind": "member_status_set",
                "payload": {"status": "declined"},
                "subject_id": guest["user_id"],
            },
        )
        assert refused.status_code == 201, refused.text

        # **E non torna.** E' la riga che il guasto rendeva falsa.
        assert client.get("/invitations", headers=bearer(guest)).json() == []

        # Ma il canale continua ad arrivargli: un rifiuto e' una risposta, non
        # un'uscita, e chi legge il log vede il rosso di chi ha detto di no.
        letto = client.get(f"/activities/{ACTIVITY}/operations", headers=bearer(guest))
        assert letto.status_code == 200, letto.text

    def test_a_refusal_becomes_a_notice(self, client: TestClient, google: FakeGoogle) -> None:
        """**Chi rifiuta resta avvisato** (D379).

        U2 e' una persona da contattare, U1 la invita, U2 dice di no. «Non
        vengo» non e' «non voglio sapere se rientri»: la catena di sicurezza
        non dipende dalla risposta data all'invito, e U2 deve continuare a
        vedere l'attivita' quando parte, quando cambia obiettivo e quando
        finisce.

        Il rifiuto scrive `read_only = 1` accanto a `declined_at`, e da li' U2
        compare in `/notifications` — l'elenco di chi deve solo sapere.
        """
        author = sign_in(client, google, "autore@example.com")
        guest = sign_in(client, google, "compagno@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        invite(client, author, guest["user_tag"])

        # Prima di rispondere: e' un invito, non un avviso.
        assert client.get("/notifications", headers=bearer(guest)).json() == []

        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(guest),
            json={
                "op_id": "no-grazie",
                "kind": "member_status_set",
                "payload": {"status": "declined"},
                "subject_id": guest["user_id"],
            },
        )

        # Dopo: non e' piu' un invito, ed e' un avviso.
        assert client.get("/invitations", headers=bearer(guest)).json() == []
        notices = client.get("/notifications", headers=bearer(guest))
        assert notices.status_code == 200, notices.text
        assert [row["activity_id"] for row in notices.json()] == [ACTIVITY]

    def test_a_refusal_does_not_take_away_the_right_to_join(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """Rifiutare non e' una retrocessione (D379).

        `read_only` da solo non vieta niente a chi ha un `invited_at`
        (`is_read_only`): chi ha detto di no e poi cambia idea entra ancora, e
        il suo `member_joined` passa. Senza questo, l'avviso si sarebbe
        mangiato il diritto che l'invito aveva dato.
        """
        author = sign_in(client, google, "autore@example.com")
        guest = sign_in(client, google, "compagno@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        invite(client, author, guest["user_tag"])

        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(guest),
            json={
                "op_id": "no-grazie",
                "kind": "member_status_set",
                "payload": {"status": "declined"},
                "subject_id": guest["user_id"],
            },
        )

        ripensato = client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(guest),
            json={
                "op_id": "invece-vengo",
                "kind": "member_joined",
                "payload": {},
                "subject_id": guest["user_id"],
            },
        )
        assert ripensato.status_code == 201, ripensato.text

    def test_other_member_states_do_not_answer_the_invitation(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """Solo `declined` risponde all'invito (D375).

        Gli altri stati che un membro dichiara su se' stesso non dicono niente
        su chi verra': scriverli in `declined_at` farebbe sparire l'invito a chi
        non ha ancora deciso.
        """
        author = sign_in(client, google, "autore@example.com")
        guest = sign_in(client, google, "compagno@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        invite(client, author, guest["user_tag"])

        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(guest),
            json={
                "op_id": "qualcos-altro",
                "kind": "member_status_set",
                "payload": {"status": "invited"},
                "subject_id": guest["user_id"],
            },
        )

        pending = client.get("/invitations", headers=bearer(guest))
        assert [row["activity_id"] for row in pending.json()] == [ACTIVITY]

    def test_an_invited_member_may_start_the_activity(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """**Un invitato entra e avvia**: il giro di due telefoni, dal server.

        Partenza e rientro sono **fatti**, non decisioni (D144, D254): chiunque
        fosse in cordata li ha visti, e li dichiara col proprio telefono.
        """
        author = sign_in(client, google, "autore@example.com")
        guest = sign_in(client, google, "compagno@example.com")
        assert author["user_tag"] != guest["user_tag"], (author, guest)
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        invite(client, author, guest["user_tag"])

        joined = client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(guest),
            json={
                "op_id": "entro",
                "kind": "member_joined",
                "payload": {},
                "subject_id": guest["user_id"],
            },
        )
        assert joined.status_code == 201, joined.text

        started = client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(guest),
            json={
                "op_id": "parto",
                "kind": "activity_status_set",
                "payload": {"status": "started"},
            },
        )
        assert started.status_code == 201, started.text

    def test_an_unknown_tag_answers_like_a_known_one(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        author = sign_in(client, google, "autore@example.com")
        guest = sign_in(client, google, "compagno@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))

        known = invite(client, author, guest["user_tag"])
        unknown = invite(client, author, "nessuno")

        # Se le due risposte differissero, questo endpoint direbbe chi e'
        # iscritto: si provano i tag uno alla volta e si legge la differenza.
        assert known.status_code == unknown.status_code == 202
        assert known.json() == unknown.json()

    def test_the_invited_one_finds_it(self, client: TestClient, google: FakeGoogle) -> None:
        author = sign_in(client, google, "autore@example.com")
        guest = sign_in(client, google, "compagno@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        invite(client, author, guest["user_tag"])

        pending = client.get("/invitations", headers=bearer(guest)).json()

        assert [i["activity_id"] for i in pending] == [ACTIVITY]
        assert pending[0]["author_tag"] == author["user_tag"]

    def test_nobody_else_sees_that_invitation(self, client: TestClient, google: FakeGoogle) -> None:
        author = sign_in(client, google, "autore@example.com")
        guest = sign_in(client, google, "compagno@example.com")
        estranea = sign_in(client, google, "terza@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        invite(client, author, guest["user_tag"])

        assert client.get("/invitations", headers=bearer(estranea)).json() == []

    def test_the_invitation_opens_the_channel_for_the_invited_one(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        author = sign_in(client, google, "autore@example.com")
        guest = sign_in(client, google, "compagno@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))

        # Prima dell'invito, per lui quell'attivita' non esiste.
        before = client.get(f"/activities/{ACTIVITY}/operations", headers=bearer(guest))
        assert before.status_code == 404

        invite(client, author, guest["user_tag"])

        after = client.get(f"/activities/{ACTIVITY}/operations", headers=bearer(guest))
        assert after.status_code == 200
        assert [o["kind"] for o in after.json()] == [OperationKind.member_invited.value]

    def test_the_plan_travels_with_the_invitation(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """D216: si vede la via **prima** di rispondere, non dopo."""
        author = sign_in(client, google, "autore@example.com")
        guest = sign_in(client, google, "compagno@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(author),
            json={
                "op_id": "piano",
                "kind": OperationKind.activity_shared.value,
                "payload": {
                    "author_tag": author["user_tag"],
                    "share_days": 30,
                    "plan": {"date_type": "exact", "target": "Cresta Segantini"},
                },
            },
        )
        invite(client, author, guest["user_tag"])

        pending = client.get("/invitations", headers=bearer(guest)).json()

        assert pending[0]["plan"] == {"date_type": "exact", "target": "Cresta Segantini"}

    def test_the_invitation_carries_the_latest_plan(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """Corretto ieri vuol dire corretto: si legge l'ultima riga, non la prima."""
        author = sign_in(client, google, "autore@example.com")
        guest = sign_in(client, google, "compagno@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        for op_id, kind, target in (
            ("piano", OperationKind.activity_shared, "Cresta Segantini"),
            ("corretto", OperationKind.plan_updated, "Spigolo Dorn"),
        ):
            client.post(
                f"/activities/{ACTIVITY}/operations",
                headers=bearer(author),
                json={
                    "op_id": op_id,
                    "kind": kind.value,
                    "payload": {"plan": {"date_type": "exact", "target": target}},
                },
            )
        invite(client, author, guest["user_tag"])

        pending = client.get("/invitations", headers=bearer(guest)).json()

        assert pending[0]["plan"]["target"] == "Spigolo Dorn"

    def test_an_invitation_without_a_plan_is_still_an_invitation(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """Un piano che non c'e' non nasconde che qualcuno ti ha invitato."""
        author = sign_in(client, google, "autore@example.com")
        guest = sign_in(client, google, "compagno@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        invite(client, author, guest["user_tag"])

        pending = client.get("/invitations", headers=bearer(guest)).json()

        assert [i["activity_id"] for i in pending] == [ACTIVITY]
        assert pending[0]["plan"] is None

    def test_the_plan_of_someone_else_stays_out(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """Il piano esce **solo** verso chi e' stato invitato a quello (S1)."""
        author = sign_in(client, google, "autore@example.com")
        guest = sign_in(client, google, "compagno@example.com")
        estranea = sign_in(client, google, "terza@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(author),
            json={
                "op_id": "piano",
                "kind": OperationKind.activity_shared.value,
                "payload": {"plan": {"date_type": "exact", "target": "Cresta Segantini"}},
            },
        )
        invite(client, author, guest["user_tag"])

        assert client.get("/invitations", headers=bearer(estranea)).json() == []

    def test_answering_takes_it_off_the_list(self, client: TestClient, google: FakeGoogle) -> None:
        author = sign_in(client, google, "autore@example.com")
        guest = sign_in(client, google, "compagno@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        invite(client, author, guest["user_tag"])

        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(guest),
            json={
                "op_id": "entro",
                "kind": OperationKind.member_joined.value,
                "payload": {"user_tag": guest["user_tag"]},
                "subject_id": guest["user_id"],
            },
        )

        # Rispondere e' emettere un'operazione: non serve un tipo nuovo per
        # dire di si', e l'autore lo legge dal log come qualsiasi altra cosa.
        assert client.get("/invitations", headers=bearer(guest)).json() == []

    def test_refusing_closes_the_channel(self, client: TestClient, google: FakeGoogle) -> None:
        author = sign_in(client, google, "autore@example.com")
        guest = sign_in(client, google, "compagno@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        invite(client, author, guest["user_tag"])

        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(guest),
            json={
                "op_id": "rifiuto",
                "kind": OperationKind.member_left.value,
                "payload": {},
                "subject_id": guest["user_id"],
            },
        )

        assert client.get("/invitations", headers=bearer(guest)).json() == []
        # Chi ha detto di no non legge piu': non e' piu' affar suo.
        after = client.get(f"/activities/{ACTIVITY}/operations", headers=bearer(guest))
        assert after.status_code == 404

    def test_reinviting_after_leaving_opens_a_new_invitation(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        # Codex ciclo 10, c10-M3-1 (D697): l'`op_id` fisso restituiva l'invito
        # vecchio, 202 e niente scritto; l'autore lo credeva in cordata.
        author = sign_in(client, google, "autore@example.com")
        guest = sign_in(client, google, "compagno@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        invite(client, author, guest["user_tag"])
        for op_id, kind in [
            ("entro", OperationKind.member_joined),
            ("esco", OperationKind.member_left),
        ]:
            client.post(
                f"/activities/{ACTIVITY}/operations",
                headers=bearer(guest),
                json={
                    "op_id": op_id,
                    "kind": kind.value,
                    "payload": {"user_tag": guest["user_tag"]},
                    "subject_id": guest["user_id"],
                },
            )

        for _ in range(2):
            invite(client, author, guest["user_tag"])

        # Di nuovo un invito, da accettare: non rientra in cordata da solo.
        pending = client.get("/invitations", headers=bearer(guest)).json()
        assert [p["activity_id"] for p in pending] == [ACTIVITY]
        log = client.get(f"/activities/{ACTIVITY}/operations", headers=bearer(author)).json()
        assert [op["kind"] for op in log].count(OperationKind.member_invited.value) == 2

    def test_an_exit_during_the_reinvite_still_opens_a_new_invitation(
        self, client: TestClient, google: FakeGoogle, monkeypatch
    ) -> None:
        # Codex c11 L3-2: `left_at` letto prima dell'uscita dava la chiave
        # vecchia, e `append` restituiva l'invito di prima.
        from four_monkeys_api.store import Store

        author = sign_in(client, google, "autore@example.com")
        guest = sign_in(client, google, "compagno@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        invite(client, author, guest["user_tag"])
        for op_id, kind in [
            ("entro", OperationKind.member_joined),
            ("esco", OperationKind.member_left),
        ]:
            client.post(
                f"/activities/{ACTIVITY}/operations",
                headers=bearer(guest),
                json={
                    "op_id": op_id,
                    "kind": kind.value,
                    "payload": {"user_tag": guest["user_tag"]},
                    "subject_id": guest["user_id"],
                },
            )
        real = Store.left_at
        reads = {"n": 0}

        def stale_first(self, activity_id, user_id):
            reads["n"] += 1
            return None if reads["n"] == 1 else real(self, activity_id, user_id)

        monkeypatch.setattr(Store, "left_at", stale_first)
        invite(client, author, guest["user_tag"])
        monkeypatch.undo()

        log = client.get(f"/activities/{ACTIVITY}/operations", headers=bearer(author)).json()
        assert [op["kind"] for op in log].count(OperationKind.member_invited.value) == 2

    def test_inviting_twice_is_one_invitation(self, client: TestClient, google: FakeGoogle) -> None:
        author = sign_in(client, google, "autore@example.com")
        guest = sign_in(client, google, "compagno@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))

        for _ in range(3):
            invite(client, author, guest["user_tag"])

        log = client.get(f"/activities/{ACTIVITY}/operations", headers=bearer(author)).json()
        assert len(log) == 1

    def test_only_the_author_may_invite(self, client: TestClient, google: FakeGoogle) -> None:
        author = sign_in(client, google, "autore@example.com")
        guest = sign_in(client, google, "compagno@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        invite(client, author, guest["user_tag"])

        # Invitato si', ma la cordata la compone l'autore (D70). E la risposta
        # e' 404: per chi non e' autore, quel canale non esiste da invitare.
        assert invite(client, guest, "terza").status_code == 404

    def test_inviting_yourself_writes_nothing(self, client: TestClient, google: FakeGoogle) -> None:
        author = sign_in(client, google, "autore@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))

        response = invite(client, author, author["user_tag"])

        assert response.status_code == 202
        log = client.get(f"/activities/{ACTIVITY}/operations", headers=bearer(author)).json()
        assert log == []

    def test_an_expired_share_shows_no_invitation(
        self, client: TestClient, google: FakeGoogle, clock: Now
    ) -> None:
        author = sign_in(client, google, "autore@example.com")
        guest = sign_in(client, google, "compagno@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        invite(client, author, guest["user_tag"])

        clock.at = NOW + timedelta(days=31)
        # Una sessione nuova: quella di prima e' scaduta anche lei, e qui si
        # sta provando la scadenza del canale, non quella del gettone.
        guest = sign_in(client, google, "compagno@example.com", at=clock.at)

        # ADR 0002: il canale dimentica. Invitare a un'attivita' che non c'e'
        # piu' non e' un invito.
        assert client.get("/invitations", headers=bearer(guest)).json() == []

    def test_without_a_session_nothing_is_answered(self, client: TestClient) -> None:
        assert client.get("/invitations").status_code == 401

        anonymous = client.post(
            f"/activities/{ACTIVITY}/invitations", json={"user_tag": "chiunque"}
        )
        assert anonymous.status_code == 401


def notify(client: TestClient, author: dict[str, str], user_tag: str):
    return client.post(
        f"/activities/{ACTIVITY}/notifications",
        headers=bearer(author),
        json={"user_tag": user_tag},
    )


class TestNotifications:
    """L'avviso: leggi il piano e non tocchi niente (D98)."""

    def test_the_notified_one_reads_the_plan_without_answering(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        author = sign_in(client, google, "autore@example.com")
        hut = sign_in(client, google, "rifugio@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))

        before = client.get(f"/activities/{ACTIVITY}/operations", headers=bearer(hut))
        assert before.status_code == 404

        assert notify(client, author, hut["user_tag"]).status_code == 202

        # Legge subito, senza accettare niente: un avviso non si conferma.
        after = client.get(f"/activities/{ACTIVITY}/operations", headers=bearer(hut))
        assert after.status_code == 200

        arrived = client.get("/notifications", headers=bearer(hut)).json()
        assert [n["activity_id"] for n in arrived] == [ACTIVITY]
        assert arrived[0]["author_tag"] == author["user_tag"]

        # E non e' un invito: non compare fra le cose a cui rispondere.
        assert client.get("/invitations", headers=bearer(hut)).json() == []

    def test_the_notified_one_may_not_write(self, client: TestClient, google: FakeGoogle) -> None:
        author = sign_in(client, google, "autore@example.com")
        hut = sign_in(client, google, "rifugio@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        notify(client, author, hut["user_tag"])

        # Nemmeno per entrare in cordata da solo: il divieto sta sul server,
        # non nel pulsante che l'app non gli mostra (S1).
        refused = client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(hut),
            json={
                "op_id": "intrusione",
                "kind": "member_joined",
                "payload": {},
                "subject_id": hut["user_id"],
            },
        )
        assert refused.status_code == 403

    def test_notifying_a_member_does_not_demote_them(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        author = sign_in(client, google, "autore@example.com")
        guest = sign_in(client, google, "compagno@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        invite(client, author, guest["user_tag"])
        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(guest),
            json={
                "op_id": "entro",
                "kind": "member_joined",
                "payload": {},
                "subject_id": guest["user_id"],
            },
        )

        notify(client, author, guest["user_tag"])

        # Chi era in cordata ci resta: un avviso non toglie diritti a nessuno.
        still = client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(guest),
            json={
                "op_id": "sto-bene",
                "kind": "member_status_set",
                "payload": {"status": "ok"},
                "subject_id": guest["user_id"],
            },
        )
        assert still.status_code == 201

    def test_an_unknown_tag_answers_like_a_known_one(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        author = sign_in(client, google, "autore@example.com")
        hut = sign_in(client, google, "rifugio@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))

        known = notify(client, author, hut["user_tag"])
        unknown = notify(client, author, "nessuno")

        assert known.status_code == unknown.status_code == 202
        assert known.json() == unknown.json()

    def test_only_the_author_may_notify(self, client: TestClient, google: FakeGoogle) -> None:
        author = sign_in(client, google, "autore@example.com")
        hut = sign_in(client, google, "rifugio@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        notify(client, author, hut["user_tag"])

        assert notify(client, hut, "terza").status_code == 404


class TestShareDuration:
    """Per quanto resta condivisa, e chi tiene il limite (D104)."""

    def test_a_shorter_share_expires_sooner(self, client: TestClient, google: FakeGoogle) -> None:
        author = sign_in(client, google, "autore@example.com")

        thirty = client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author)).json()
        seven = client.put(
            f"/activities/{ACTIVITY}/share",
            headers=bearer(author),
            json={"days": 7},
        ).json()

        assert seven["expires_at"] < thirty["expires_at"]
        # Ricondividere sposta la scadenza e non cambia l'autore (D70).
        assert seven["author_id"] == thirty["author_id"]

    def test_someone_else_cannot_move_the_expiry(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        """Il 403 arrivava **dopo** aver scritto la scadenza (D532c).

        Un invitato conosce l'id: con `days=1` chiudeva il canale altrui in un
        giorno, con `days=30` lo teneva oltre la scelta dell'autore.
        """
        author = sign_in(client, google, "autore@example.com")
        other = sign_in(client, google, "altro@example.com")
        chosen = client.put(
            f"/activities/{ACTIVITY}/share", headers=bearer(author), json={"days": 7}
        ).json()

        refused = client.put(
            f"/activities/{ACTIVITY}/share", headers=bearer(other), json={"days": 1}
        )

        assert refused.status_code == 403
        shared = store.shared(ACTIVITY)
        assert shared is not None
        assert shared.expires_at.isoformat() == chosen["expires_at"].replace("Z", "+00:00")

    def test_a_swept_channel_is_not_reopened_by_someone_else(
        self, client: TestClient, google: FakeGoogle, store: Store, clock: Now
    ) -> None:
        """Dopo lo sweep l'id resta dell'autore (D533b, chiude R71)."""
        author = sign_in(client, google, "autore@example.com")
        other = sign_in(client, google, "altro@example.com")
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author), json={"days": 1})
        store.purge_expired(clock() + timedelta(days=2))

        taken = client.put(f"/activities/{ACTIVITY}/share", headers=bearer(other))
        again = client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))

        assert taken.status_code == 403
        assert again.status_code == 200

    def test_the_ceiling_is_the_servers(self, client: TestClient, google: FakeGoogle) -> None:
        author = sign_in(client, google, "autore@example.com")

        # Una scadenza scelta dal client e non verificata sarebbe una
        # preferenza, non un limite: il server e' un canale con scadenza.
        refused = client.put(
            f"/activities/{ACTIVITY}/share",
            headers=bearer(author),
            json={"days": 3650},
        )
        assert refused.status_code == 422

        assert (
            client.put(
                f"/activities/{ACTIVITY}/share",
                headers=bearer(author),
                json={"days": 0},
            ).status_code
            == 422
        )


def plan_with_deadline(deadline: datetime) -> dict[str, object]:
    return {
        "date_type": "exact",
        "date": deadline.isoformat(),
        "return_deadline": deadline.isoformat().replace("+00:00", "Z"),
    }


class TestWatchdog:
    """Il secondo sensore: il server nota che nessuno ha detto niente (D7)."""

    def share_and_start(
        self,
        client: TestClient,
        author: dict[str, str],
        deadline: datetime,
    ) -> None:
        client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(author),
            json={
                "op_id": "condivisa",
                "kind": "activity_shared",
                "payload": {
                    "author_tag": author["user_tag"],
                    "plan": plan_with_deadline(deadline),
                },
            },
        )
        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(author),
            json={
                "op_id": "avviata",
                "kind": "activity_status_set",
                "payload": {"status": "started"},
            },
        )

    def test_silence_past_the_deadline_shows_up(
        self, client: TestClient, google: FakeGoogle, clock: Now
    ) -> None:
        author = sign_in(client, google, "autore@example.com")
        self.share_and_start(client, author, clock.at + timedelta(hours=4))

        # Prima dell'ora dichiarata non c'e' niente da dire.
        assert client.get("/overdue", headers=bearer(author)).json() == []

        clock.at += timedelta(hours=5)
        assert client.get("/overdue", headers=bearer(author)).json() == [ACTIVITY]

    def test_a_device_that_spoke_is_not_silent(
        self, client: TestClient, google: FakeGoogle, clock: Now
    ) -> None:
        author = sign_in(client, google, "autore@example.com")
        self.share_and_start(client, author, clock.at + timedelta(hours=4))
        clock.at += timedelta(hours=5)

        # Il dispositivo ha detto lui di essere in ritardo: e' tardi, ma il
        # telefono parla. Il watchdog serve al caso opposto.
        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(author),
            json={
                "op_id": "in-ritardo",
                "kind": "activity_status_set",
                "payload": {"status": "overdue"},
            },
        )
        assert client.get("/overdue", headers=bearer(author)).json() == []

    def test_coming_back_closes_it(
        self, client: TestClient, google: FakeGoogle, clock: Now
    ) -> None:
        author = sign_in(client, google, "autore@example.com")
        self.share_and_start(client, author, clock.at + timedelta(hours=4))
        clock.at += timedelta(hours=5)
        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(author),
            json={
                "op_id": "rientrata",
                "kind": "activity_status_set",
                "payload": {"status": "returned"},
            },
        )

        assert client.get("/overdue", headers=bearer(author)).json() == []

    def test_taking_the_deadline_away_switches_it_off(
        self, client: TestClient, google: FakeGoogle, clock: Now
    ) -> None:
        author = sign_in(client, google, "autore@example.com")
        self.share_and_start(client, author, clock.at + timedelta(hours=4))
        clock.at += timedelta(hours=5)

        # Correggere il piano togliendo l'ora di rientro deve **spegnere** il
        # watchdog, non lasciarlo acceso su un'ora che nessuno dichiara piu'.
        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(author),
            json={
                "op_id": "corretta",
                "kind": "plan_updated",
                "payload": {"plan": {"date_type": "exact"}},
            },
        )
        assert client.get("/overdue", headers=bearer(author)).json() == []

    def test_a_stranger_learns_nothing(
        self, client: TestClient, google: FakeGoogle, clock: Now
    ) -> None:
        author = sign_in(client, google, "autore@example.com")
        estranea = sign_in(client, google, "terza@example.com")
        self.share_and_start(client, author, clock.at + timedelta(hours=4))
        clock.at += timedelta(hours=5)

        # Sapere che una cordata a cui non appartieni non e' rientrata non e'
        # una cosa che questo server racconta.
        assert client.get("/overdue", headers=bearer(estranea)).json() == []

    def test_the_rope_party_learns_it(
        self, client: TestClient, google: FakeGoogle, clock: Now
    ) -> None:
        author = sign_in(client, google, "autore@example.com")
        guest = sign_in(client, google, "compagno@example.com")
        self.share_and_start(client, author, clock.at + timedelta(hours=4))
        invite(client, author, guest["user_tag"])
        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(guest),
            json={
                "op_id": "entro",
                "kind": "member_joined",
                "payload": {},
                "subject_id": guest["user_id"],
            },
        )

        clock.at += timedelta(hours=5)
        # E' a lui che serve: il telefono dell'autore non parla, e il suo non
        # puo' saperlo da solo.
        assert client.get("/overdue", headers=bearer(guest)).json() == [ACTIVITY]


class TestSharesPerDay:
    """D640: al piu' cinque uscite nuove condivise al giorno per autore."""

    def test_the_sixth_new_share_of_the_day_is_refused(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        author = sign_in(client, google, "autore@example.com")
        for n in range(5):
            assert client.put(f"/activities/a{n}/share", headers=bearer(author)).status_code == 200

        sixth = client.put("/activities/a5/share", headers=bearer(author))

        assert sixth.status_code == 429
        assert sixth.json()["detail"] == "share_quota_reached"

    def test_renewing_a_share_does_not_count(self, client: TestClient, google: FakeGoogle) -> None:
        author = sign_in(client, google, "autore@example.com")
        for n in range(5):
            client.put(f"/activities/a{n}/share", headers=bearer(author))

        # **Rinnovare non e' aprire**: la ritentata di rete e il rinvio passano.
        assert client.put("/activities/a0/share", headers=bearer(author)).status_code == 200

    def test_the_quota_is_per_author(self, client: TestClient, google: FakeGoogle) -> None:
        one = sign_in(client, google, "uno@example.com")
        other = sign_in(client, google, "altro@example.com")
        for n in range(5):
            client.put(f"/activities/a{n}/share", headers=bearer(one))

        assert client.put("/activities/b0/share", headers=bearer(other)).status_code == 200


class TestTheLimitsComeFromTheConsole:
    """D640: i due tetti sono parametri di piattaforma (D614)."""

    def test_the_console_lowers_the_shares_per_day(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        store.set_platform_parameter(
            "shares_per_day", value=2, reason="prova", by="op-1", now=datetime.now(UTC)
        )
        author = sign_in(client, google, "autore@example.com")
        client.put("/activities/a0/share", headers=bearer(author))
        client.put("/activities/a1/share", headers=bearer(author))

        assert client.put("/activities/a2/share", headers=bearer(author)).status_code == 429
