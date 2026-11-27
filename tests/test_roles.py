"""Ruoli per profilo (spec 2026-11-17, pezzo 1)."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import ClassVar

import pytest
from fastapi.testclient import TestClient

from four_monkeys_api.app import create_app
from four_monkeys_api.auth import AuthError, GoogleIdentity
from four_monkeys_api.config import Settings
from four_monkeys_api.roles import (
    ANY_ROLE_ROUTES,
    Role,
    has_user_role,
    is_registry_tag,
    refuge_user,
    roles_of,
)
from four_monkeys_api.store import Registry, Store, User

NOW = datetime(2026, 11, 17, 10, 0, tzinfo=UTC)
CLIENT_ID = "123456.apps.googleusercontent.com"


class FakeGoogle:
    def __init__(self) -> None:
        self.by_token: dict[str, GoogleIdentity] = {}

    def add(self, id_token: str, email: str) -> None:
        self.by_token[id_token] = GoogleIdentity(
            email=email,
            email_verified=True,
            audience=CLIENT_ID,
            issuer="https://accounts.google.com",
            expires_at=NOW + timedelta(days=400),
        )

    def verify(self, id_token: str) -> GoogleIdentity:
        identity = self.by_token.get(id_token)
        if identity is None:
            raise AuthError("token sconosciuto")
        return identity


def bearer(client: TestClient, email: str) -> dict[str, str]:
    session = client.post("/auth/google", json={"id_token": f"id-{email}"}).json()
    return {"Authorization": f"Bearer {session['token']}"}


class TestColonne:
    def test_un_registrato_e_puro_finche_non_si_accende(self) -> None:
        store = Store()
        assert store.user_role_of("nessuno@example.com") is None
        store.verify_company(
            tag="alfa", email="alfa@example.com", name="Alfa", verified_by="op", now=NOW
        )
        assert store.user_role_of("alfa@example.com") is False
        store.verify_company(
            tag="alfa",
            email="alfa@example.com",
            name="Alfa",
            verified_by="op",
            now=NOW,
            user_role=True,
        )
        assert store.user_role_of("alfa@example.com") is True

    def test_riverificare_senza_user_role_non_lo_spegne(self) -> None:
        store = Store()
        store.verify_refuge(
            tag="rifa", email="r@example.com", verified_by="op", now=NOW, user_role=True
        )
        store.verify_refuge(tag="rifa", email="r@example.com", verified_by="op", now=NOW)
        assert store.user_role_of("r@example.com") is True

    @pytest.mark.parametrize("registro", ["refuge", "company"])
    def test_una_mail_nuova_non_eredita_anche_utente(self, registro: str) -> None:
        """Riassegnare senza `user_role` (da file, D632): la casella nuova e' pura."""
        store = Store()

        def verifica(email: str, user_role: bool | None = None) -> None:
            if registro == "refuge":
                store.verify_refuge(
                    tag="t", email=email, verified_by="op", now=NOW, user_role=user_role
                )
            else:
                store.verify_company(
                    tag="t", email=email, name="T", verified_by="op", now=NOW, user_role=user_role
                )

        verifica("vecchio@example.com", user_role=True)
        verifica("nuovo@example.com")
        assert store.user_role_of("nuovo@example.com") is False
        # Acceso esplicito sulla mail nuova: vale.
        verifica("nuovo@example.com", user_role=True)
        assert store.user_role_of("nuovo@example.com") is True

    def test_la_riga_dice_il_suo_interruttore_non_l_or(self) -> None:
        store = Store()
        store.verify_refuge(tag="rifa", email="x@example.com", verified_by="op", now=NOW)
        store.verify_company(
            tag="alfa", email="x@example.com", name="A", verified_by="op", now=NOW, user_role=True
        )
        assert store.registry_user_role(Registry.refuge, "rifa") is False
        assert store.registry_user_role(Registry.company, "@Alfa") is True
        assert store.registry_user_role(Registry.company, "nessuno") is False

    def test_con_due_registri_vince_l_acceso(self) -> None:
        store = Store()
        store.verify_refuge(tag="rifa", email="x@example.com", verified_by="op", now=NOW)
        store.verify_company(
            tag="alfa",
            email="x@example.com",
            name="Alfa",
            verified_by="op",
            now=NOW,
            user_role=True,
        )
        assert store.user_role_of("x@example.com") is True

    def test_le_colonne_arrivano_ai_vecchi(self, tmp_path: Path) -> None:
        """**Doppia dichiarazione**: `CREATE TABLE` per i nuovi, `ALTER` per i vecchi."""
        percorso = str(tmp_path / "vecchio.sqlite")
        Store(percorso).close()
        with sqlite3.connect(percorso) as db:
            db.execute("ALTER TABLE refuge_registry DROP COLUMN user_role")
            db.execute("ALTER TABLE company_registry DROP COLUMN user_role")
            db.execute("ALTER TABLE activity_members DROP COLUMN as_refuge")
        riaperto = Store(percorso)
        with sqlite3.connect(percorso) as db:
            for table, column in (
                ("refuge_registry", "user_role"),
                ("company_registry", "user_role"),
                ("activity_members", "as_refuge"),
            ):
                names = {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
                assert column in names
        riaperto.close()

    def test_i_rifugi_gia_in_cordata_restano_ridotti(self, tmp_path: Path) -> None:
        """Al deploy la colonna nasce a 0: chi era rifugio **per tag** torna a
        1, come guardava il filtro di prima (D198). Chi ha la mail del registro
        ma un altro tag era persona, e persona resta."""
        percorso = str(tmp_path / "vecchio.sqlite")
        store = Store(percorso)
        store.verify_refuge(tag="rifx", email="rif@example.com", verified_by="o", now=NOW)
        store.verify_refuge(tag="rify", email="mail@example.com", verified_by="o", now=NOW)
        store.create_user(user_id="u-tag", email="rif@example.com", user_tag="rifx", now=NOW)
        store.create_user(user_id="u-mail", email="mail@example.com", user_tag="rosa", now=NOW)
        store.create_user(user_id="u-p", email="p@example.com", user_tag="pino", now=NOW)
        store.close()
        with sqlite3.connect(percorso) as db:
            db.execute("ALTER TABLE activity_members DROP COLUMN as_refuge")
            for user_id in ("u-tag", "u-mail", "u-p"):
                db.execute(
                    "INSERT INTO activity_members (activity_id, user_id) VALUES ('a1', ?)",
                    (user_id,),
                )
        riaperto = Store(percorso)
        assert riaperto.is_refuge_member("a1", "u-tag")
        assert not riaperto.is_refuge_member("a1", "u-mail")
        assert not riaperto.is_refuge_member("a1", "u-p")
        riaperto.close()


def _store_con(email: str, user_tag: str) -> tuple[Store, User]:
    store = Store()
    user = store.create_user(user_id=f"u-{user_tag}", email=email, user_tag=user_tag, now=NOW)
    return store, user


class TestRuoli:
    def test_nessun_registro_solo_utente(self) -> None:
        store, user = _store_con("p@example.com", "pietro")
        assert roles_of(user, store) == [Role("user", "pietro")]

    def test_azienda_pura(self) -> None:
        store, user = _store_con("a@example.com", "anna")
        store.verify_company(tag="alfa", email="a@example.com", name="A", verified_by="o", now=NOW)
        assert roles_of(user, store) == [Role("company", "alfa")]
        assert not has_user_role("a@example.com", store)

    def test_tutti_e_tre(self) -> None:
        store, user = _store_con("x@example.com", "xeno")
        store.verify_refuge(tag="rifx", email="x@example.com", verified_by="o", now=NOW)
        store.verify_company(
            tag="alfa", email="x@example.com", name="A", verified_by="o", now=NOW, user_role=True
        )
        assert roles_of(user, store) == [
            Role("user", "xeno"),
            Role("refuge", "rifx"),
            Role("company", "alfa"),
        ]

    @pytest.mark.parametrize("acceso", [False, True])
    def test_il_rifugio_e_utente_solo_se_acceso(self, acceso: bool) -> None:
        store, _ = _store_con("r@example.com", "rosa")
        store.verify_refuge(
            tag="rifx", email="r@example.com", verified_by="o", now=NOW, user_role=acceso
        )
        assert has_user_role("r@example.com", store) is acceso

    def test_il_rifugio_si_trova_dal_registro(self) -> None:
        store, user = _store_con("r@example.com", "rosa")
        store.verify_refuge(tag="rifx", email="r@example.com", verified_by="o", now=NOW)
        found = refuge_user("@RifX", store)
        assert found is not None and found.user_id == user.user_id
        assert refuge_user("rosa", store) is None
        assert is_registry_tag("rifx", store) and not is_registry_tag("rosa", store)


@pytest.fixture
def client() -> TestClient:
    store = Store()
    store.verify_company(tag="alfa", email="pura@example.com", name="A", verified_by="o", now=NOW)
    store.verify_company(
        tag="beta", email="mista@example.com", name="B", verified_by="o", now=NOW, user_role=True
    )
    google = FakeGoogle()
    for email in ("pura@example.com", "mista@example.com", "persona@example.com"):
        google.add(f"id-{email}", email)
    app = create_app(
        settings=Settings(database_path=":memory:", google_client_id=CLIENT_ID, dev_mode=False),
        store=store,
        verifier=google,
        now=lambda: NOW,
    )
    return TestClient(app, client=("127.0.0.1", 50000))


class TestCancello:
    def test_l_azienda_pura_non_entra_nelle_rotte_da_utente(self, client: TestClient) -> None:
        headers = bearer(client, "pura@example.com")
        for method, path in (
            ("GET", "/invitations"),
            ("GET", "/community/cards"),
            ("GET", "/overdue"),
            ("PUT", "/me/tag"),
            # Col gettone ma da `account_or_browser` (Codex c17-L2).
            ("GET", "/route-notes?route=via"),
        ):
            response = client.request(method, path, headers=headers, json={"user_tag": "nuovo"})
            assert response.status_code == 403, path
            assert response.json()["detail"] == "role_not_enabled"

    def test_l_azienda_pura_entra_in_quelle_di_tutti(self, client: TestClient) -> None:
        headers = bearer(client, "pura@example.com")
        assert client.get("/me", headers=headers).status_code == 200
        assert client.get("/company/showcase", headers=headers).status_code == 200

    def test_chi_non_e_utente_apre_il_web(self, client: TestClient) -> None:
        # Il Rifugio da web (D415) passa dal telefono di un registrato puro.
        headers = bearer(client, "pura@example.com")
        for method, path in (
            ("GET", "/me/web-baton"),
            ("DELETE", "/me/web-session"),
            ("PUT", "/me/web-session"),
        ):
            response = client.request(method, path, headers=headers, json={})
            assert response.status_code != 403, path

    def test_con_anche_utente_e_senza_registro_si_entra(self, client: TestClient) -> None:
        for email in ("mista@example.com", "persona@example.com"):
            assert client.get("/invitations", headers=bearer(client, email)).status_code == 200


def test_le_rotte_aperte_esistono() -> None:
    """**Guardiano**: un percorso rinominato non resta aperto a vuoto."""
    app = create_app(store=Store(), verifier=FakeGoogle(), now=lambda: NOW)
    routes = {
        (method, route.path)
        for route in app.routes
        for method in getattr(route, "methods", ()) or ()
    }
    assert ANY_ROLE_ROUTES <= routes


class TestSessione:
    def test_la_sessione_porta_i_ruoli(self, client: TestClient) -> None:
        session = client.post("/auth/google", json={"id_token": "id-mista@example.com"}).json()
        assert [r["role"] for r in session["roles"]] == ["user", "company"]
        assert session["roles"][1]["tag"] == "beta"
        assert session["account_kind"] == "company"  # le app vecchie

    def test_me_porta_i_ruoli(self, client: TestClient) -> None:
        me = client.get("/me", headers=bearer(client, "pura@example.com")).json()
        assert me["roles"] == [{"role": "company", "tag": "alfa"}]

    def test_uscire_dalla_community_non_e_chiusa_all_azienda_pura(self, client: TestClient) -> None:
        response = client.delete("/community/profile", headers=bearer(client, "pura@example.com"))
        assert response.status_code == 204, response.text

    def test_senza_ruolo_utente_il_tag_e_gia_confermato(self, client: TestClient) -> None:
        """Chi non e' Utente non ha un `@usertag` da scegliere: l'app di oggi
        non deve chiedergliene uno, PUT /me/tag gli risponderebbe 403."""
        session = client.post("/auth/google", json={"id_token": "id-pura@example.com"}).json()
        assert session["tag_confirmed"] is True
        me = client.get("/me", headers={"Authorization": f"Bearer {session['token']}"}).json()
        assert me["tag_confirmed"] is True

    def test_il_rifugio_puro_ha_il_tag_confermato(self, client_rifugio_puro: TestClient) -> None:
        session = client_rifugio_puro.post(
            "/auth/google", json={"id_token": "id-rif@example.com"}
        ).json()
        assert session["tag_confirmed"] is True
        me = client_rifugio_puro.get(
            "/me", headers={"Authorization": f"Bearer {session['token']}"}
        ).json()
        assert me["tag_confirmed"] is True

    def test_l_utente_nuovo_sceglie_ancora_il_tag(self, client: TestClient) -> None:
        session = client.post("/auth/google", json={"id_token": "id-persona@example.com"}).json()
        assert session["tag_confirmed"] is False
        me = client.get("/me", headers={"Authorization": f"Bearer {session['token']}"}).json()
        assert me["tag_confirmed"] is False


class TestForceRoles:
    def test_in_prova_sostituisce_i_ruoli(self) -> None:
        from four_monkeys_api.config import settings_from_env

        env = {"FOUR_MONKEYS_DEV_MODE": "1", "FOUR_MONKEYS_FORCE_ROLES": "user,company"}
        assert settings_from_env(env).force_roles == ("user", "company")

    def test_senza_dev_mode_o_con_valori_storti_si_ignora(self) -> None:
        from four_monkeys_api.config import settings_from_env

        assert settings_from_env({"FOUR_MONKEYS_FORCE_ROLES": "user"}).force_roles is None
        bad = {"FOUR_MONKEYS_DEV_MODE": "1", "FOUR_MONKEYS_FORCE_ROLES": "user,admin"}
        assert settings_from_env(bad).force_roles is None


@pytest.fixture
def store_rifugio() -> Store:
    store = Store()
    store.verify_refuge(
        tag="rifx", email="rif@example.com", verified_by="o", now=NOW, user_role=True
    )
    return store


@pytest.fixture
def store_rifugio_puro() -> Store:
    store = Store()
    store.verify_refuge(tag="rifx", email="rif@example.com", verified_by="o", now=NOW)
    return store


@pytest.fixture
def client_rifugio_puro(store_rifugio_puro: Store) -> TestClient:
    """Un rifugio **senza** «Anche Utente»: il caso di ogni rifugio registrato."""
    google = FakeGoogle()
    for email in ("rif@example.com", "persona@example.com", "autore@example.com"):
        google.add(f"id-{email}", email)
    app = create_app(
        settings=Settings(database_path=":memory:", google_client_id=CLIENT_ID, dev_mode=False),
        store=store_rifugio_puro,
        verifier=google,
        now=lambda: NOW,
    )
    return TestClient(app, client=("127.0.0.1", 50000))


@pytest.fixture
def client_rifugio(store_rifugio: Store) -> TestClient:
    """Come `client`, con un rifugio che e' anche Utente."""
    google = FakeGoogle()
    for email in ("rif@example.com", "persona@example.com", "autore@example.com"):
        google.add(f"id-{email}", email)
    app = create_app(
        settings=Settings(database_path=":memory:", google_client_id=CLIENT_ID, dev_mode=False),
        store=store_rifugio,
        verifier=google,
        now=lambda: NOW,
    )
    return TestClient(app, client=("127.0.0.1", 50000))


def _rifugio_come_rosa(client: TestClient, store: Store) -> dict[str, str]:
    """Il rifugio entra, poi porta come persona `@rosa`, diverso dal tag del
    registro (il modello del Task 5). Dopo, non deve rientrare: oggi l'accesso
    gli rimetterebbe `rifx`."""
    headers = bearer(client, "rif@example.com")
    user = store.user_by_email("rif@example.com")
    assert user is not None
    store.rename_user(user_id=user.user_id, user_tag="rosa", now=NOW)
    return headers


def _condividi_e_invita(
    client: TestClient,
    autore: dict[str, str],
    uscita: str,
    tag: str,
    rotta: str = "invitations",
) -> None:
    """Il percorso dei test di D198 (`test_refuge_view.py`): condividere,
    invitare (o avvisare), mandare il piano."""
    assert client.put(f"/activities/{uscita}/share", headers=autore).status_code == 200
    assert (
        client.post(
            f"/activities/{uscita}/{rotta}", headers=autore, json={"user_tag": tag}
        ).status_code
        == 202
    )
    assert (
        client.post(
            f"/activities/{uscita}/operations",
            headers=autore,
            json={
                "op_id": f"op-plan-{uscita}",
                "kind": "activity_shared",
                "payload": {"author_tag": "autore", "plan": {"target": "Sigaro Dones"}},
            },
        ).status_code
        == 201
    )


class TestRifugio:
    def test_la_domanda_arriva_al_rifugio_dal_registro(
        self, client_rifugio: TestClient, store_rifugio: Store
    ) -> None:
        persona = bearer(client_rifugio, "persona@example.com")
        rifugio = _rifugio_come_rosa(client_rifugio, store_rifugio)
        assert (
            client_rifugio.post(
                "/enquiries", json={"refuge_tag": "rifx", "question": "aperto?"}, headers=persona
            ).status_code
            == 201
        )
        assert len(client_rifugio.get("/refuge/enquiries", headers=rifugio).json()) == 1

    def test_storia_ridotta_solo_se_invitato_come_rifugio(
        self, client_rifugio: TestClient, store_rifugio: Store
    ) -> None:
        """La stessa mail, invitata una volta come rifugio e una come persona."""
        autore = bearer(client_rifugio, "autore@example.com")
        rifugio = _rifugio_come_rosa(client_rifugio, store_rifugio)
        _condividi_e_invita(client_rifugio, autore, "u1", "rifx")
        _condividi_e_invita(client_rifugio, autore, "u2", "@rosa")

        def kinds(uscita: str) -> set[str]:
            response = client_rifugio.get(f"/activities/{uscita}/operations", headers=rifugio)
            assert response.status_code == 200, response.text
            return {row["kind"] for row in response.json()}

        # Da rifugio la composizione della cordata non esce (D198)...
        assert "member_invited" not in kinds("u1")
        assert "activity_shared" in kinds("u1")
        # ...da persona si legge intera.
        assert "member_invited" in kinds("u2")

    def test_senza_ruolo_utente_si_legge_solo_da_rifugio(
        self, client_rifugio: TestClient, store_rifugio: Store
    ) -> None:
        """Spento «Anche Utente», l'uscita in cui era persona si chiude; quella
        in cui era rifugio resta, ridotta."""
        autore = bearer(client_rifugio, "autore@example.com")
        rifugio = _rifugio_come_rosa(client_rifugio, store_rifugio)
        _condividi_e_invita(client_rifugio, autore, "u1", "rifx")
        _condividi_e_invita(client_rifugio, autore, "u2", "rosa")
        store_rifugio.verify_refuge(
            tag="rifx", email="rif@example.com", verified_by="o", now=NOW, user_role=False
        )

        assert client_rifugio.get("/activities/u1/operations", headers=rifugio).status_code == 200
        assert client_rifugio.get("/activities/u2/operations", headers=rifugio).status_code == 404

    def test_un_rifugio_puro_non_si_invita_col_tag_personale(
        self, client_rifugio: TestClient, store_rifugio: Store
    ) -> None:
        autore = bearer(client_rifugio, "autore@example.com")
        rifugio = _rifugio_come_rosa(client_rifugio, store_rifugio)
        store_rifugio.verify_refuge(
            tag="rifx", email="rif@example.com", verified_by="o", now=NOW, user_role=False
        )
        _condividi_e_invita(client_rifugio, autore, "u3", "rosa")

        assert client_rifugio.get("/activities/u3/operations", headers=rifugio).status_code == 404

    def test_avvisato_col_tag_del_registro_legge_ridotto(
        self, client_rifugio: TestClient, store_rifugio: Store
    ) -> None:
        autore = bearer(client_rifugio, "autore@example.com")
        rifugio = _rifugio_come_rosa(client_rifugio, store_rifugio)
        _condividi_e_invita(client_rifugio, autore, "u4", "rifx", rotta="notifications")

        response = client_rifugio.get("/activities/u4/operations", headers=rifugio)
        assert response.status_code == 200, response.text
        kinds = {row["kind"] for row in response.json()}
        assert "member_notified" not in kinds
        assert "activity_shared" in kinds

    def test_la_revoca_col_tag_del_registro_toglie_il_rifugio(
        self, client_rifugio: TestClient, store_rifugio: Store
    ) -> None:
        """Solo il tag, senza soggetto: lo trova come l'invito, dal registro."""
        autore = bearer(client_rifugio, "autore@example.com")
        rifugio = _rifugio_come_rosa(client_rifugio, store_rifugio)
        _condividi_e_invita(client_rifugio, autore, "u5", "rifx")
        assert client_rifugio.get("/activities/u5/operations", headers=rifugio).status_code == 200

        sent = client_rifugio.post(
            "/activities/u5/operations",
            headers=autore,
            json={"op_id": "op-revoca", "kind": "member_revoked", "payload": {"user_tag": "@RifX"}},
        )
        assert sent.status_code == 201, sent.text
        assert sent.json()["payload"]["user_tag"] == "rifx"
        assert client_rifugio.get("/activities/u5/operations", headers=rifugio).status_code == 404


class TestTag:
    def test_il_rifugio_entra_col_suo_tag_personale(self) -> None:
        store = Store()
        store.verify_refuge(
            tag="rifbrioschi",
            email="rifbrioschi@example.com",
            verified_by="o",
            now=NOW,
            user_role=True,
        )
        google = FakeGoogle()
        google.add("id-r", "rifbrioschi@example.com")
        app = TestClient(
            create_app(
                settings=Settings(
                    database_path=":memory:", google_client_id=CLIENT_ID, dev_mode=False
                ),
                store=store,
                verifier=google,
                now=lambda: NOW,
            ),
            client=("127.0.0.1", 50000),
        )
        session = app.post("/auth/google", json={"id_token": "id-r"}).json()
        assert session["user_tag"] != "rifbrioschi"
        assert {"role": "refuge", "tag": "rifbrioschi"} in session["roles"]

    def test_un_tag_di_registro_non_si_prende(self, client: TestClient) -> None:
        headers = bearer(client, "mista@example.com")
        for wanted in ("beta", "alfa"):  # il proprio e quello di un altro
            response = client.put("/me/tag", json={"user_tag": wanted}, headers=headers)
            assert response.status_code == 409
            assert response.json()["detail"] == "tag_is_registry"

    def test_la_domanda_porta_il_tag_del_registro(
        self, client_rifugio: TestClient, store_rifugio: Store
    ) -> None:
        """`refuge_tag` viene dal registro, non dal tag personale del rifugio."""
        persona = bearer(client_rifugio, "persona@example.com")
        rifugio = _rifugio_come_rosa(client_rifugio, store_rifugio)
        sent = client_rifugio.post(
            "/enquiries", json={"refuge_tag": "rifx", "question": "aperto?"}, headers=persona
        )
        assert sent.status_code == 201, sent.text
        asked = client_rifugio.get("/enquiries", headers=persona).json()
        received = client_rifugio.get("/refuge/enquiries", headers=rifugio).json()
        assert [e["refuge_tag"] for e in asked] == ["rifx"]
        assert [e["refuge_tag"] for e in received] == ["rifx"]


class TestRifugioPuro:
    """Il rifugio senza ruolo Utente: le sue rotte si aprono, le altre no."""

    def test_le_rotte_del_rifugio_si_aprono(self, client_rifugio_puro: TestClient) -> None:
        client = client_rifugio_puro
        persona = bearer(client, "persona@example.com")
        rifugio = bearer(client, "rif@example.com")
        asked = client.post(
            "/enquiries", json={"refuge_tag": "rifx", "question": "aperto?"}, headers=persona
        )
        assert asked.status_code == 201, asked.text

        received = client.get("/refuge/enquiries", headers=rifugio)
        assert received.status_code == 200, received.text
        assert len(received.json()) == 1
        answered = client.put(
            f"/enquiries/{received.json()[0]['enquiry_id']}", json={"open": True}, headers=rifugio
        )
        assert answered.status_code == 200, answered.text
        crowding = client.post(
            "/crowding",
            json={
                "user_tags": ["nessuno"],
                "route": "Cresta Segantini",
                "day": NOW.isoformat(),
                "on_target": 3,
                "on_fallback": 0,
            },
            headers=rifugio,
        )
        assert crowding.status_code == 202, crowding.text
        assert client.get("/notifications", headers=rifugio).status_code == 200

    def test_la_storia_da_rifugio_si_legge(self, client_rifugio_puro: TestClient) -> None:
        client = client_rifugio_puro
        autore = bearer(client, "autore@example.com")
        rifugio = bearer(client, "rif@example.com")
        _condividi_e_invita(client, autore, "p1", "rifx", rotta="notifications")
        response = client.get("/activities/p1/operations", headers=rifugio)
        assert response.status_code == 200, response.text
        assert "activity_shared" in {row["kind"] for row in response.json()}

    def test_una_rotta_da_utente_resta_chiusa(self, client_rifugio_puro: TestClient) -> None:
        response = client_rifugio_puro.get(
            "/invitations", headers=bearer(client_rifugio_puro, "rif@example.com")
        )
        assert response.status_code == 403
        assert response.json()["detail"] == "role_not_enabled"

    def test_non_si_invita_si_avvisa(self, client_rifugio_puro: TestClient) -> None:
        """Un invito farebbe dichiarare il rientro a chi non e' Utente: si
        risponde come a un tag che non porta a nessuno. L'avviso resta."""
        client = client_rifugio_puro
        autore = bearer(client, "autore@example.com")
        rifugio = bearer(client, "rif@example.com")
        _condividi_e_invita(client, autore, "p2", "rifx")
        written = client.get("/activities/p2/operations", headers=autore).json()
        assert "member_invited" not in {row["kind"] for row in written}
        assert client.get("/activities/p2/operations", headers=rifugio).status_code == 404

        _condividi_e_invita(client, autore, "p3", "rifx", rotta="notifications")
        response = client.get("/activities/p3/operations", headers=rifugio)
        assert response.status_code == 200, response.text
        kinds = {row["kind"] for row in response.json()}
        assert "member_notified" not in kinds
        assert "activity_shared" in kinds


class TestOperazioniSuSeStessiDelRifugio:
    """c16-M3: un rifugio in cordata col tag del registro agisce su se stesso
    con **quel** tag, non col personale: i telefoni cercano la riga per tag, e
    `@rosa` ne apriva una seconda accanto all'invito `@rifx`. Vale per ogni
    operazione di `SELF_ONLY`, cosi' la prossima non sfugge."""

    PAYLOADS: ClassVar[dict[str, dict[str, object]]] = {
        "member_joined": {},
        "member_status_set": {"status": "declined"},
        "activity_rated": {"rating": 4},
        "member_left": {},
    }

    def test_ogni_operazione_su_se_stessi_porta_il_tag_del_registro(
        self, client_rifugio: TestClient, store_rifugio: Store
    ) -> None:
        from four_monkeys_api.operations import SELF_ONLY

        assert {kind.value for kind in SELF_ONLY} == set(self.PAYLOADS)
        autore = bearer(client_rifugio, "autore@example.com")
        rifugio = _rifugio_come_rosa(client_rifugio, store_rifugio)
        _condividi_e_invita(client_rifugio, autore, "m3", "rifx")
        me = store_rifugio.user_by_email("rif@example.com")
        assert me is not None
        for i, (kind, payload) in enumerate(self.PAYLOADS.items()):
            r = client_rifugio.post(
                "/activities/m3/operations",
                headers=rifugio,
                json={
                    "op_id": f"op-self-{i}",
                    "kind": kind,
                    "subject_id": me.user_id,
                    "payload": {**payload, "user_tag": "rosa"},
                },
            )
            assert r.status_code == 201, (kind, r.text)
        ops = client_rifugio.get("/activities/m3/operations", headers=autore).json()
        tags = {o["kind"]: o["payload"].get("user_tag") for o in ops if o["kind"] in self.PAYLOADS}
        assert tags == dict.fromkeys(self.PAYLOADS, "rifx")
