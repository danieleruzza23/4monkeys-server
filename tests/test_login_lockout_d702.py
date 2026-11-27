"""D702 (Codex ciclo 10, L3-8): chiusure a scalare dell'accesso per email."""

from __future__ import annotations

from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from test_admin_app import (
    MOTIVO,
    _ricorda_deposito,
    admin,
    bearer,
    client,
    con_chiave,
    entra,
    moderatore,
    orologio,
    passkeys,
    settings,
    store,
)
from test_auth import EMAIL, NOW, other

from four_monkeys_api.auth import LOGIN_CODE_ATTEMPTS, Auth, AuthError, TooManyRequests
from four_monkeys_api.store import LOGIN_LOCK_FORGET, LOGIN_LOCK_STEPS, Store

__all__ = [
    "_ricorda_deposito",
    "admin",
    "client",
    "moderatore",
    "orologio",
    "passkeys",
    "settings",
    "store",
]


@pytest.fixture
def auth(store: Store) -> Auth:
    return Auth(store, google_client_id=None)


def sbaglia(auth: Auth, when, email: str = EMAIL) -> None:
    """Un codice chiesto e cinque sbagliati: una chiusura."""
    code = auth.request_magic_link(email, when)
    for _ in range(LOGIN_CODE_ATTEMPTS):
        with pytest.raises(AuthError):
            auth.redeem_magic_link(email, other(code), when)


def iscriviti(auth: Auth, email: str = EMAIL) -> None:
    """Un account per [email], un'ora prima di [NOW]."""
    before = NOW - timedelta(hours=1)
    code = auth.request_magic_link(email, before)
    auth.redeem_magic_link(email, code, before)


class TestLaScala:
    def test_i_gradini_sono_1h_5h_3gg_1sett(self) -> None:
        assert LOGIN_LOCK_STEPS == (
            timedelta(hours=1),
            timedelta(hours=5),
            timedelta(days=3),
            timedelta(weeks=1),
        )

    def test_durante_la_chiusura_richiesta_e_riscatto_danno_429(self, auth: Auth) -> None:
        sbaglia(auth, NOW)

        with pytest.raises(TooManyRequests):
            auth.request_magic_link(EMAIL, NOW + timedelta(minutes=59))
        with pytest.raises(TooManyRequests):
            auth.redeem_magic_link(EMAIL, "000000", NOW + timedelta(minutes=59))

    def test_dopo_un_ora_si_rientra(self, auth: Auth) -> None:
        sbaglia(auth, NOW)

        later = NOW + timedelta(hours=1, seconds=1)
        code = auth.request_magic_link(EMAIL, later)

        assert auth.redeem_magic_link(EMAIL, code, later).email == EMAIL

    def test_la_seconda_chiusura_dura_5_ore(self, auth: Auth) -> None:
        sbaglia(auth, NOW)
        second = NOW + timedelta(hours=1, seconds=1)
        sbaglia(auth, second)

        with pytest.raises(TooManyRequests):
            auth.request_magic_link(EMAIL, second + timedelta(hours=4, minutes=59))
        auth.request_magic_link(EMAIL, second + timedelta(hours=5, seconds=1))

    def test_alla_quinta_e_permanente(self, auth: Auth, store: Store) -> None:
        iscriviti(auth)
        when = NOW
        for step in LOGIN_LOCK_STEPS:
            sbaglia(auth, when)
            when += step + timedelta(seconds=1)
        sbaglia(auth, when)

        with pytest.raises(TooManyRequests):
            auth.request_magic_link(EMAIL, when + timedelta(days=365))
        assert [row["email"] for row in store.permanent_login_lockouts()] == [EMAIL]

    def test_senza_account_resta_all_ultimo_gradino_e_si_dimentica(
        self, auth: Auth, store: Store
    ) -> None:
        # Codex c11 L3-4 (D711): nessuna email di terzi tenuta per sempre.
        when = NOW
        for step in LOGIN_LOCK_STEPS:
            sbaglia(auth, when)
            when += step + timedelta(seconds=1)
        sbaglia(auth, when)

        assert store.permanent_login_lockouts() == []
        rows = store._db.execute("SELECT email, locked_until FROM login_lockouts").fetchall()
        assert rows[0]["email"] is None
        assert rows[0]["locked_until"] is not None
        auth.request_magic_link(EMAIL, when + LOGIN_LOCK_STEPS[-1] + timedelta(seconds=1))

    def test_un_accesso_riuscito_azzera_la_scala(self, auth: Auth) -> None:
        sbaglia(auth, NOW)
        later = NOW + timedelta(hours=1, seconds=1)
        code = auth.request_magic_link(EMAIL, later)
        auth.redeem_magic_link(EMAIL, code, later)

        sbaglia(auth, later)

        # Di nuovo il primo gradino: un'ora, non cinque.
        auth.request_magic_link(EMAIL, later + timedelta(hours=1, seconds=1))

    def test_trenta_giorni_senza_chiusure_dimenticano_la_scala(self, auth: Auth) -> None:
        sbaglia(auth, NOW)
        later = NOW + LOGIN_LOCK_FORGET + timedelta(seconds=1)
        sbaglia(auth, later)

        auth.request_magic_link(EMAIL, later + timedelta(hours=1, seconds=1))

    def test_la_scopa_toglie_le_scale_dimenticate(self, auth: Auth, store: Store) -> None:
        sbaglia(auth, NOW)

        store.purge_expired_tokens(NOW + LOGIN_LOCK_FORGET + timedelta(seconds=1))

        assert store._db.execute("SELECT COUNT(*) FROM login_lockouts").fetchone()[0] == 0

    def test_l_email_in_chiaro_solo_dalla_permanente(self, auth: Auth, store: Store) -> None:
        sbaglia(auth, NOW)

        rows = store._db.execute("SELECT * FROM login_lockouts").fetchall()
        assert len(rows) == 1
        assert rows[0]["email"] is None
        assert EMAIL not in tuple(rows[0])

    def test_un_altro_indirizzo_non_e_chiuso(self, auth: Auth) -> None:
        sbaglia(auth, NOW)

        auth.request_magic_link("altro@example.com", NOW)

    def test_la_cancellazione_dell_account_toglie_la_chiusura(
        self, auth: Auth, store: Store
    ) -> None:
        user = auth.user_for_email(EMAIL, NOW)
        sbaglia(auth, NOW)

        store.forget_user(user.user_id, now=NOW)

        assert store._db.execute("SELECT COUNT(*) FROM login_lockouts").fetchone()[0] == 0


def permanente(store: Store, email: str = EMAIL) -> None:
    """Un account chiuso per sempre: senza account non lo e' mai (D711)."""
    auth = Auth(store, google_client_id=None)
    iscriviti(auth, email)
    when = NOW
    for step in LOGIN_LOCK_STEPS:
        sbaglia(auth, when, email)
        when += step + timedelta(seconds=1)
    sbaglia(auth, when, email)


class TestLaConsole:
    def test_l_admin_vede_e_sblocca(
        self, client: TestClient, store: Store, passkeys, admin, orologio
    ) -> None:
        permanente(store)
        token = entra(client, store, passkeys, admin, orologio)

        elenco = client.get("/login-lockouts", headers=bearer(token))
        assert elenco.status_code == 200
        assert [r["email"] for r in elenco.json()] == [EMAIL]
        # Codex c11 L3-5: la lettura delle email in chiaro resta nel registro.
        letture = [r.power.value for r in store.audit_entries(since_seq=0, limit=500)]
        assert "users_read" in letture

        tolta = client.request(
            "DELETE",
            "/login-lockouts",
            headers=con_chiave(token, admin, orologio()),
            json={"email": EMAIL, "reason": MOTIVO},
        )

        assert tolta.status_code == 204
        assert client.get("/login-lockouts", headers=bearer(token)).json() == []
        Auth(store, google_client_id=None).request_magic_link(EMAIL, orologio())
        poteri = [(r.power.value, r.allowed) for r in store.audit_entries(since_seq=0, limit=500)]
        assert ("login_unlock", True) in poteri

    def test_il_moderator_no(
        self, client: TestClient, store: Store, passkeys, moderatore, orologio
    ) -> None:
        permanente(store)
        token = entra(client, store, passkeys, moderatore, orologio)

        assert client.get("/login-lockouts", headers=bearer(token)).status_code == 403
        tolta = client.request(
            "DELETE",
            "/login-lockouts",
            headers=con_chiave(token, moderatore, orologio()),
            json={"email": EMAIL, "reason": MOTIVO},
        )
        assert tolta.status_code == 403
        assert len(store.permanent_login_lockouts()) == 1

    def test_serve_un_motivo(
        self, client: TestClient, store: Store, passkeys, admin, orologio
    ) -> None:
        permanente(store)
        token = entra(client, store, passkeys, admin, orologio)

        tolta = client.request(
            "DELETE",
            "/login-lockouts",
            headers=con_chiave(token, admin, orologio()),
            json={"email": EMAIL, "reason": "  "},
        )

        assert tolta.status_code == 403
        assert len(store.permanent_login_lockouts()) == 1

    def test_un_indirizzo_non_chiuso_e_404(
        self, client: TestClient, store: Store, passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)

        tolta = client.request(
            "DELETE",
            "/login-lockouts",
            headers=con_chiave(token, admin, orologio()),
            json={"email": "nessuno@example.com", "reason": MOTIVO},
        )

        assert tolta.status_code == 404

    def test_il_registro_non_ha_l_email_in_chiaro(
        self, client: TestClient, store: Store, passkeys, admin, orologio
    ) -> None:
        permanente(store)
        token = entra(client, store, passkeys, admin, orologio)
        client.request(
            "DELETE",
            "/login-lockouts",
            headers=con_chiave(token, admin, orologio()),
            json={"email": EMAIL, "reason": MOTIVO},
        )

        righe = store.audit_entries(since_seq=0, limit=500)
        assert all(EMAIL not in (r.subject_id or "") for r in righe)
