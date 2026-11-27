"""Il piano dell'account sul server (D745b, D869).

Quel che si prova: il verdetto lo scrive solo una ricevuta verificata, e
coi limiti accesi il Base si vede rifiutare «Mi interessa» oltre il quinto,
Affollamento e sessione web; coi limiti spenti nessuno.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from test_community_api import PROFILE
from test_web_session import (
    CLIENT_ID,
    NOW,
    FakeGoogle,
    bearer,
    google,
    open_pairing,
    posted,
    sign_in,
    store,
)

from four_monkeys_api import parameters, plans
from four_monkeys_api.app import create_app
from four_monkeys_api.config import Settings
from four_monkeys_api.store import Store

__all__ = ["google", "store"]


class FakeReceipts:
    """Lo store che dice quel che gli si fa dire, senza rete."""

    def __init__(self) -> None:
        self.answer: plans.VerifiedReceipt | Exception = plans.StoreUnavailable()

    def verify(self, *, store: plans.Store, product_id: str, receipt: str) -> plans.VerifiedReceipt:
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


@pytest.fixture
def receipts() -> FakeReceipts:
    return FakeReceipts()


@pytest.fixture
def client(store: Store, google: FakeGoogle, receipts: FakeReceipts) -> TestClient:
    app = create_app(
        settings=Settings(database_path=":memory:", google_client_id=CLIENT_ID, dev_mode=True),
        store=store,
        verifier=google,
        now=lambda: NOW,
        receipts=receipts,
    )
    with TestClient(app, client=("127.0.0.1", 50000)) as created:
        yield created


def enforce(store: Store, on: bool) -> None:
    store.set_platform_parameter(
        parameters.PRO_PLAN_ENFORCED, value=int(on), reason="prova", by="op", now=NOW
    )


def make_pro(store: Store, user_id: str, *, days: int = 30) -> None:
    store.save_account_plan(
        user_id,
        plan=plans.Plan.PRO,
        expires_at=NOW + timedelta(days=days),
        store=plans.Store.GOOGLE,
        now=NOW,
    )


RECEIPT = {"store": "google", "product_id": "pro_annual", "receipt": "token-dello-store"}


class TestIlVerdetto:
    def test_senza_riga_e_base(self, client: TestClient, google: FakeGoogle) -> None:
        me = sign_in(client, google, "ragno@example.org")
        got = client.get("/me/plan", headers=bearer(me))
        assert got.status_code == 200
        assert got.json() == {"plan": "base", "expires_at": None, "verified_at": None}

    def test_senza_store_collegato_lo_dice(self, client: TestClient, google: FakeGoogle) -> None:
        me = sign_in(client, google, "ragno@example.org")
        refused = client.post("/me/plan/receipt", headers=bearer(me), json=RECEIPT)
        assert refused.status_code == 503
        assert refused.json()["detail"] == "store_unavailable"

    def test_una_ricevuta_valida_scrive_il_piano(
        self, client: TestClient, google: FakeGoogle, receipts: FakeReceipts
    ) -> None:
        me = sign_in(client, google, "ragno@example.org")
        end = NOW + timedelta(days=90)
        receipts.answer = plans.VerifiedReceipt(
            plan=plans.Plan.TRIAL, expires_at=end, transaction_id="gpa-t"
        )
        ok = client.post("/me/plan/receipt", headers=bearer(me), json=RECEIPT)
        assert ok.status_code == 200, ok.text
        got = client.get("/me/plan", headers=bearer(me)).json()
        assert got["plan"] == "trial"
        assert got["expires_at"].startswith("2026-10-29")

    def test_rifiutata_o_di_un_altro_prodotto_non_cambia_niente(
        self, client: TestClient, google: FakeGoogle, receipts: FakeReceipts
    ) -> None:
        me = sign_in(client, google, "ragno@example.org")
        receipts.answer = plans.ReceiptRejected()
        assert client.post("/me/plan/receipt", headers=bearer(me), json=RECEIPT).status_code == 422
        receipts.answer = plans.VerifiedReceipt(
            plan=plans.Plan.PRO, expires_at=NOW, transaction_id="gpa-x"
        )
        other = RECEIPT | {"product_id": "altro"}
        assert client.post("/me/plan/receipt", headers=bearer(me), json=other).status_code == 422
        assert client.get("/me/plan", headers=bearer(me)).json()["plan"] == "base"

    def test_una_ricevuta_vale_per_un_account_solo(
        self, client: TestClient, google: FakeGoogle, receipts: FakeReceipts
    ) -> None:
        """c16-M4 (D898): la stessa transazione dello store, mandata da un
        altro account, non lo fa Pro. Il suo rinnovo si', a chi l'ha pagata."""
        primo = sign_in(client, google, "ragno@example.org")
        secondo = sign_in(client, google, "chiodo@example.org")
        receipts.answer = plans.VerifiedReceipt(
            plan=plans.Plan.PRO, expires_at=NOW + timedelta(days=365), transaction_id="gpa-1"
        )
        assert (
            client.post("/me/plan/receipt", headers=bearer(primo), json=RECEIPT).status_code == 200
        )
        refused = client.post("/me/plan/receipt", headers=bearer(secondo), json=RECEIPT)
        assert refused.status_code == 409
        assert refused.json()["detail"] == "receipt_in_use"
        assert client.get("/me/plan", headers=bearer(secondo)).json()["plan"] == "base"
        assert (
            client.post("/me/plan/receipt", headers=bearer(primo), json=RECEIPT).status_code == 200
        )

    def test_scaduto_vale_base(self) -> None:
        plan = plans.AccountPlan(plan=plans.Plan.PRO, expires_at=NOW, verified_at=NOW)
        assert plan.effective(NOW) is plans.Plan.BASE
        assert plan.effective(NOW - timedelta(seconds=1)) is plans.Plan.PRO

    def test_cancellare_l_account_toglie_il_piano(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        me = sign_in(client, google, "ragno@example.org")
        make_pro(store, me["user_id"])
        store.forget_user(me["user_id"], now=NOW)
        with store._read() as db:
            assert db.execute("SELECT COUNT(*) FROM account_plans").fetchone()[0] == 0


def enter(client: TestClient, session: dict[str, str]) -> None:
    response = client.put("/community/profile", headers=bearer(session), json=PROFILE)
    assert response.status_code == 204, response.text


def other(client: TestClient, google: FakeGoogle, name: str) -> str:
    session = sign_in(client, google, f"{name}@example.org")
    response = client.put(
        "/community/profile",
        headers=bearer(session),
        json={**PROFILE, "contact_value": f"@{name}"},
    )
    assert response.status_code == 204, response.text
    return str(session["user_tag"])


def likes(client: TestClient, me: dict[str, str], tag: str, times: int) -> list[int]:
    return [
        client.put(f"/community/likes/{tag}", headers=bearer(me)).status_code for _ in range(times)
    ]


class TestIRifiuti:
    def test_base_coi_limiti_accesi_oltre_il_quinto_pro_required(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        enforce(store, True)
        me = sign_in(client, google, "ragno@example.org")
        enter(client, me)
        camoscio = other(client, google, "camoscio")
        codes = likes(client, me, camoscio, plans.BASE_INTERESTS_PER_DAY)
        assert codes == [200] * plans.BASE_INTERESTS_PER_DAY
        refused = client.put(f"/community/likes/{camoscio}", headers=bearer(me))
        assert refused.status_code == 403
        assert refused.json()["detail"] == "pro_plan_required"
        # Uguale anche per un tag che non c'e' (D80).
        ghost = client.put("/community/likes/nessuno", headers=bearer(me))
        assert ghost.json()["detail"] == "pro_plan_required"

    def test_pro_o_limiti_spenti_passano(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        me = sign_in(client, google, "ragno@example.org")
        enter(client, me)
        camoscio = other(client, google, "camoscio")
        # Spenti (il seme): nessun tetto di piano.
        assert likes(client, me, camoscio, 6) == [200] * 6
        enforce(store, True)
        make_pro(store, me["user_id"])
        assert likes(client, me, camoscio, 1) == [200]

    def test_affollamento_e_web_rifiutati_al_base(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        me = sign_in(client, google, "ragno@example.org")
        params = {"route": "Sigaro Dones", "wall": "Grignetta", "day": NOW.isoformat()}
        first, last = NOW.isoformat(), (NOW + timedelta(days=30)).isoformat()
        reads = [
            ("/crowding/count", params),
            ("/crowding/month", {"route": "Sigaro Dones", "first": first, "last": last}),
            ("/crowding/wall", {"wall": "Grignetta", "day": NOW.isoformat()}),
        ]
        for path, query in reads:
            assert client.get(path, headers=bearer(me), params=query).status_code == 200, path

        enforce(store, True)
        for path, query in reads:
            refused = client.get(path, headers=bearer(me), params=query)
            assert refused.status_code == 403, path
            assert refused.json()["detail"] == "pro_plan_required"
        web = client.put(
            "/me/web-session", headers=bearer(me), json=posted(pairing_id=open_pairing(client))
        )
        assert web.status_code == 403
        assert web.json()["detail"] == "pro_plan_required"

        make_pro(store, me["user_id"])
        for path, query in reads:
            assert client.get(path, headers=bearer(me), params=query).status_code == 200, path
        web = client.put(
            "/me/web-session", headers=bearer(me), json=posted(pairing_id=open_pairing(client))
        )
        assert web.status_code == 200


class TestRifugioAffollamento:
    def test_il_rifugio_vede_l_affollamento_anche_base(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        """D877: il Base non tocca il rifugio, la persona resta rifiutata."""
        refuge_email = "rifugio@example.org"
        store.verify_refuge(tag="rifbase", email=refuge_email, verified_by=None, now=NOW)
        refuge = sign_in(client, google, refuge_email)
        person = sign_in(client, google, "ragno@example.org")
        enforce(store, True)
        query = {"wall": "Grignetta", "day": NOW.isoformat()}
        seen = client.get("/crowding/wall", headers=bearer(refuge), params=query)
        assert seen.status_code == 200, seen.text
        refused = client.get("/crowding/wall", headers=bearer(person), params=query)
        assert refused.status_code == 403
        assert refused.json()["detail"] == "pro_plan_required"

    def test_rifugio_e_azienda_tengono_il_web_anche_base(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        """D881: la sessione web non chiede il Pro a rifugio e azienda; alla persona si."""
        store.verify_refuge(tag="rifweb", email="rifugio@example.org", verified_by=None, now=NOW)
        store.verify_company(
            tag="azweb", email="azienda@example.org", name="Az", verified_by=None, now=NOW
        )
        refuge = sign_in(client, google, "rifugio@example.org")
        company = sign_in(client, google, "azienda@example.org")
        person = sign_in(client, google, "ragno@example.org")
        enforce(store, True)
        for who in (refuge, company):
            web = client.put(
                "/me/web-session", headers=bearer(who), json=posted(pairing_id=open_pairing(client))
            )
            assert web.status_code == 200, web.text
        refused = client.put(
            "/me/web-session", headers=bearer(person), json=posted(pairing_id=open_pairing(client))
        )
        assert refused.status_code == 403
        assert refused.json()["detail"] == "pro_plan_required"

    def test_l_azienda_senza_ruolo_utente_resta_fuori(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        """Aprire le letture a ogni ruolo non apre la porta all'azienda (S1)."""
        email = "azienda@example.org"
        store.verify_company(tag="azprova", email=email, name="Az", verified_by=None, now=NOW)
        company = sign_in(client, google, email)
        query = {"wall": "Grignetta", "day": NOW.isoformat()}
        refused = client.get("/crowding/wall", headers=bearer(company), params=query)
        assert refused.status_code == 403
        assert refused.json()["detail"] == "role_not_enabled"
