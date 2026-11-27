"""D884: dalla scheda di una persona l'Admin la rende Pro o la rimette Base."""

from __future__ import annotations

from datetime import timedelta

from fastapi.testclient import TestClient
from test_admin_app import (
    _ricorda_deposito,
    admin,
    client,
    con_chiave,
    entra,
    moderatore,
    orologio,
    passkeys,
    settings,
    store,
)

from four_monkeys_api import plans
from four_monkeys_api.store import Store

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

PIANO = "/people/id-ada/plan"


def _ada(store: Store, now) -> None:
    store.create_user(user_id="id-ada", email="ada@esempio.it", user_tag="ada", now=now)


class TestRendiPro:
    def test_fino_a_una_data_e_poi_base(
        self, client: TestClient, store: Store, passkeys, admin, orologio
    ) -> None:
        now = orologio()
        _ada(store, now)
        token = entra(client, store, passkeys, admin, orologio)
        fine = now + timedelta(days=90)

        risposta = client.put(
            PIANO,
            json={"expires_at": fine.isoformat(), "reason": "guida della zona"},
            headers=con_chiave(token, admin, now),
        )

        assert risposta.status_code == 200, risposta.text
        piano = risposta.json()["plan"]
        assert (piano["plan"], piano["source"]) == ("pro", "console")
        assert store.account_plan("id-ada").effective(now) is plans.Plan.PRO
        poteri = [(r.power.value, r.allowed) for r in store.audit_entries(since_seq=0, limit=500)]
        assert ("plan_grant", True) in poteri

        tolto = client.request(
            "DELETE", PIANO, json={"reason": "fine prova"}, headers=con_chiave(token, admin, now)
        )

        assert tolto.status_code == 200
        assert tolto.json()["plan"] is None
        assert store.account_plan("id-ada").effective(now) is plans.Plan.BASE

    def test_permanente_vale_anche_fra_cent_anni(
        self, client: TestClient, store: Store, passkeys, admin, orologio
    ) -> None:
        now = orologio()
        _ada(store, now)
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.put(
            PIANO,
            json={"expires_at": None, "reason": "socio"},
            headers=con_chiave(token, admin, now),
        )

        assert risposta.status_code == 200
        dopo = now + timedelta(days=365 * 100)
        assert store.account_plan("id-ada").effective(dopo) is plans.Plan.PRO

    def test_senza_motivo_no(
        self, client: TestClient, store: Store, passkeys, admin, orologio
    ) -> None:
        now = orologio()
        _ada(store, now)
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.put(
            PIANO, json={"expires_at": None, "reason": " "}, headers=con_chiave(token, admin, now)
        )

        assert risposta.status_code == 403
        assert store.account_plan("id-ada").effective(now) is plans.Plan.BASE

    def test_scadenza_passata_no(
        self, client: TestClient, store: Store, passkeys, admin, orologio
    ) -> None:
        now = orologio()
        _ada(store, now)
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.put(
            PIANO,
            json={"expires_at": (now - timedelta(days=1)).isoformat(), "reason": "x"},
            headers=con_chiave(token, admin, now),
        )

        assert risposta.status_code == 422
        assert risposta.json()["detail"] == "expiry_not_future"

    def test_il_moderator_no(
        self, client: TestClient, store: Store, passkeys, moderatore, orologio
    ) -> None:
        now = orologio()
        _ada(store, now)
        token = entra(client, store, passkeys, moderatore, orologio)

        risposta = client.put(
            PIANO,
            json={"expires_at": None, "reason": "x"},
            headers=con_chiave(token, moderatore, now),
        )

        assert risposta.status_code == 403
        rifiuti = [(r.power.value, r.allowed) for r in store.audit_entries(since_seq=0, limit=500)]
        assert ("plan_grant", False) in rifiuti


class TestProPagato:
    def _pagato(self, store: Store, now) -> None:
        _ada(store, now)
        store.save_account_plan(
            "id-ada",
            plan=plans.Plan.PRO,
            expires_at=now + timedelta(days=200),
            store=plans.Store.GOOGLE,
            now=now,
        )

    def test_non_si_sovrascrive(
        self, client: TestClient, store: Store, passkeys, admin, orologio
    ) -> None:
        now = orologio()
        self._pagato(store, now)
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.put(
            PIANO, json={"expires_at": None, "reason": "x"}, headers=con_chiave(token, admin, now)
        )

        assert risposta.status_code == 409
        assert risposta.json()["detail"] == "plan_paid"
        assert store.plan_source("id-ada") == "google"

    def test_non_si_rimette_base(
        self, client: TestClient, store: Store, passkeys, admin, orologio
    ) -> None:
        now = orologio()
        self._pagato(store, now)
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.request(
            "DELETE", PIANO, json={"reason": "x"}, headers=con_chiave(token, admin, now)
        )

        assert risposta.status_code == 409
        assert risposta.json()["detail"] == "not_console_plan"
        assert store.account_plan("id-ada").effective(now) is plans.Plan.PRO

    def test_la_scheda_dice_da_dove_viene(
        self, client: TestClient, store: Store, passkeys, admin, orologio
    ) -> None:
        now = orologio()
        self._pagato(store, now)
        token = entra(client, store, passkeys, admin, orologio)

        corpo = client.get("/people/id-ada", headers=con_chiave(token, admin, now)).json()

        assert corpo["plan"]["source"] == "google"
