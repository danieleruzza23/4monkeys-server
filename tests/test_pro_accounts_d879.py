"""D879: la console elenca gli account Pro e in Prova validi, col totale."""

from __future__ import annotations

from datetime import timedelta

from fastapi.testclient import TestClient
from test_admin_app import (
    _ricorda_deposito,
    admin,
    bearer,
    client,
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


def _account(store: Store, tag: str, now, plan=None, expires=None) -> None:
    store.create_user(user_id=f"id-{tag}", email=f"{tag}@esempio.it", user_tag=tag, now=now)
    if plan is not None:
        store.save_account_plan(
            f"id-{tag}", plan=plan, expires_at=expires, store=plans.Store.GOOGLE, now=now
        )


class TestAccountPro:
    def test_l_admin_vede_solo_i_validi_col_totale(
        self, client: TestClient, store: Store, passkeys, admin, orologio
    ) -> None:
        now = orologio()
        _account(store, "base", now)
        _account(store, "pro", now, plans.Plan.PRO, now + timedelta(days=200))
        _account(store, "prova", now, plans.Plan.TRIAL, now + timedelta(days=30))
        _account(store, "scaduto", now, plans.Plan.PRO, now - timedelta(days=1))
        _account(store, "basesalvato", now, plans.Plan.BASE, None)
        token = entra(client, store, passkeys, admin, orologio)

        risposta = client.get("/pro-accounts", headers=bearer(token))

        assert risposta.status_code == 200
        corpo = risposta.json()
        assert corpo["total"] == 2
        # Prima chi scade prima.
        assert [(a["user_tag"], a["plan"]) for a in corpo["accounts"]] == [
            ("prova", "trial"),
            ("pro", "pro"),
        ]
        assert corpo["accounts"][1]["email"] == "pro@esempio.it"
        assert corpo["accounts"][1]["store"] == "google"
        # Email in chiaro: la lettura resta nel registro (D879d).
        letture = [(r.power.value, r.allowed) for r in store.audit_entries(since_seq=0, limit=500)]
        assert ("users_read", True) in letture

    def test_nessuno_e_un_elenco_vuoto(
        self, client: TestClient, store: Store, passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)

        corpo = client.get("/pro-accounts", headers=bearer(token)).json()

        assert corpo == {"total": 0, "accounts": []}

    def test_il_moderator_no(
        self, client: TestClient, store: Store, passkeys, moderatore, orologio
    ) -> None:
        token = entra(client, store, passkeys, moderatore, orologio)

        assert client.get("/pro-accounts", headers=bearer(token)).status_code == 403
        rifiuti = [(r.power.value, r.allowed) for r in store.audit_entries(since_seq=0, limit=500)]
        assert ("users_read", False) in rifiuti
