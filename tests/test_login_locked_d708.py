"""D708: un indirizzo chiuso per sempre risponde un 429 suo, `login_locked`."""

from __future__ import annotations

from fastapi.testclient import TestClient
from test_community_api import NOW, client, google, store
from test_login_lockout_d702 import permanente, sbaglia

from four_monkeys_api.auth import Auth
from four_monkeys_api.store import Store

__all__ = ["client", "google", "store"]

EMAIL = "chiuso@example.com"


def test_chiuso_per_sempre_dice_login_locked(client: TestClient, store: Store) -> None:
    permanente(store, EMAIL)

    chiesto = client.post("/auth/magic-link", json={"email": EMAIL})
    usato = client.post("/auth/magic-link/redeem", json={"email": EMAIL, "code": "123456"})

    assert chiesto.status_code == 429
    assert chiesto.json()["detail"] == "login_locked"
    assert usato.status_code == 429
    assert usato.json()["detail"] == "login_locked"


def test_una_chiusura_a_tempo_resta_il_429_di_prima(client: TestClient, store: Store) -> None:
    sbaglia(Auth(store, google_client_id=None), NOW, EMAIL)

    chiesto = client.post("/auth/magic-link", json={"email": EMAIL})

    assert chiesto.status_code == 429
    assert chiesto.json()["detail"] != "login_locked"
