"""La Vetrina che scende sul telefono (D441, attua D412)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from four_monkeys_api.app import create_app
from four_monkeys_api.config import Settings
from four_monkeys_api.store import Store

NOW = datetime(2026, 9, 6, 9, 0, tzinfo=UTC)


@pytest.fixture
def store() -> Store:
    return Store()


@pytest.fixture
def client(store: Store) -> TestClient:
    settings = Settings(
        database_path=":memory:",
        google_client_id=None,
        dev_mode=False,
    )
    return TestClient(create_app(store=store, settings=settings))


def _pubblica(store: Store, *, enabled: bool = True) -> None:
    store.publish_showcase_category(
        {
            "id": "alpinismo",
            "kind": "courses",
            "label": "Alpinismo",
            "logo": "logo-alpinismo",
            "enabled": enabled,
            "position": 0,
        },
        by="op-1",
        now=NOW,
    )
    store.publish_showcase_item(
        {
            "id": "corso-1",
            "kind": "courses",
            "category_id": "alpinismo",
            "title": "Corso base",
            "link": "https://example.org/corso",
            "price": 25000,
            "places": ["Grignetta", "Antimedale"],
            "enabled": enabled,
            "position": 0,
        },
        by="op-1",
        now=NOW,
    )


class TestQuelCheIlTelefonoRiceve:
    def test_si_chiede_senza_gettone(self, client: TestClient, store: Store) -> None:
        """**Il vincolo di D441a**: chiedere la Vetrina non dice chi la guarda.

        Nessun `Authorization`, e la risposta e' la stessa per chiunque — quel
        che una vetrina espone e' pubblico e riferito a nessuno.
        """
        _pubblica(store)
        risposta = client.get("/showcase")

        assert risposta.status_code == 200, risposta.text
        letto = risposta.json()
        assert [c["id"] for c in letto["categories"]] == ["alpinismo"]
        assert letto["items"][0]["price"] == 25000
        assert letto["items"][0]["places"] == ["Grignetta", "Antimedale"]

    def test_quel_che_e_spento_non_esce(self, client: TestClient, store: Store) -> None:
        """**Esce solo cio' che e' acceso** (D441b).

        Il device si aggiorna per differenza: mandare anche le righe spente
        vorrebbe dire farle disegnare a chi le riceve.
        """
        _pubblica(store, enabled=False)
        letto = client.get("/showcase").json()

        assert letto["categories"] == []
        assert letto["items"] == []

    def test_una_vetrina_vuota_non_e_un_errore(self, client: TestClient) -> None:
        """Chi non ha mai pubblicato niente riceve due elenchi vuoti, non un 404."""
        letto = client.get("/showcase").json()
        assert letto == {"categories": [], "items": [], "off": []}

    def test_nessun_campo_nomina_chi_guarda(self, client: TestClient, store: Store) -> None:
        """**Il vincolo di D412**: nessuna riga lega un contenuto a chi guarda.

        Si legge la **risposta**, perche' e' quel che esce dal server: un campo
        aggiunto domani comparirebbe qui prima che altrove.
        """
        _pubblica(store)
        letto = client.get("/showcase").json()

        campi = set(letto["items"][0]) | set(letto["categories"][0])
        for vietato in ("userId", "user_id", "views", "seenBy", "viewedBy", "openedBy"):
            assert vietato not in campi, (
                f"la risposta nomina «{vietato}»: nessuna riga lega un contenuto "
                "a chi l'ha guardato (D412)"
            )


def test_off_lists_only_the_screens_switched_off(client: TestClient, store: Store) -> None:
    """D586: vuoto = tutte accese; spenta = nell'elenco; riaccesa = fuori."""
    assert client.get("/showcase").json()["off"] == []

    store.set_screen_switch("news", enabled=False, reason="x", by="op", now=NOW)
    store.set_screen_switch("tips", enabled=False, reason="x", by="op", now=NOW)
    assert client.get("/showcase").json()["off"] == ["news", "tips"]

    store.set_screen_switch("news", enabled=True, reason="x", by="op", now=NOW)
    assert client.get("/showcase").json()["off"] == ["tips"]
