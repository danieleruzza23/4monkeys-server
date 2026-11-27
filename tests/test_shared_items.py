"""Condivisione temporanea di piani e Target tramite server (`/shares`)."""

from __future__ import annotations

from datetime import timedelta

from fastapi.testclient import TestClient
from test_account_deletion import rows_naming
from test_community_api import NOW, bearer, client, google, ragno, store

from four_monkeys_api.store import (
    SHARED_ITEM_MAX_BYTES,
    SHARED_ITEM_TTL,
    SHARED_ITEMS_MAX_ACTIVE,
    Store,
)
from four_monkeys_api.sweeper import Sweeper

__all__ = ["client", "google", "ragno", "store"]

PLAN_PAYLOAD = {
    "formato": "4monkeys-piano",
    "versione": 1,
    "id": "11111111-1111-4111-8111-111111111111",
    "disciplina": "climbing",
    "data": {"tipo": "exact", "giorno": "2026-08-10"},
    "obiettivo": {"testo": "Sigaro Dones"},
    "appoggio": {"tipo": "none"},
}

TARGETS_PAYLOAD = {
    "formato": "4monkeys-target",
    "versione": 1,
    "esportato": "2026-08-10T08:00:00Z",
    "categorie": [{"nome": "Alpha", "colore": 4280191205, "predefinita": True}],
    "punti": [
        {
            "categoria": "Alpha",
            "nome": "Attacco",
            "latitudine": 45.92,
            "longitudine": 9.39,
            "raggio_km": 0,
            "aggiornato": "2026-08-10T08:00:00Z",
        }
    ],
}

ROUTES_PAYLOAD = {
    "formato": "4monkeys-itinerari",
    "versione": 1,
    "esportato": "2026-08-10T08:00:00Z",
    "luoghi": [
        {
            "nome": "Grignetta",
            "pareti": [
                {
                    "nome": "Sigaro Dones",
                    "disciplina": "climbing",
                    "vie": [{"nome": "Via Normale"}],
                }
            ],
        }
    ],
}

EQUIPMENT_PAYLOAD = {
    "esportato": "2026-08-10T08:00:00Z",
    "oggetti": [
        {
            "tipo": "casco",
            "quantita": 1,
            "elenchi": ["climbing"],
        }
    ],
}


class TestCondivisioneTemporanea:
    def test_piano_caricato_e_letto_senza_autore(self, client: TestClient, ragno) -> None:
        res = client.post(
            "/shares",
            headers=bearer(ragno),
            json={"kind": "plan", "payload": PLAN_PAYLOAD},
        )
        assert res.status_code == 201, res.text
        created = res.json()
        assert len(created["code"]) >= 16
        assert "expires_at" in created

        read = client.get(f"/shares/{created['code']}")
        assert read.status_code == 200, read.text
        body = read.json()
        assert body["kind"] == "plan"
        assert body["payload"] == PLAN_PAYLOAD
        assert set(body) == {"kind", "payload", "expires_at"}

    def test_target_caricato_e_letto(self, client: TestClient, ragno) -> None:
        res = client.post(
            "/shares",
            headers=bearer(ragno),
            json={"kind": "targets", "payload": TARGETS_PAYLOAD},
        )
        assert res.status_code == 201, res.text
        code = res.json()["code"]

        read = client.get(f"/shares/{code}")
        assert read.status_code == 200, read.text
        assert read.json()["kind"] == "targets"
        assert read.json()["payload"] == TARGETS_PAYLOAD

    def test_itinerario_caricato_e_letto(self, client: TestClient, ragno) -> None:
        res = client.post(
            "/shares",
            headers=bearer(ragno),
            json={"kind": "routes", "payload": ROUTES_PAYLOAD},
        )
        assert res.status_code == 201, res.text
        code = res.json()["code"]

        read = client.get(f"/shares/{code}")
        assert read.status_code == 200, read.text
        assert read.json()["kind"] == "routes"
        assert read.json()["payload"] == ROUTES_PAYLOAD

    def test_equipaggiamento_caricato_e_letto(self, client: TestClient, ragno) -> None:
        res = client.post(
            "/shares",
            headers=bearer(ragno),
            json={"kind": "equipment", "payload": EQUIPMENT_PAYLOAD},
        )
        assert res.status_code == 201, res.text
        code = res.json()["code"]

        read = client.get(f"/shares/{code}")
        assert read.status_code == 200, read.text
        assert read.json()["kind"] == "equipment"
        assert read.json()["payload"] == EQUIPMENT_PAYLOAD

    def test_richiede_sessione_per_caricare(self, client: TestClient) -> None:
        res = client.post("/shares", json={"kind": "plan", "payload": PLAN_PAYLOAD})
        assert res.status_code == 401

    def test_formato_sbagliato_rifiutato(self, client: TestClient, ragno) -> None:
        res = client.post(
            "/shares",
            headers=bearer(ragno),
            json={"kind": "plan", "payload": TARGETS_PAYLOAD},
        )
        assert res.status_code == 422

    def test_corpo_oltre_tetto_rifiutato(self, client: TestClient, ragno) -> None:
        huge = {**TARGETS_PAYLOAD, "extra": "x" * (SHARED_ITEM_MAX_BYTES + 100)}
        res = client.post(
            "/shares",
            headers=bearer(ragno),
            json={"kind": "targets", "payload": huge},
        )
        assert res.status_code == 413

    def test_codice_inesistente_o_malformato_torna_404(self, client: TestClient) -> None:
        assert client.get("/shares/non-esiste-00000000").status_code == 404
        assert client.get("/shares/corto").status_code == 404

    def test_scadenza_in_lettura_e_pulizia(self, store: Store) -> None:
        code, _ = store.create_shared_item(
            author_id="u-1",
            kind="plan",
            payload_json='{"formato":"4monkeys-piano"}',
            now=NOW,
        )
        assert store.shared_item(code, now=NOW + SHARED_ITEM_TTL - timedelta(seconds=1)) is not None
        assert store.shared_item(code, now=NOW + SHARED_ITEM_TTL) is None

        swept = Sweeper(store).sweep(NOW + SHARED_ITEM_TTL)
        assert swept.shared_items == 1
        assert Sweeper(store).sweep(NOW + SHARED_ITEM_TTL).shared_items == 0

    def test_quota_attive_per_utente(self, client: TestClient, ragno) -> None:
        for _ in range(SHARED_ITEMS_MAX_ACTIVE):
            r = client.post(
                "/shares",
                headers=bearer(ragno),
                json={"kind": "plan", "payload": PLAN_PAYLOAD},
            )
            assert r.status_code == 201
        r = client.post(
            "/shares",
            headers=bearer(ragno),
            json={"kind": "plan", "payload": PLAN_PAYLOAD},
        )
        assert r.status_code == 429
        assert r.json()["detail"] == "share_quota_reached"

    def test_cancellazione_account_toglie_le_condivisioni(
        self, client: TestClient, store: Store, ragno
    ) -> None:
        me = client.get("/me", headers=bearer(ragno)).json()
        res = client.post(
            "/shares",
            headers=bearer(ragno),
            json={"kind": "plan", "payload": PLAN_PAYLOAD},
        )
        assert res.status_code == 201
        code = res.json()["code"]

        store.forget_user(me["user_id"], now=NOW)
        assert rows_naming(store, me["user_id"], me["user_tag"]) == {}
        assert client.get(f"/shares/{code}").status_code == 404

    def test_scadenza_personalizzata_e_rifiuto_fuori_limiti(
        self, client: TestClient, store: Store, ragno
    ) -> None:
        custom = NOW + timedelta(minutes=15)
        res = client.post(
            "/shares",
            headers=bearer(ragno),
            json={
                "kind": "equipment",
                "payload": EQUIPMENT_PAYLOAD,
                "expires_at": custom.isoformat(),
            },
        )
        assert res.status_code == 201, res.text
        created = res.json()
        assert created["expires_at"].startswith("2026-08-10T08:15:00") or custom.isoformat()[:16] in created["expires_at"]
        code = created["code"]

        assert store.shared_item(code, now=custom - timedelta(seconds=1)) is not None
        assert store.shared_item(code, now=custom) is None

        # Passato, naive o oltre 7 giorni -> 422 bad_share_expiry.
        for bad in (
            (NOW - timedelta(minutes=1)).isoformat(),
            NOW.isoformat(),
            (NOW + timedelta(minutes=10)).replace(tzinfo=None).isoformat(),
            (NOW + SHARED_ITEM_TTL + timedelta(minutes=1)).isoformat(),
        ):
            r = client.post(
                "/shares",
                headers=bearer(ragno),
                json={
                    "kind": "equipment",
                    "payload": EQUIPMENT_PAYLOAD,
                    "expires_at": bad,
                },
            )
            assert r.status_code == 422, f"atteso 422 per {bad}, avuto {r.status_code}"
            assert r.json()["detail"] == "bad_share_expiry"
