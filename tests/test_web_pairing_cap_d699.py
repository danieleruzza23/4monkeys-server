"""D699 (Codex ciclo 10, L3-9): `POST /web-pairing` ha un tetto globale."""

from __future__ import annotations

from datetime import timedelta

from fastapi.testclient import TestClient
from test_web_session import BROWSER_MAC, BROWSER_PUB, NOW, client, google, store

from four_monkeys_api.store import WEB_PAIRING_TTL, WEB_PAIRINGS_OPEN_MAX, PairingsFull, Store

__all__ = ["client", "google", "store"]


def _fill(store: Store, count: int, *, expires_in: timedelta = WEB_PAIRING_TTL) -> None:
    with store._write() as db:
        db.executemany(
            "INSERT INTO web_pairings (pairing_id, browser_pub, browser_mac, created_at, "
            "expires_at) VALUES (?, ?, ?, ?, ?)",
            [
                (f"p{i}", BROWSER_PUB, BROWSER_MAC, NOW.isoformat(), (NOW + expires_in).isoformat())
                for i in range(count)
            ],
        )


def _open(client: TestClient):
    return client.post(
        "/web-pairing", json={"browser_pub": BROWSER_PUB, "browser_mac": BROWSER_MAC}
    )


class TestIlTettoGlobale:
    def test_oltre_il_tetto_429_con_retry_after(self, client: TestClient, store: Store) -> None:
        _fill(store, WEB_PAIRINGS_OPEN_MAX)

        refused = _open(client)

        assert refused.status_code == 429
        assert int(refused.headers["Retry-After"]) > 0

    def test_sotto_il_tetto_si_apre(self, client: TestClient, store: Store) -> None:
        _fill(store, WEB_PAIRINGS_OPEN_MAX - 1)

        assert _open(client).status_code == 201

    def test_gli_scaduti_non_contano(self, client: TestClient, store: Store) -> None:
        _fill(store, WEB_PAIRINGS_OPEN_MAX, expires_in=timedelta(seconds=-1))

        assert _open(client).status_code == 201

    def test_lo_store_rifiuta_nella_transazione(self, store: Store) -> None:
        _fill(store, 2)

        try:
            store.open_web_pairing(
                pairing_id="x", browser_pub=BROWSER_PUB, browser_mac=BROWSER_MAC, now=NOW, cap=2
            )
        except PairingsFull:
            pass
        else:
            raise AssertionError("aperto oltre il tetto")
