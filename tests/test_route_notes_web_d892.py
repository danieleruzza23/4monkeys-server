"""D892: il web legge le annotazioni delle vie col gettone del ritiro, e basta."""

from __future__ import annotations

from fastapi.testclient import TestClient
from test_web_baton_d743 import browser, opened
from test_web_session import FakeGoogle, bearer, client, google, store

__all__ = ["client", "google", "store"]

VIA = {"route": "Cresta Segantini", "wall": "Grignetta"}


class TestIlWebLegge:
    def test_legge_col_gettone_del_browser(self, client: TestClient, google: FakeGoogle) -> None:
        phone, token = opened(client, google)
        sent = client.post(
            "/route-notes",
            headers=bearer(phone),
            json={**VIA, "day": "2020-01-10", "body": "- chiodo mancante al 3"},
        )
        assert sent.status_code == 201, sent.text

        read = client.get("/route-notes", headers=browser(token), params=VIA)
        assert read.status_code == 200, read.text
        assert [note["body"] for note in read.json()] == ["- chiodo mancante al 3"]

    def test_scrivere_e_segnalare_restano_al_telefono(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        phone, token = opened(client, google)
        note = client.post(
            "/route-notes",
            headers=bearer(phone),
            json={**VIA, "day": "2020-01-10", "body": "sosta nuova"},
        ).json()

        written = client.post(
            "/route-notes",
            headers=browser(token),
            json={**VIA, "day": "2020-01-10", "body": "dal browser"},
        )
        assert written.status_code == 401
        reported = client.post(f"/route-notes/{note['id']}/reports", headers=browser(token))
        assert reported.status_code == 401

    def test_un_gettone_inventato_non_legge(self, client: TestClient) -> None:
        assert (
            client.get("/route-notes", headers=browser("inventato"), params=VIA).status_code == 401
        )
