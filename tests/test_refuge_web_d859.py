"""Il rifugio risponde alle richieste anche da web (D415, D859).

La capacita' del browser e' **ristretta**: il gettone del ritiro (D743) vale
per leggere le richieste e rispondere, solo per il rifugio della sessione, e
solo finche' la sessione vive. Il resto delle rotte col gettone non lo accetta.
"""

from __future__ import annotations

from datetime import timedelta

from fastapi.testclient import TestClient
from test_enquiries import (
    NOW,
    FakeGoogle,
    Now,
    answer,
    ask,
    bearer,
    client,
    clock,
    gente,
    google,
    store,
)
from test_web_session import open_web

from four_monkeys_api.store import WEB_SNAPSHOT_TTL

# Le fixture: pytest le trova per nome nel modulo che le importa.
__all__ = ["client", "clock", "gente", "google", "store"]


def browser_of(client: TestClient, phone: dict[str, str]) -> dict[str, str]:
    """Il telefono apre la sessione web, il browser ritira: torna l'intestazione del browser."""
    pairing_id = open_web(client, phone)
    claimed = client.get(f"/web-session/{pairing_id}")
    assert claimed.status_code == 200, claimed.text
    return {"Authorization": f"Bearer {claimed.json()['session_token']}"}


class TestDalBrowserDelRifugio:
    def test_legge_le_richieste_e_risponde(
        self, client: TestClient, gente: dict[str, dict[str, str]]
    ) -> None:
        asked = ask(client, gente["asker"]).json()
        web = browser_of(client, gente["refuge"])

        seen = client.get("/refuge/enquiries", headers=web)
        assert seen.status_code == 200
        assert [e["asker_tag"] for e in seen.json()] == ["ragno"]

        put = client.put(
            f"/enquiries/{asked['enquiry_id']}",
            headers=web,
            json={"open": True, "beds": 5, "hours": "7-21", "note": None},
        )
        assert put.status_code == 200, put.text
        # **La risposta arriva a chi ha chiesto** (D199), come dal telefono.
        mine = client.get("/enquiries", headers=bearer(gente["asker"])).json()
        assert mine[0]["beds"] == 5

    def test_a_sessione_scaduta_il_gettone_non_vale_piu(
        self, client: TestClient, gente: dict[str, dict[str, str]], clock: Now
    ) -> None:
        web = browser_of(client, gente["refuge"])
        clock.at = NOW + WEB_SNAPSHOT_TTL + timedelta(minutes=1)
        assert client.get("/refuge/enquiries", headers=web).status_code == 401


class TestLaCapacitaEStretta:
    def test_il_browser_di_un_utente_non_legge_niente_e_non_risponde(
        self, client: TestClient, gente: dict[str, dict[str, str]]
    ) -> None:
        asked = ask(client, gente["asker"]).json()
        web = browser_of(client, gente["other"])
        assert client.get("/refuge/enquiries", headers=web).json() == []
        put = client.put(
            f"/enquiries/{asked['enquiry_id']}",
            headers=web,
            json={"open": True, "beds": 1, "hours": None, "note": None},
        )
        assert put.status_code == 404

    def test_il_gettone_del_browser_non_apre_le_altre_rotte(
        self, client: TestClient, gente: dict[str, dict[str, str]]
    ) -> None:
        web = browser_of(client, gente["refuge"])
        assert client.get("/me", headers=web).status_code == 401
        assert client.get("/notifications", headers=web).status_code == 401
        assert (
            client.post(
                "/crowding",
                headers=web,
                json={
                    "user_tags": ["ragno"],
                    "route": "x",
                    "wall": "y",
                    "day": NOW.isoformat(),
                    "on_target": True,
                },
            ).status_code
            == 401
        )

    def test_senza_gettone_o_con_uno_inventato_401(
        self, client: TestClient, gente: dict[str, dict[str, str]]
    ) -> None:
        assert client.get("/refuge/enquiries").status_code == 401
        assert (
            client.get(
                "/refuge/enquiries", headers={"Authorization": "Bearer inventato"}
            ).status_code
            == 401
        )

    def test_col_gettone_d_account_tutto_come_prima(
        self, client: TestClient, gente: dict[str, dict[str, str]]
    ) -> None:
        asked = ask(client, gente["asker"]).json()
        assert answer(client, gente["refuge"], asked["enquiry_id"]).status_code == 200


__all__ += ["FakeGoogle"]
