"""Un'azienda pubblica anche da web (D865).

Il gettone del ritiro (D743) vale sulle rotte di `/company/showcase` come
quello d'account, **solo finche' la sessione vive** (la scadenza la prova
`test_refuge_web_d859`: la funzione e' la stessa) e per l'utente della
sessione; che sia un'azienda lo dice ancora il registro (S1). Il resto delle
rotte col gettone non lo accetta.
"""

from __future__ import annotations

from fastapi.testclient import TestClient
from test_company_showcase import bearer, client, images, store, voce
from test_web_session import open_pairing, posted

from four_monkeys_api.store import Store

__all__ = ["client", "images", "store"]


def browser_of(client: TestClient, phone: dict[str, str]) -> dict[str, str]:
    """Il telefono apre la sessione web, il browser ritira: torna l'intestazione del browser."""
    pairing_id = open_pairing(client)
    put = client.put("/me/web-session", json=posted(pairing_id=pairing_id), headers=phone)
    assert put.status_code == 200, put.text
    claimed = client.get(f"/web-session/{pairing_id}")
    assert claimed.status_code == 200, claimed.text
    return {"Authorization": f"Bearer {claimed.json()['session_token']}"}


class TestDalBrowserDellAzienda:
    def test_legge_pubblica_e_ritira(self, client: TestClient) -> None:
        web = browser_of(client, bearer(client, "alfa@example.com"))
        seen = client.get("/company/showcase", headers=web)
        assert seen.status_code == 200, seen.text
        assert seen.json()["tag"] == "alfa"

        assert client.put("/company/showcase/items/w1", json=voce(), headers=web).status_code == 204
        items = {i["id"]: i for i in client.get("/company/showcase", headers=web).json()["items"]}
        assert items["w1"]["enabled"] is True

        assert client.delete("/company/showcase/items/w1", headers=web).status_code == 204
        items = {i["id"]: i for i in client.get("/company/showcase", headers=web).json()["items"]}
        assert items["w1"]["enabled"] is False


class TestLaCapacitaEStretta:
    def test_il_browser_di_una_persona_non_e_un_azienda(self, client: TestClient) -> None:
        web = browser_of(client, bearer(client, "tizio@example.com"))
        response = client.put("/company/showcase/items/w1", json=voce(), headers=web)
        assert response.status_code == 403
        assert response.json()["detail"] == "not_a_company"

    def test_tolta_dal_registro_smette_anche_dal_web(
        self, client: TestClient, store: Store
    ) -> None:
        web = browser_of(client, bearer(client, "alfa@example.com"))
        store.unverify_company("alfa")
        assert client.get("/company/showcase", headers=web).status_code == 403

    def test_le_altre_rotte_non_accettano_il_gettone_del_browser(self, client: TestClient) -> None:
        web = browser_of(client, bearer(client, "alfa@example.com"))
        assert client.get("/me", headers=web).status_code == 401
        assert client.get("/announcements", headers=web).status_code == 401
