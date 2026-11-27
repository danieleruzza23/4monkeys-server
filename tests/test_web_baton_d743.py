"""Il testimone della sessione web (ADR 0006, D743).

Quel che si prova non e' che le rotte rispondono: e' che **lo scrittore resti
uno solo** e che chi conosce soltanto l'id del QR non possa ne' chiedere ne'
restituire. Il server tiene domanda, risposta e modifiche cifrate, e non decide
mai da solo chi scrive.
"""

from __future__ import annotations

from base64 import b64encode
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from test_web_session import NOW, FakeGoogle, bearer, client, google, open_web, sign_in, store

from four_monkeys_api.store import WEB_SNAPSHOT_TTL, Store

# Le fixture: pytest le trova per nome nel modulo che le importa.
__all__ = ["client", "google", "store"]

EDITS = b"\x10modifiche-cifrate\xee"


def sealed(blob: bytes = EDITS) -> dict[str, str]:
    return {
        "blob": b64encode(blob).decode(),
        "nonce": b64encode(b"dodici-byte!").decode(),
        "mac": b64encode(b"sedici-byte-esatti!!").decode(),
    }


def browser(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def opened(client: TestClient, google: FakeGoogle) -> tuple[dict[str, str], str]:
    """Sessione aperta e busta ritirata: torna il telefono e il gettone del browser."""
    phone = sign_in(client, google, "ragno@example.org")
    pairing_id = open_web(client, phone)
    claimed = client.get(f"/web-session/{pairing_id}")
    assert claimed.status_code == 200
    return phone, str(claimed.json()["session_token"])


class TestIlGettoneNasceAlRitiro:
    def test_il_ritiro_porta_un_gettone_e_il_server_ne_tiene_l_impronta(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        _, token = opened(client, google)
        assert len(token) >= 40
        with store._read() as db:
            kept = db.execute("SELECT browser_token FROM web_snapshots").fetchone()[0]
        assert kept != token
        assert len(kept) == 64

    def test_senza_gettone_o_con_l_id_del_qr_non_si_chiede(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        phone = sign_in(client, google, "ragno@example.org")
        pairing_id = open_web(client, phone)
        client.get(f"/web-session/{pairing_id}")
        assert client.post("/web-baton").status_code == 401
        assert client.post("/web-baton", headers=browser(pairing_id)).status_code == 404
        assert client.get("/web-baton", headers=browser("inventato")).status_code == 404

    def test_il_gettone_di_account_non_e_quello_del_browser(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        phone, _ = opened(client, google)
        assert client.post("/web-baton", headers=bearer(phone)).status_code == 404


class TestIlTestimoneSiCedeNonSiPrende:
    def test_il_giro_intero(self, client: TestClient, google: FakeGoogle) -> None:
        phone, token = opened(client, google)
        # Prima di chiedere il telefono scrive, e nessuna modifica aspetta.
        assert client.get("/me/web-baton", headers=bearer(phone)).json() == {
            "state": "device",
            "edits": None,
        }
        assert client.post("/web-baton", headers=browser(token)).json() == {"state": "pending"}
        # **Chiedere due volte non posa due domande.**
        assert client.post("/web-baton", headers=browser(token)).json() == {"state": "pending"}
        assert client.get("/me/web-baton", headers=bearer(phone)).json()["state"] == "asked"

        granted = client.put("/me/web-baton", json={"grant": True}, headers=bearer(phone))
        assert granted.json()["state"] == "browser"
        assert client.get("/web-baton", headers=browser(token)).json() == {"state": "granted"}

        assert (
            client.request(
                "DELETE", "/web-baton", json=sealed(), headers=browser(token)
            ).status_code
            == 204
        )
        back = client.get("/me/web-baton", headers=bearer(phone)).json()
        assert back["state"] == "returned"
        assert back["edits"]["blob"] == b64encode(EDITS).decode()
        # **Il browser sa che aspettano il telefono** (D809): non piu' `refused`.
        assert client.get("/web-baton", headers=browser(token)).json() == {"state": "returned"}
        assert client.post("/web-baton", headers=browser(token)).json() == {"state": "returned"}

        # Il telefono le ha lette: riprende, e il server le butta.
        assert (
            client.delete("/me/web-baton?seen=returned", headers=bearer(phone)).status_code == 204
        )
        assert client.get("/me/web-baton", headers=bearer(phone)).json() == {
            "state": "device",
            "edits": None,
        }
        # Ritirate: il browser lo vede.
        assert client.get("/web-baton", headers=browser(token)).json() == {"state": "refused"}

    def test_riprendere_su_quel_che_si_e_letto_non_butta_modifiche_appena_tornate(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        # **Codex c13-M6**: «Riprendi» legge `browser`, intanto il browser
        # restituisce; il `DELETE` buttava le modifiche mai lette.
        phone, token = opened(client, google)
        client.post("/web-baton", headers=browser(token))
        client.put("/me/web-baton", json={"grant": True}, headers=bearer(phone))
        client.request("DELETE", "/web-baton", json=sealed(), headers=browser(token))

        late = client.delete("/me/web-baton?seen=browser", headers=bearer(phone))
        assert late.status_code == 409
        assert late.json()["detail"] == "baton_returned"
        back = client.get("/me/web-baton", headers=bearer(phone)).json()
        assert back["state"] == "returned"
        assert back["edits"]["blob"] == b64encode(EDITS).decode()

        # Chi ha letto `returned` riprende; chi non dice cosa ha letto anche
        # (un'app di prima).
        assert (
            client.delete("/me/web-baton?seen=returned", headers=bearer(phone)).status_code == 204
        )
        assert client.delete("/me/web-baton", headers=bearer(phone)).status_code == 204

    @pytest.mark.parametrize(
        ("query", "browser_sees", "phone_sees"),
        [
            ("?seen=returned", "refused", "device"),
            ("?seen=returned&applied=false", "lost", "device"),
            ("", "unsure", "device"),
        ],
    )
    def test_il_browser_sa_se_le_modifiche_sono_arrivate_o_perse(
        self,
        client: TestClient,
        google: FakeGoogle,
        query: str,
        browser_sees: str,
        phone_sees: str,
    ) -> None:
        # **Codex c14-M6, D812**: ripreso senza averle applicate (chiave persa,
        # sigillo rotto) il browser legge `lost` e tiene la pila; da un'app
        # che non dice cosa ha letto, `unsure`. Prima diceva sempre «ritirate».
        phone, token = opened(client, google)
        client.post("/web-baton", headers=browser(token))
        client.put("/me/web-baton", json={"grant": True}, headers=bearer(phone))
        client.request("DELETE", "/web-baton", json=sealed(), headers=browser(token))
        assert client.delete(f"/me/web-baton{query}", headers=bearer(phone)).status_code == 204
        assert client.get("/web-baton", headers=browser(token)).json() == {"state": browser_sees}
        # Il telefono vede il testimone suo, come sempre: un'app di prima non
        # conosce gli stati nuovi.
        assert client.get("/me/web-baton", headers=bearer(phone)).json()["state"] == phone_sees
        # Da li' si richiede di scrivere, e la pila tenuta si restituisce.
        assert client.post("/web-baton", headers=browser(token)).json() == {"state": "pending"}

    def test_un_si_senza_domanda_non_cede(self, client: TestClient, google: FakeGoogle) -> None:
        phone, token = opened(client, google)
        answer = client.put("/me/web-baton", json={"grant": True}, headers=bearer(phone))
        assert answer.json()["state"] == "device"
        assert client.get("/web-baton", headers=browser(token)).json() == {"state": "refused"}

    def test_un_no_si_legge_e_si_puo_richiedere(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        phone, token = opened(client, google)
        client.post("/web-baton", headers=browser(token))
        client.put("/me/web-baton", json={"grant": False}, headers=bearer(phone))
        assert client.get("/web-baton", headers=browser(token)).json() == {"state": "refused"}
        assert client.post("/web-baton", headers=browser(token)).json() == {"state": "pending"}

    def test_chi_non_ha_il_testimone_non_restituisce_e_tiene_la_pila(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        phone, token = opened(client, google)
        client.post("/web-baton", headers=browser(token))
        client.put("/me/web-baton", json={"grant": True}, headers=bearer(phone))
        # Il telefono se lo riprende (ADR 0006 §4): il browser non consegna piu'.
        client.delete("/me/web-baton", headers=bearer(phone))
        given = client.request("DELETE", "/web-baton", json=sealed(), headers=browser(token))
        assert given.status_code == 409
        assert client.get("/me/web-baton", headers=bearer(phone)).json()["edits"] is None

    def test_un_altro_account_non_vede_ne_tocca_il_testimone(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        _, token = opened(client, google)
        client.post("/web-baton", headers=browser(token))
        other = sign_in(client, google, "camoscio@example.org")
        assert client.get("/me/web-baton", headers=bearer(other)).status_code == 404
        assert (
            client.put("/me/web-baton", json={"grant": True}, headers=bearer(other)).status_code
            == 404
        )
        assert client.get("/web-baton", headers=browser(token)).json() == {"state": "pending"}

    def test_quel_che_non_e_base64_si_rifiuta(self, client: TestClient, google: FakeGoogle) -> None:
        phone, token = opened(client, google)
        client.post("/web-baton", headers=browser(token))
        client.put("/me/web-baton", json={"grant": True}, headers=bearer(phone))
        bad = {**sealed(), "blob": "non base64!!"}
        assert (
            client.request("DELETE", "/web-baton", json=bad, headers=browser(token)).status_code
            == 422
        )


class TestUnaSessioneNuovaRiparteDalTelefono:
    def test_una_busta_nuova_azzera_testimone_e_modifiche(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        phone, token = opened(client, google)
        client.post("/web-baton", headers=browser(token))
        client.put("/me/web-baton", json={"grant": True}, headers=bearer(phone))
        client.request("DELETE", "/web-baton", json=sealed(), headers=browser(token))

        open_web(client, phone)
        assert client.get("/me/web-baton", headers=bearer(phone)).json() == {
            "state": "device",
            "edits": None,
        }
        # Il gettone di prima non vale sulla sessione nuova.
        assert client.get("/web-baton", headers=browser(token)).status_code == 404

    def test_dopo_la_scadenza_il_testimone_non_esiste(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        _, token = opened(client, google)
        later = NOW + WEB_SNAPSHOT_TTL + timedelta(seconds=1)
        assert store.browser_baton(browser_token="x", now=later) is None
        assert store.ask_baton(browser_token="x", now=later) is None
        del token


@pytest.mark.parametrize("query", ["?seen=device", ""])
def test_busta_appena_aperta_si_riprende_senza_niente_restituito(
    client: TestClient, google: FakeGoogle, query: str
) -> None:
    """Codex c15-L1: su una busta appena aperta `baton` e' NULL, e `NULL <> 'returned'`
    non e' vero: con `seen=device` usciva un 409 `baton_returned`, senza `seen`
    il browser leggeva «non si sa». Niente era stato restituito: ripreso, come da `device`."""
    phone, token = opened(client, google)

    response = client.delete(f"/me/web-baton{query}", headers=bearer(phone))

    assert response.status_code == 204
    assert client.get("/web-baton", headers=browser(token)).json()["state"] == "refused"
