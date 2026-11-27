"""La Community dal web col gettone del ritiro, e il tetto dei like (D752).

Quel che si prova: il gettone del browser apre **quattro rotte e non una di
piu'** (mai i match, che si consegnano una volta sola: D693), vale per l'utente
della sessione e muore con lei; il tetto dei like si conta sul server, e ogni like lo consuma, anche rifatto (D811).
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from test_community_api import CHIODO_PUB, PROFILE, RAGNO_PUB, photo_keys
from test_cors import WEB, client_with
from test_web_baton_d743 import browser, opened
from test_web_session import NOW, FakeGoogle, bearer, client, google, sign_in, store

from four_monkeys_api.app import LIKES_PER_DAY
from four_monkeys_api.store import Store

__all__ = ["client", "google", "store"]


def enter(client: TestClient, headers: dict[str, str], **fields: object) -> None:
    response = client.put("/community/profile", headers=headers, json={**PROFILE, **fields})
    assert response.status_code == 204, response.text


def other(client: TestClient, google: FakeGoogle, name: str) -> str:
    """Un altro iscritto alla Community: torna il suo tag."""
    session = sign_in(client, google, f"{name}@example.org")
    enter(client, bearer(session), contact_value=f"@{name}")
    return str(session["user_tag"])


class TestIlGettoneDelRitiro:
    def test_sfoglia_mette_like_blocca_e_segnala(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        phone, token = opened(client, google)
        enter(client, bearer(phone))
        camoscio = other(client, google, "camoscio")
        stambecco = other(client, google, "stambecco")

        cards = client.get("/community/cards", headers=browser(token))
        assert cards.status_code == 200
        assert {card["user_tag"] for card in cards.json()} >= {camoscio, stambecco}

        like = client.put(f"/community/likes/{camoscio}", headers=browser(token))
        assert like.status_code == 200
        assert like.json() == {"matched": False}

        blocked = client.put(f"/community/blocks/{stambecco}", headers=browser(token))
        assert blocked.status_code == 204
        report = client.post(
            "/community/reports",
            headers=browser(token),
            json={"user_tag": camoscio, "what": "bio", "reason": "spam"},
        )
        assert report.status_code == 204, report.text

    def test_i_match_restano_al_telefono(self, client: TestClient, google: FakeGoogle) -> None:
        # **Si consegnano una volta sola** (D693): il browser li porterebbe via.
        phone, token = opened(client, google)
        enter(client, bearer(phone))
        for path in ("/community/matches", "/community/rematch-requests"):
            assert client.get(path, headers=browser(token)).status_code == 401, path
        camoscio = other(client, google, "camoscio")
        assert (
            client.delete(f"/community/likes/{camoscio}", headers=browser(token)).status_code == 401
        )
        assert client.delete("/community/profile", headers=browser(token)).status_code == 401

    def test_muore_con_la_sessione(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        phone, token = opened(client, google)
        enter(client, bearer(phone))
        assert client.get("/community/cards", headers=browser(token)).status_code == 200
        # La busta scade: il gettone non vale piu' (`expires_at > now`).
        with store._write() as db:
            db.execute("UPDATE web_snapshots SET expires_at = ?", (NOW.isoformat(),))
        assert client.get("/community/cards", headers=browser(token)).status_code == 401

    def test_col_ruolo_utente_spento_il_gettone_non_entra(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        # La Community e' solo Utente (spec ruoli), anche dal browser. Il
        # gettone nasce solo da Utente (`PUT /web-session` e' da Utente): ci
        # si arriva se l'Admin registra la mail come azienda a sessione aperta.
        phone, token = opened(client, google)
        enter(client, bearer(phone))
        store.verify_company(
            tag="alfa", email="ragno@example.org", name="Alfa", verified_by="op", now=NOW
        )
        refused = client.get("/community/cards", headers=browser(token))
        assert refused.status_code == 403
        assert refused.json()["detail"] == "role_not_enabled"

    def test_un_gettone_inventato_non_entra(self, client: TestClient) -> None:
        assert client.get("/community/cards", headers=browser("inventato")).status_code == 401


class TestIlTettoDeiLike:
    def test_oltre_il_tetto_429_e_rifare_conta(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        # **Ogni like conta, anche rifatto** (D811, Codex c14-M5): se rifarlo
        # fosse gratis, al tetto un 200 contro un 429 direbbe chi ti ha bloccato.
        me = sign_in(client, google, "ragno@example.org")
        enter(client, bearer(me))
        camoscio = other(client, google, "camoscio")
        assert client.put(f"/community/likes/{camoscio}", headers=bearer(me)).status_code == 200
        with store._write() as db:
            for _ in range(LIKES_PER_DAY - 1):
                db.execute(
                    "INSERT INTO community_like_log (user_id, liked_at) VALUES (?, ?)",
                    (me["user_id"], NOW.isoformat()),
                )
        refused = client.put(f"/community/likes/{camoscio}", headers=bearer(me))
        assert refused.status_code == 429
        assert refused.json()["detail"] == "like_quota_reached"

    @pytest.mark.parametrize("al_tetto", [False, True])
    def test_ogni_bersaglio_risponde_e_conta_uguale(
        self, client: TestClient, google: FakeGoogle, store: Store, al_tetto: bool
    ) -> None:
        # **Codex c14-M5**: iscritto, bloccante, tag inesistente e like rifatto
        # dopo un blocco danno lo stesso status **e** consumano uguale il tetto
        # (D46, D80). Prima: sotto il tetto solo l'iscritto scriveva nel
        # registro; al tetto rifare il like bloccato dava 429, quello vivo 200.
        me = sign_in(client, google, "ragno@example.org")
        enter(client, bearer(me))
        me_tag = str(me["user_tag"])
        vivo = other(client, google, "camoscio")
        bloccato_dopo = sign_in(client, google, "stambecco@example.org")
        enter(client, bearer(bloccato_dopo), contact_value="@stambecco")
        stambecco = str(bloccato_dopo["user_tag"])
        bloccante = sign_in(client, google, "gipeto@example.org")
        enter(client, bearer(bloccante), contact_value="@gipeto")
        gipeto = str(bloccante["user_tag"])
        assert client.put(f"/community/likes/{vivo}", headers=bearer(me)).status_code == 200
        assert client.put(f"/community/likes/{stambecco}", headers=bearer(me)).status_code == 200
        for session in (bloccato_dopo, bloccante):
            assert (
                client.put(f"/community/blocks/{me_tag}", headers=bearer(session)).status_code
                == 204
            )
        with store._write() as db:
            db.execute("DELETE FROM community_like_log")
            for _ in range(LIKES_PER_DAY if al_tetto else 0):
                db.execute(
                    "INSERT INTO community_like_log (user_id, liked_at) VALUES (?, ?)",
                    (me["user_id"], NOW.isoformat()),
                )

        def logged() -> int:
            with store._read() as db:
                return int(db.execute("SELECT COUNT(*) FROM community_like_log").fetchone()[0])

        seen: dict[str, tuple[int, int]] = {}
        for name, tag in (
            ("iscritto", other(client, google, "marmotta")),
            ("bloccante", gipeto),
            ("inesistente", "nessuno-cosi"),
            ("rifatto dopo il blocco", stambecco),
            ("rifatto", vivo),
        ):
            before = logged()
            status_code = client.put(f"/community/likes/{tag}", headers=bearer(me)).status_code
            seen[name] = (status_code, logged() - before)
        assert set(seen.values()) == {(429, 0) if al_tetto else (200, 1)}, seen

    def test_al_tetto_la_risposta_non_dice_chi_ti_ha_bloccato(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        # **Codex c13-M4**: 429 per chi c'e', 200 per chi ti ha bloccato o non
        # esiste rivelava il blocco (D46) e l'iscrizione (D80).
        me = sign_in(client, google, "ragno@example.org")
        enter(client, bearer(me))
        camoscio = other(client, google, "camoscio")
        stambecco_session = sign_in(client, google, "stambecco@example.org")
        enter(client, bearer(stambecco_session), contact_value="@stambecco")
        stambecco = str(stambecco_session["user_tag"])
        me_tag = str(me["user_tag"])
        assert (
            client.put(f"/community/blocks/{me_tag}", headers=bearer(stambecco_session)).status_code
            == 204
        )
        with store._write() as db:
            for _ in range(LIKES_PER_DAY):
                db.execute(
                    "INSERT INTO community_like_log (user_id, liked_at) VALUES (?, ?)",
                    (me["user_id"], NOW.isoformat()),
                )
        answers = {
            tag: client.put(f"/community/likes/{tag}", headers=bearer(me)).status_code
            for tag in (camoscio, stambecco, "nessuno-cosi")
        }
        assert answers == {camoscio: 429, stambecco: 429, "nessuno-cosi": 429}

    def test_al_tetto_le_chiavi_non_si_posano(
        self,
        client: TestClient,
        google: FakeGoogle,
        store: Store,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # **Codex c13-L2**: le chiavi restavano per un like mai nato.
        me = sign_in(client, google, "ragno@example.org")
        enter(client, bearer(me))
        camoscio = other(client, google, "camoscio")
        with store._write() as db:
            for _ in range(LIKES_PER_DAY):
                db.execute(
                    "INSERT INTO community_like_log (user_id, liked_at) VALUES (?, ?)",
                    (me["user_id"], NOW.isoformat()),
                )
        put: list[object] = []
        monkeypatch.setattr(store, "put_photo_keys", lambda **kw: put.append(kw) or 1)
        refused = client.put(
            f"/community/likes/{camoscio}",
            headers=bearer(me),
            json=photo_keys(RAGNO_PUB, CHIODO_PUB),
        )
        assert refused.status_code == 429
        assert put == []

    def test_il_registro_non_dice_a_chi(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        me = sign_in(client, google, "ragno@example.org")
        enter(client, bearer(me))
        camoscio = other(client, google, "camoscio")
        client.put(f"/community/likes/{camoscio}", headers=bearer(me))
        with store._read() as db:
            columns = [row[1] for row in db.execute("PRAGMA table_info(community_like_log)")]
        assert columns == ["user_id", "liked_at"]

    def test_uscendo_non_resta_niente(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        me = sign_in(client, google, "ragno@example.org")
        enter(client, bearer(me))
        camoscio = other(client, google, "camoscio")
        client.put(f"/community/likes/{camoscio}", headers=bearer(me))
        assert client.delete("/community/profile", headers=bearer(me)).status_code == 204
        with store._read() as db:
            left = db.execute("SELECT COUNT(*) FROM community_like_log").fetchone()[0]
        assert left == 0


class TestIlPreflight:
    @staticmethod
    def ask(client: TestClient, method: str, path: str) -> object:
        return client.options(
            path,
            headers={
                "Origin": WEB,
                "Access-Control-Request-Method": method,
                "Access-Control-Request-Headers": "authorization, content-type",
            },
        )

    def test_like_blocco_e_segnalazione_passano(self) -> None:
        client = client_with(WEB)
        for method, path in (
            ("PUT", "/community/likes/camoscio"),
            ("PUT", "/community/blocks/camoscio"),
            ("POST", "/community/reports"),
        ):
            response = self.ask(client, method, path)
            assert response.status_code == 200, path
            assert response.headers["access-control-allow-origin"] == WEB

    def test_il_resto_resta_chiuso(self) -> None:
        client = client_with(WEB)
        for method, path in (
            ("DELETE", "/community/likes/camoscio"),
            ("PUT", "/community/profile"),
            ("POST", "/community/received"),
            ("PUT", "/community/likes/camoscio/altro"),
        ):
            assert self.ask(client, method, path).status_code == 400, path
