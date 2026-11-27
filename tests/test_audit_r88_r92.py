"""I cinque rischi dell'audit del 15.10 (R88–R92, D613), chiusi.

Ogni prova e' la sonda dell'audit **rovesciata**: prima passava se il buco
c'era, ora passa se non c'e' piu'.
"""

from __future__ import annotations

import uuid

import pytest
import test_crowding_plans as base
from fastapi.testclient import TestClient
from pydantic import ValidationError
from test_community_api import enter
from test_crowding_plans import Now, bearer, share, sign_in_as

from four_monkeys_api.app import OPERATION_PAYLOAD_MAX_BYTES, WebSnapshotIn, create_app
from four_monkeys_api.body_limit import MAX_BODY_BYTES
from four_monkeys_api.config import MAGIC_LINK_GLOBAL_MAX, Settings, settings_from_env
from four_monkeys_api.operations import OperationKind
from four_monkeys_api.store import Store, _apply_crowding

# Le fixture del server di prova, le stesse di `test_crowding_plans`.
client = base.client
clock = base.clock
google = base.google
store = base.store


def _rows(store: Store, activity_id: str) -> list:
    prefix = f"{activity_id}:"
    with store._read() as db:
        return db.execute(
            "SELECT row_id, user_tag FROM crowding_plans WHERE substr(row_id, 1, ?) = ?",
            (len(prefix), prefix),
        ).fetchall()


class TestR88UnIdNonFaDaJolly:
    @pytest.mark.parametrize("wild", ["_" * 36, "%", "x:target", "a b"])
    def test_un_id_fuori_forma_non_apre_il_canale(self, client, google, wild):
        b = sign_in_as(client, google, "b@example.invalid", "beta")
        assert share(client, b, wild).status_code in (404, 422)

    def test_le_righe_di_un_altro_restano_sue(self, client, google, store):
        a = sign_in_as(client, google, "a@example.invalid", "alfa")
        b = sign_in_as(client, google, "b@example.invalid", "beta")
        victim = str(uuid.uuid4())
        assert share(client, a, victim).status_code == 201
        before = _rows(store, victim)
        assert before

        # Un id che e' il prefisso di un altro non tocca le sue righe.
        other = victim[:8]
        assert share(client, b, other).status_code == 201
        client.put(
            f"/activities/{other}/crowding/name", headers=bearer(b), json={"published": True}
        )
        client.post(
            f"/activities/{other}/operations",
            headers=bearer(b),
            json={
                "op_id": "cancel",
                "kind": OperationKind.activity_status_set.value,
                "payload": {"status": "cancelled"},
            },
        )
        assert _rows(store, victim) == before

    def test_un_id_gia_nel_database_non_fa_da_jolly(self, client, google, store):
        # Un canale `____…` aperto prima del controllo di forma: `append` non
        # rivaloda l'id, quindi conta che le righe si trovino senza `LIKE`.
        a = sign_in_as(client, google, "a@example.invalid", "alfa")
        victim = str(uuid.uuid4())
        assert share(client, a, victim).status_code == 201
        before = _rows(store, victim)
        assert before

        wild = "_" * 36
        store.name_plans(wild, user_tag="beta")
        assert _rows(store, victim) == before
        with store._write() as db:
            _apply_crowding(
                db,
                wild,
                OperationKind.activity_status_set,
                {"status": "cancelled"},
                Now()(),
            )
        assert _rows(store, victim) == before


class TestR89IlTagESoloDiChiEmette:
    def test_il_tag_altrui_viene_riscritto(self, client, google, store):
        author = sign_in_as(client, google, "au@example.invalid", "autore")
        sign_in_as(client, google, "vi@example.invalid", "vittima")
        mallory = sign_in_as(client, google, "ma@example.invalid", "mallory")
        activity = str(uuid.uuid4())
        assert share(client, author, activity).status_code == 201
        m_id = store.user_by_tag("mallory").user_id
        invited = client.post(
            f"/activities/{activity}/invitations",
            headers=bearer(author),
            json={"user_tag": "mallory"},
        )
        assert invited.status_code == 202, invited.text

        forged = client.post(
            f"/activities/{activity}/operations",
            headers=bearer(mallory),
            json={
                "op_id": "left-forged",
                "kind": OperationKind.member_left.value,
                "subject_id": m_id,
                "payload": {"user_tag": "vittima"},
            },
        )
        assert forged.status_code == 201, forged.text
        assert forged.json()["payload"]["user_tag"] == "mallory"


class TestR90LaSospensioneChiudeIlMatch:
    def test_chi_e_sospeso_non_arriva_ai_match(self, client, google, store):
        ragno = sign_in_as(client, google, "r@example.invalid", "ragno")
        chiodo = sign_in_as(client, google, "c@example.invalid", "chiodo")
        assert enter(client, ragno).status_code == 204
        assert enter(client, chiodo).status_code == 204
        assert client.put("/community/likes/chiodo", headers=bearer(ragno)).status_code == 200
        ragno_id = store.user_by_tag("ragno").user_id
        store.suspend_from_community(user_id=ragno_id, reason="prova", by="op-1", now=Now()())

        liked = client.put("/community/likes/ragno", headers=bearer(chiodo))
        assert liked.status_code == 200, liked.text
        assert liked.json()["matched"] is False
        assert client.get("/community/matches", headers=bearer(chiodo)).json() == []
        contact = client.get("/community/matches/ragno/contact", headers=bearer(chiodo))
        assert contact.status_code == 404

    def test_tolta_la_sospensione_il_match_torna(self, client, google, store):
        ragno = sign_in_as(client, google, "r@example.invalid", "ragno")
        chiodo = sign_in_as(client, google, "c@example.invalid", "chiodo")
        assert enter(client, ragno).status_code == 204
        assert enter(client, chiodo).status_code == 204
        client.put("/community/likes/chiodo", headers=bearer(ragno))
        ragno_id = store.user_by_tag("ragno").user_id
        store.suspend_from_community(user_id=ragno_id, reason="prova", by="op-1", now=Now()())
        client.put("/community/likes/ragno", headers=bearer(chiodo))

        store.lift_community_suspension(ragno_id)

        matches = client.get("/community/matches", headers=bearer(chiodo)).json()
        assert [m["user_tag"] for m in matches] == ["ragno"]


class TestR91UnTettoPerTutti:
    def test_oltre_il_tetto_globale_risponde_429(self, store, google, clock):
        cap = 5
        app = create_app(
            settings=Settings(
                database_path=":memory:",
                google_client_id=None,
                dev_mode=True,
                magic_link_global_max=cap,
            ),
            store=store,
            verifier=google,
            now=clock,
        )
        with TestClient(app) as client:
            codes = [
                client.post("/auth/magic-link", json={"email": f"x{i}@example.invalid"}).status_code
                for i in range(cap + 1)
            ]
        assert set(codes[:cap]) == {202}
        assert codes[-1] == 429

    def test_il_tetto_viene_dall_ambiente(self):
        assert settings_from_env({}).magic_link_global_max == MAGIC_LINK_GLOBAL_MAX == 2000
        raised = settings_from_env({"FOUR_MONKEYS_MAGIC_LINK_GLOBAL_MAX": "5000"})
        assert raised.magic_link_global_max == 5000
        with pytest.raises(ValueError):
            settings_from_env({"FOUR_MONKEYS_MAGIC_LINK_GLOBAL_MAX": "0"})


class TestR92UnTettoAlleDimensioni:
    def test_un_payload_oltre_il_tetto_e_rifiutato(self, client, google):
        a = sign_in_as(client, google, "big@example.invalid", "grosso")
        activity = str(uuid.uuid4())
        assert share(client, a, activity).status_code == 201
        pushed = client.post(
            f"/activities/{activity}/operations",
            headers=bearer(a),
            json={
                "op_id": "big",
                "kind": OperationKind.plan_updated.value,
                "payload": {"plan": {"target": "x"}, "junk": "x" * OPERATION_PAYLOAD_MAX_BYTES},
            },
        )
        assert pushed.status_code == 422

    def test_la_busta_web_ha_un_tetto(self):
        with pytest.raises(ValidationError):
            WebSnapshotIn(
                blob="x" * 4_000_001,
                nonce="n",
                mac="m",
                pairing_id="p",
                device_pub="d",
                device_mac="dm",
            )

    def test_un_corpo_dichiarato_troppo_grande_e_413(self, client):
        body = b"x" * (MAX_BODY_BYTES + 1)
        response = client.post(
            "/auth/magic-link", content=body, headers={"Content-Type": "application/json"}
        )
        assert response.status_code == 413

    def test_un_corpo_a_pezzi_troppo_grande_e_413(self, client):
        chunk = b"x" * (1024 * 1024)

        def pieces():
            for _ in range(MAX_BODY_BYTES // len(chunk) + 1):
                yield chunk

        response = client.post(
            "/auth/magic-link", content=pieces(), headers={"Content-Type": "application/json"}
        )
        assert response.status_code == 413
