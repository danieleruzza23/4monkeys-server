"""D698 (Codex ciclo 10, L3-5): un tag lasciato non si riprende per 24 ore."""

from __future__ import annotations

from datetime import timedelta

from fastapi.testclient import TestClient
from test_community_api import NOW, bearer, chiodo, client, google, ragno, store
from test_community_profiles import register

from four_monkeys_api.store import TAG_REST, Store, TagTaken

__all__ = ["chiodo", "client", "google", "ragno", "store"]


class TestUnTagLasciatoRiposa:
    def test_un_altro_non_lo_prende_prima_di_24_ore(
        self, client: TestClient, ragno: dict, chiodo: dict
    ) -> None:
        client.put("/me/tag", headers=bearer(ragno), json={"user_tag": "ragno_nuovo"})

        taken = client.put("/me/tag", headers=bearer(chiodo), json={"user_tag": "ragno"})

        assert taken.status_code == 409

    def test_dopo_24_ore_si_prende(self, store: Store) -> None:
        ragno = register(store, "ragno")
        chiodo = register(store, "chiodo")
        store.rename_user(user_id=ragno, user_tag="ragno_nuovo", now=NOW, rest=TAG_REST)

        later = NOW + TAG_REST + timedelta(minutes=1)
        renamed = store.rename_user(user_id=chiodo, user_tag="ragno", now=later, rest=TAG_REST)

        assert renamed.user_tag == "ragno"

    def test_chi_l_ha_lasciato_lo_riprende(self, store: Store) -> None:
        ragno = register(store, "ragno")
        store.rename_user(user_id=ragno, user_tag="ragno_nuovo", now=NOW, rest=TAG_REST)

        renamed = store.rename_user(user_id=ragno, user_tag="ragno", now=NOW, rest=TAG_REST)

        assert renamed.user_tag == "ragno"

    def test_prima_di_24_ore_lo_store_rifiuta(self, store: Store) -> None:
        ragno = register(store, "ragno")
        chiodo = register(store, "chiodo")
        store.rename_user(user_id=ragno, user_tag="ragno_nuovo", now=NOW, rest=TAG_REST)

        try:
            store.rename_user(user_id=chiodo, user_tag="ragno", now=NOW, rest=TAG_REST)
        except TagTaken:
            pass
        else:
            raise AssertionError("il tag a riposo e' stato preso")
        assert store.user_by_id(chiodo).user_tag == "chiodo"

    def test_a_riposo_ne_resta_uno_solo(self, store: Store) -> None:
        # Codex c11 L3-6 (D711): cambiando a catena non se ne tengono N.
        ragno = register(store, "ragno")
        chiodo = register(store, "chiodo")
        store.rename_user(user_id=ragno, user_tag="ragno_b", now=NOW, rest=TAG_REST)
        store.rename_user(user_id=ragno, user_tag="ragno_c", now=NOW, rest=TAG_REST)

        renamed = store.rename_user(user_id=chiodo, user_tag="ragno", now=NOW, rest=TAG_REST)

        assert renamed.user_tag == "ragno"
        with store._read() as db:
            resting = {
                r["user_tag"]
                for r in db.execute("SELECT user_tag FROM resting_tags WHERE user_id = ?", (ragno,))
            }
        assert resting == {"ragno_b"}

    def test_la_scopa_toglie_i_riposi_finiti(self, store: Store) -> None:
        ragno = register(store, "ragno")
        store.rename_user(user_id=ragno, user_tag="ragno_nuovo", now=NOW, rest=TAG_REST)

        store.purge_expired_tokens(NOW + TAG_REST + timedelta(minutes=1))

        with store._read() as db:
            assert db.execute("SELECT COUNT(*) FROM resting_tags").fetchone()[0] == 0

    def test_un_nuovo_arrivato_non_lo_riceve_di_ripiego(
        self, client: TestClient, google, ragno: dict
    ) -> None:
        client.put("/me/tag", headers=bearer(ragno), json={"user_tag": "ragno_nuovo"})
        google.add("id-ragno", "ragno@example.invalid")

        session = client.post("/auth/google", json={"id_token": "id-ragno"}).json()

        me = client.get("/me", headers=bearer(session)).json()
        assert me["user_tag"] != "ragno"
