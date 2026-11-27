"""I LOW del server della revisione Codex ciclo 10 (`revisore-3.md`), Community.

Dove il difetto e' una lettura fuori dalla transazione che scrive, la prova
**finge la lettura vecchia** (un metodo dello store sostituito) e guarda che la
scrittura non le creda.
"""

from __future__ import annotations

from datetime import timedelta

from fastapi.testclient import TestClient
from test_community_api import (
    NOW,
    bearer,
    chiodo,
    client,
    enter,
    google,
    ragno,
    sign_in_as,
    store,
    take,
)
from test_community_profiles import profile_of, register
from test_photo_keys_d633 import CHIODO_PUB, KEY, RAGNO_PUB, keys_left, two_with_keys

from four_monkeys_api.store import CONFIRM_WINDOW, Store

__all__ = ["chiodo", "client", "google", "ragno", "store"]


def _likes(store: Store) -> list[tuple[str, str]]:
    with store._read() as db:
        return [
            (row["liker_id"], row["liked_id"])
            for row in db.execute("SELECT liker_id, liked_id FROM community_likes")
        ]


class TestL3_1LeggereEOffrireSonoUnGesto:
    def test_un_avviso_ripubblicato_dopo_la_lettura_non_si_offre(
        self, client: TestClient, ragno: dict, chiodo: dict, store: Store, monkeypatch
    ) -> None:
        enter(client, ragno)
        enter(client, chiodo)
        refresh = {"user_tags": ["chiodo"]}
        client.put("/community/card-refreshes", headers=bearer(ragno), json=refresh)

        ragno_id = store.user_by_tag("ragno").user_id
        chiodo_id = store.user_by_tag("chiodo").user_id
        read = store.card_refreshes_for

        def then_republished(recipient_id, *args, **kwargs):
            got = read(recipient_id, *args, **kwargs)
            # Il mittente cambia di nuovo la carta mentre il GET compone.
            store.post_card_refreshes(ragno_id, [chiodo_id], NOW)
            return got

        monkeypatch.setattr(store, "card_refreshes_for", then_republished)
        client.get("/community/card-refreshes", headers=bearer(chiodo))
        monkeypatch.undo()
        client.post(
            "/community/received", headers=bearer(chiodo), json={"card_refreshes": ["ragno"]}
        )

        again = client.get("/community/card-refreshes", headers=bearer(chiodo)).json()
        assert [c["user_tag"] for c in again] == ["ragno"]


class TestL3_2LeChiaviRestanoConLaCoppia:
    def test_confermare_un_avviso_non_toglie_le_chiavi_a_un_match_da_consegnare(
        self, store: Store
    ) -> None:
        ragno, chiodo = two_with_keys(store)
        store.like(liker_id=ragno, liked_id=chiodo, now=NOW)
        store.like(liker_id=chiodo, liked_id=ragno, now=NOW)
        store.post_card_refreshes(ragno, [chiodo], NOW)
        store.card_refreshes_for(chiodo, offer_at=NOW)

        assert store.confirm_card_refreshes(chiodo, [ragno]) == [ragno]

        assert store.photo_keys_for(owner_id=ragno, reader_id=chiodo) == {2: KEY}

    def test_ne_alla_scadenza_dell_avviso(self, store: Store) -> None:
        ragno, chiodo = two_with_keys(store)
        store.like(liker_id=ragno, liked_id=chiodo, now=NOW)
        store.like(liker_id=chiodo, liked_id=ragno, now=NOW)
        store.post_card_refreshes(ragno, [chiodo], NOW)
        store.card_refreshes_for(chiodo, offer_at=NOW)
        # Il match non e' ancora uscito: resta, e con lui le chiavi.
        store.purge_unconfirmed_deliveries(NOW + CONFIRM_WINDOW + timedelta(hours=1))

        assert keys_left(store) == 1

    def test_senza_coppia_la_conferma_le_toglie(self, store: Store) -> None:
        ragno, chiodo = two_with_keys(store)
        store.post_card_refreshes(ragno, [chiodo], NOW)
        store.card_refreshes_for(chiodo, offer_at=NOW)

        store.confirm_card_refreshes(chiodo, [ragno])

        assert keys_left(store) == 0


class TestL3_3UnLikeRimandatoNonRiapreLaConsegna:
    def test_il_secondo_like_non_azzera_la_conferma(
        self, client: TestClient, ragno: dict, chiodo: dict, store: Store
    ) -> None:
        enter(client, ragno)
        enter(client, chiodo)
        client.put("/community/likes/chiodo", headers=bearer(ragno))
        client.put("/community/likes/ragno", headers=bearer(chiodo))
        assert [m["user_tag"] for m in take(client, ragno)] == ["chiodo"]

        # Il ritentativo della coda, o un doppio tocco.
        client.put("/community/likes/chiodo", headers=bearer(ragno))
        assert [m["user_tag"] for m in take(client, chiodo)] == ["ragno"]

        # Confermato da tutt'e due: la coppia se ne va, senza riconferma di ragno.
        assert _likes(store) == []


class TestL3_4IlBloccoValeNellaScrittura:
    def _pair(self, store: Store) -> tuple[str, str]:
        ragno = register(store, "ragno")
        chiodo = register(store, "chiodo")
        store.publish_community_profile(profile_of(ragno))
        store.publish_community_profile(profile_of(chiodo))
        return ragno, chiodo

    def test_un_like_letto_prima_del_blocco_non_entra(self, store: Store, monkeypatch) -> None:
        ragno, chiodo = self._pair(store)
        store.block(blocker_id=chiodo, blocked_id=ragno, now=NOW)
        # La lettura vecchia: il blocco non c'era ancora.
        monkeypatch.setattr(store, "_blocked_between", lambda one, other: False)

        store.like(liker_id=ragno, liked_id=chiodo, now=NOW)
        store.post_rematch_request(ragno, chiodo, NOW)

        assert _likes(store) == []
        with store._read() as db:
            n = db.execute("SELECT COUNT(*) AS n FROM community_rematch_requests").fetchone()["n"]
        assert n == 0

    def test_le_chiavi_lette_prima_del_blocco_non_entrano(self, store: Store, monkeypatch) -> None:
        ragno, chiodo = two_with_keys(store)
        store.block(blocker_id=chiodo, blocked_id=ragno, now=NOW)
        monkeypatch.setattr(store, "_blocked_between", lambda one, other: False)

        put = store.put_photo_keys(
            owner_id=ragno,
            reader_id=chiodo,
            owner_pub=RAGNO_PUB,
            reader_pub=CHIODO_PUB,
            keys=(KEY,),
            now=NOW,
        )

        assert put == 0

    def test_sbloccare_non_riporta_avvisi_ne_richieste(self, store: Store) -> None:
        ragno, chiodo = self._pair(store)
        store.post_card_refreshes(ragno, [chiodo], NOW)
        store.post_rematch_request(ragno, chiodo, NOW)

        store.block(blocker_id=chiodo, blocked_id=ragno, now=NOW)
        store.unblock(blocker_id=chiodo, blocked_id=ragno)

        assert store.card_refreshes_for(chiodo) == []
        assert store.rematch_requests_for(chiodo) == []


class TestL3_7SoloChiEInCommunity:
    def test_chi_non_e_entrato_non_lascia_blocchi(
        self, client: TestClient, ragno: dict, chiodo: dict, store: Store
    ) -> None:
        enter(client, chiodo)
        # ragno non e' entrato: 403 a lui (D700); verso di lui 204, come per
        # un tag che non c'e' (D80).
        assert client.put("/community/blocks/chiodo", headers=bearer(ragno)).status_code == 403
        assert client.put("/community/blocks/ragno", headers=bearer(chiodo)).status_code == 204

        with store._read() as db:
            n = db.execute("SELECT COUNT(*) AS n FROM community_blocks").fetchone()["n"]
        assert n == 0

    def test_chi_non_e_entrato_non_lascia_segnalazioni(
        self, client: TestClient, ragno: dict, chiodo: dict, store: Store
    ) -> None:
        enter(client, chiodo)
        body = {"what": "bio", "reason": "inappropriate"}
        sent = client.post(
            "/community/reports", headers=bearer(ragno), json={**body, "user_tag": "chiodo"}
        )
        assert sent.status_code == 403
        sent = client.post(
            "/community/reports", headers=bearer(chiodo), json={**body, "user_tag": "ragno"}
        )
        assert sent.status_code == 204

        with store._read() as db:
            n = db.execute("SELECT COUNT(*) AS n FROM community_reports").fetchone()["n"]
        assert n == 0

    def test_il_tetto_si_conta_dove_si_scrive(
        self,
        client: TestClient,
        google,
        ragno: dict,
        store: Store,
        monkeypatch,
    ) -> None:
        enter(client, ragno)
        # Il conteggio letto fuori: sempre zero, come due richieste parallele.
        monkeypatch.setattr(store, "reports_since", lambda *a, **k: 0)
        answers = []
        for n in range(11):
            tag = f"bersaglio{n}"
            other = sign_in_as(client, google, f"{tag}@example.invalid", tag)
            enter(client, other)
            answers.append(
                client.post(
                    "/community/reports",
                    headers=bearer(ragno),
                    json={"user_tag": tag, "what": "bio", "reason": "inappropriate"},
                ).status_code
            )

        assert answers == [204] * 10 + [429]


class TestL3_10TagDiLunghezzaFinita:
    def test_un_tag_lungo_si_rifiuta(self, client: TestClient, ragno: dict) -> None:
        enter(client, ragno)
        long = "x" * 65
        for path, body in (
            ("/community/card-refreshes", {"user_tags": [long]}),
            ("/community/received", {"matches": [long]}),
            ("/community/received", {"card_refreshes": [long]}),
            ("/community/received", {"rematch_requests": [long]}),
        ):
            method = client.put if path.endswith("refreshes") else client.post
            assert method(path, headers=bearer(ragno), json=body).status_code == 422, path


class TestC11L3_1UnlikeAzzeraLaConsegna:
    """Codex ciclo 11, L3-1: il residuo dello scenario C di c10-M1-1."""

    def test_un_match_rinato_non_scade_con_l_offerta_di_prima(self, store: Store) -> None:
        a = register(store, "ragno")
        b = register(store, "chiodo")
        store.like(liker_id=a, liked_id=b, now=NOW)
        store.like(liker_id=b, liked_id=a, now=NOW)
        # A legge i match, la conferma non parte; B ritira e cinque giorni
        # dopo rimette il like: un match nuovo.
        store.offer_matches(a, [b], NOW)
        store.unlike(liker_id=b, liked_id=a)
        later = NOW + timedelta(days=5)
        store.like(liker_id=b, liked_id=a, now=later)

        store.purge_unconfirmed_deliveries(later + timedelta(minutes=10))

        with store._read() as db:
            row = db.execute(
                "SELECT offered_at, delivered_at FROM community_likes"
                " WHERE liker_id = ? AND liked_id = ?",
                (a, b),
            ).fetchone()
        assert row is not None
        assert row["offered_at"] is None
        assert row["delivered_at"] is None
        assert store.matched(a, b)
