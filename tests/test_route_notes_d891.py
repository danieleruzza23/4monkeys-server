"""D891: le annotazioni delle vie — anonime, tre per via, testo pulito."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta

import access_keys
import pytest
from fastapi.testclient import TestClient
from test_admin_app import (
    _ricorda_deposito,
    admin,
    con_chiave,
    entra,
    moderatore,
    orologio,
    passkeys,
    settings,
)
from test_community_api import NOW, bearer, chiodo, client, google, ragno, store

from four_monkeys_api.admin_app import create_admin_app
from four_monkeys_api.route_notes import NOTE_MAX_CHARS, NOTES_PER_DAY, clean_note
from four_monkeys_api.store import RouteNoteQuotaReached, Store

__all__ = [
    "_ricorda_deposito",
    "admin",
    "chiodo",
    "client",
    "google",
    "moderatore",
    "orologio",
    "passkeys",
    "ragno",
    "settings",
    "store",
]


@pytest.fixture
def console(store: Store, settings, orologio) -> TestClient:
    return TestClient(
        create_admin_app(
            settings=settings, store=store, now=orologio, access=access_keys.verifier()
        ),
        headers=access_keys.headers(),
    )


VIA = {"route": "Cresta Segantini", "wall": "Grignetta"}


def _manda(client: TestClient, chi, body: str, day: str = "2026-08-10"):
    return client.post("/route-notes", headers=bearer(chi), json={**VIA, "day": day, "body": body})


def _leggi(client: TestClient, chi) -> list[dict]:
    risposta = client.get("/route-notes", headers=bearer(chi), params=VIA)
    assert risposta.status_code == 200, risposta.text
    return risposta.json()


class TestPulizia:
    def test_toglie_tag_e_caratteri_invisibili(self) -> None:
        assert clean_note("<script>alert(1)</script>ciao") == "alert(1)ciao"
        assert clean_note("a<b") == "ab"
        assert clean_note("zero\u200bwidth\u202e") == "zerowidth"
        assert clean_note("x\x00y\x07") == "xy"

    def test_tiene_i_segni_delle_note(self) -> None:
        testo = "###### Attacco\n- spit nuovi\n1. primo tiro"
        assert clean_note(testo) == testo

    def test_righe_vuote_e_spazi(self) -> None:
        assert clean_note("  a  \r\n\n\n\nb\t") == "a\n\nb"
        assert clean_note(" \n\u200b\n") == ""


class TestInvio:
    def test_si_legge_senza_autore(self, client: TestClient, ragno, chiodo) -> None:
        risposta = _manda(client, ragno, "Neve al passo, <b>ramponi</b>")

        assert risposta.status_code == 201, risposta.text
        note = _leggi(client, chiodo)
        assert [(n["day"], n["body"]) for n in note] == [("2026-08-10", "Neve al passo, ramponi")]
        assert set(note[0]) == {"id", "day", "body"}

    def test_maiuscole_e_spazi_non_fanno_unaltra_via(self, client: TestClient, ragno) -> None:
        client.post(
            "/route-notes",
            headers=bearer(ragno),
            json={
                "route": " cresta segantini ",
                "wall": "GRIGNETTA",
                "day": "2026-08-10",
                "body": "x",
            },
        )
        assert len(_leggi(client, ragno)) == 1

    def test_tre_per_via_la_nuova_scaccia_la_vecchia(
        self, client: TestClient, ragno, chiodo, store: Store
    ) -> None:
        for i in range(3):
            assert _manda(client, ragno, f"nota {i}").status_code == 201
        assert _manda(client, chiodo, "nota 3").status_code == 201

        assert [n["body"] for n in _leggi(client, ragno)] == ["nota 3", "nota 2", "nota 1"]

    def test_vuota_o_lunga_e_422(self, client: TestClient, ragno) -> None:
        assert _manda(client, ragno, "<i></i>").status_code == 422
        assert _manda(client, ragno, "x" * (NOTE_MAX_CHARS + 1)).status_code == 422
        assert _leggi(client, ragno) == []

    def test_giorno_nel_futuro_e_422(self, client: TestClient, ragno) -> None:
        assert _manda(client, ragno, "x", day="2026-09-30").status_code == 422

    def test_tetto_giornaliero(self, client: TestClient, ragno) -> None:
        for _ in range(NOTES_PER_DAY):
            assert _manda(client, ragno, "x").status_code == 201
        assert _manda(client, ragno, "x").status_code == 429

    def test_senza_gettone(self, client: TestClient) -> None:
        assert client.get("/route-notes", params=VIA).status_code == 401


class TestAnonimato:
    """c16-M1: il conto degli invii non deve poter dire quale nota e' di chi.
    Con l'ora esatta in tutte e due le tabelle una JOIN rifaceva l'autore."""

    def test_nessuna_ora_in_comune_fra_invio_e_nota(
        self, client: TestClient, ragno, store: Store
    ) -> None:
        assert _manda(client, ragno, "sosta comoda").status_code == 201
        with store._read() as db:
            created = [r["created_at"] for r in db.execute("SELECT created_at FROM route_notes")]
            sends = [dict(r) for r in db.execute("SELECT * FROM route_note_counts")]
        # La nota porta solo il giorno; il conto nessuna ora.
        assert created == [NOW.date().isoformat()]
        assert sends and all("T" not in str(v) for row in sends for v in row.values())

    def test_nessun_rowid_in_comune_fra_conto_e_nota(self, store: Store) -> None:
        """c17-M1: col rowid il conto teneva l'ordine della prima nota di ogni
        account, e la JOIN per posizione rifaceva l'autore."""
        with store._read() as db:
            sql = db.execute(
                "SELECT sql FROM sqlite_master WHERE name = 'route_note_counts'"
            ).fetchone()["sql"]
            with pytest.raises(sqlite3.OperationalError):
                db.execute("SELECT rowid FROM route_note_counts")
        assert "WITHOUT ROWID" in sql.upper()

    def test_cancellare_azzera_le_pagine(self, store: Store) -> None:
        """c17-L1: senza `secure_delete` quel che si toglie resta nel file."""
        with store._read() as db:
            assert db.execute("PRAGMA secure_delete").fetchone()[0] == 1

    def test_tetto_per_giorno_di_calendario(self, client: TestClient, ragno, store: Store) -> None:
        user = store.user_by_tag("ragno")
        assert user is not None
        sera = datetime(2026, 8, 14, 23, 50, tzinfo=UTC)

        def manda(now: datetime) -> str:
            return store.add_route_note(
                user_id=user.user_id,
                route="cresta segantini",
                wall="grignetta",
                day="2026-08-14",
                body="x",
                now=now,
                per_day=NOTES_PER_DAY,
                keep=3,
            )

        for _ in range(NOTES_PER_DAY):
            manda(sera)
        with pytest.raises(RouteNoteQuotaReached):
            manda(sera)
        # Il giorno dopo il conto riparte, anche a venti minuti di distanza.
        manda(sera + timedelta(minutes=20))


def test_il_conto_allora_esatta_se_ne_va_allavvio(tmp_path) -> None:
    """D896: un database di D891 perde il conto all'ora e l'ora delle note."""
    path = str(tmp_path / "vecchio.db")
    Store(path).close()
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE route_note_sends (user_id TEXT NOT NULL, sent_at TEXT NOT NULL)")
    db.execute(
        "INSERT INTO route_notes VALUES ('n1', 'via', '', '2026-08-10', 'x', "
        "'2026-08-14T10:00:00+00:00')"
    )
    db.commit()
    db.close()
    Store(path).close()
    db = sqlite3.connect(path)
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    created = db.execute("SELECT created_at FROM route_notes").fetchall()
    db.close()
    assert "route_note_sends" not in tables
    assert created == [("2026-08-14",)]


class TestSegnalazioni:
    def test_204_e_il_moderator_la_toglie(
        self,
        client: TestClient,
        ragno,
        chiodo,
        store: Store,
        console,
        passkeys,
        moderatore,
        orologio,
    ) -> None:
        nota = _manda(client, ragno, "insulto").json()["id"]

        for _ in range(2):
            risposta = client.post(f"/route-notes/{nota}/reports", headers=bearer(chiodo))
            assert risposta.status_code == 204
        assert (
            client.post("/route-notes/inesistente/reports", headers=bearer(chiodo)).status_code
            == 204
        )

        token = entra(console, store, passkeys, moderatore, orologio)
        coda = console.get(
            "/route-notes/reported", headers=con_chiave(token, moderatore, orologio())
        )
        assert coda.status_code == 200, coda.text
        assert [(v["note_id"], v["reports"], v["body"]) for v in coda.json()] == [
            (nota, 1, "insulto")
        ]

        tolta = console.request(
            "DELETE",
            f"/route-notes/{nota}",
            json={"reason": "offensiva"},
            headers=con_chiave(token, moderatore, orologio()),
        )
        assert tolta.status_code == 204, tolta.text
        assert _leggi(client, ragno) == []
        assert (
            console.get(
                "/route-notes/reported", headers=con_chiave(token, moderatore, orologio())
            ).json()
            == []
        )

    def test_cancellare_laccount_lascia_la_nota(
        self, client: TestClient, ragno, store: Store
    ) -> None:
        _manda(client, ragno, "resta")
        user = store.user_by_tag("ragno")
        assert user is not None
        store.forget_user(user.user_id, now=NOW)
        assert [n["body"] for n in store.route_notes("cresta segantini", "grignetta")] == ["resta"]


def test_il_conto_col_rowid_si_rifa_senza(tmp_path) -> None:
    """c17-M1: un database di D896 rifa' `route_note_counts` senza rowid."""
    path = str(tmp_path / "d896.db")
    Store(path).close()
    db = sqlite3.connect(path)
    db.execute("DROP TABLE route_note_counts")
    db.execute(
        "CREATE TABLE route_note_counts (user_id TEXT NOT NULL REFERENCES users(user_id), "
        "day TEXT NOT NULL, sent INTEGER NOT NULL, PRIMARY KEY (user_id, day))"
    )
    db.commit()
    db.close()
    Store(path).close()
    db = sqlite3.connect(path)
    sql = db.execute("SELECT sql FROM sqlite_master WHERE name = 'route_note_counts'").fetchone()
    db.close()
    assert "WITHOUT ROWID" in sql[0].upper()
