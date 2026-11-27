"""D901 (Codex c17-M3): al cambio di gestione cordate e domande in attesa
passano alla casella nuova, subito o al suo primo accesso."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from four_monkeys_api.store import Store

NOW = datetime(2026, 8, 14, 10, 0, tzinfo=UTC)


def _store_con_rifugio() -> Store:
    store = Store()
    store.verify_refuge(tag="rifbrioschi", email="vecchia@brioschi.it", verified_by=None, now=NOW)
    store.create_user(user_id="u-old", email="vecchia@brioschi.it", user_tag="vecchia", now=NOW)
    store.create_user(user_id="u-chi", email="chi@example.org", user_tag="chi", now=NOW)
    with store._write() as db:
        db.execute(
            "INSERT INTO shared_activities (activity_id, author_id, created_at, expires_at) "
            "VALUES ('a1', 'u-chi', ?, ?)",
            (NOW.isoformat(), (NOW + timedelta(days=7)).isoformat()),
        )
        db.execute(
            "INSERT INTO activity_members (activity_id, user_id, joined_at, delivered_seq, "
            "as_refuge) VALUES ('a1', 'u-old', ?, 5, 1)",
            (NOW.isoformat(),),
        )
        for eid, answered in (("e-attesa", None), ("e-risposta", NOW.isoformat())):
            db.execute(
                "INSERT INTO enquiries (enquiry_id, asker_id, refuge_id, asked_at, answered_at) "
                "VALUES (?, 'u-chi', 'u-old', ?, ?)",
                (eid, NOW.isoformat(), answered),
            )
    return store


def _rifugio_di(store: Store, enquiry_id: str) -> str:
    with store._read() as db:
        return db.execute(
            "SELECT refuge_id FROM enquiries WHERE enquiry_id = ?", (enquiry_id,)
        ).fetchone()[0]


def test_la_nuova_con_account_riceve_subito() -> None:
    store = _store_con_rifugio()
    store.create_user(user_id="u-new", email="nuova@brioschi.it", user_tag="nuova", now=NOW)
    store.verify_refuge(tag="rifbrioschi", email="nuova@brioschi.it", verified_by=None, now=NOW)
    assert not store.is_refuge_member("a1", "u-old")
    assert store.is_refuge_member("a1", "u-new")
    with store._read() as db:
        seq = db.execute(
            "SELECT delivered_seq FROM activity_members WHERE user_id = 'u-new'"
        ).fetchone()[0]
    assert seq == 0
    assert _rifugio_di(store, "e-attesa") == "u-new"
    # Una risposta data resta della gestione che l'ha data.
    assert _rifugio_di(store, "e-risposta") == "u-old"


def test_la_nuova_senza_account_riceve_al_primo_accesso() -> None:
    store = _store_con_rifugio()
    store.verify_refuge(tag="rifbrioschi", email="nuova@brioschi.it", verified_by=None, now=NOW)
    # Subito la vecchia non legge piu'.
    assert not store.is_refuge_member("a1", "u-old")
    store.create_user(user_id="u-new", email="Nuova@Brioschi.it", user_tag="nuova", now=NOW)
    assert store.is_refuge_member("a1", "u-new")
    assert _rifugio_di(store, "e-attesa") == "u-new"
    with store._read() as db:
        pending = db.execute("SELECT handover_from FROM refuge_registry").fetchone()[0]
    assert pending is None


def test_riverificare_la_stessa_casella_non_sposta_niente() -> None:
    store = _store_con_rifugio()
    store.verify_refuge(tag="rifbrioschi", email="vecchia@brioschi.it", verified_by=None, now=NOW)
    assert store.is_refuge_member("a1", "u-old")
    assert _rifugio_di(store, "e-attesa") == "u-old"


def test_due_passaggi_di_fila_arrivano_alla_terza() -> None:
    store = _store_con_rifugio()
    store.verify_refuge(tag="rifbrioschi", email="seconda@brioschi.it", verified_by=None, now=NOW)
    store.create_user(user_id="u-terza", email="terza@brioschi.it", user_tag="terza", now=NOW)
    store.verify_refuge(tag="rifbrioschi", email="terza@brioschi.it", verified_by=None, now=NOW)
    assert store.is_refuge_member("a1", "u-terza")
    assert _rifugio_di(store, "e-attesa") == "u-terza"
