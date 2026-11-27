"""Un canale chiuso resta di chi l'ha aperto, per un po' (D533b, chiude R71).

Lo sweep cancellava tutto: un ex invitato che conosceva l'id lo ricondivideva e
ne diventava autore, e l'autore vero riceveva 403 sulla propria uscita.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from four_monkeys_api.store import TOMBSTONE_TTL, NotTheAuthor, Store

NOW = datetime(2026, 9, 25, 8, 0, tzinfo=UTC)
ACTIVITY = "11111111-2222-3333-4444-555555555555"


@pytest.fixture
def store() -> Store:
    return Store()


def chiuso(store: Store) -> datetime:
    """Condiviso da `autore` per un giorno, poi spazzato."""
    store.share(ACTIVITY, author_id="autore", now=NOW, ttl=timedelta(days=1))
    dopo = NOW + timedelta(days=2)
    assert store.purge_expired(dopo) == 1
    return dopo


def test_someone_else_cannot_reopen_a_swept_channel(store: Store) -> None:
    dopo = chiuso(store)

    with pytest.raises(NotTheAuthor):
        store.share(ACTIVITY, author_id="ex_invitato", now=dopo)

    assert store.shared(ACTIVITY) is None


def test_the_author_reopens_it(store: Store) -> None:
    dopo = chiuso(store)

    riaperto = store.share(ACTIVITY, author_id="autore", now=dopo)

    assert riaperto.author_id == "autore"


def test_the_tombstone_goes_after_its_time(store: Store) -> None:
    """Non e' un archivio: dopo `TOMBSTONE_TTL` l'associazione sparisce (ADR 0002)."""
    dopo = chiuso(store)
    molto_dopo = dopo + TOMBSTONE_TTL + timedelta(days=1)

    store.purge_expired(molto_dopo)

    assert store.share(ACTIVITY, author_id="altro", now=molto_dopo).author_id == "altro"


def test_forgetting_the_author_keeps_a_nameless_tombstone(store: Store) -> None:
    """La lapide resta senza nome (R96, D615d): l'id non lo riapre nessuno."""
    dopo = chiuso(store)

    store.forget_user("autore", now=dopo)

    with pytest.raises(NotTheAuthor):
        store.share(ACTIVITY, author_id="altro", now=dopo)
    with store._read() as db:
        assert (
            db.execute(
                "SELECT COUNT(*) AS n FROM channel_tombstones WHERE author_id = 'autore'"
            ).fetchone()["n"]
            == 0
        )


def test_forgetting_the_author_tombstones_the_live_channels(store: Store) -> None:
    """Un canale vivo cancellato con l'account lascia anche lui una lapide (D615d)."""
    store.share(ACTIVITY, author_id="autore", now=NOW)

    store.forget_user("autore", now=NOW)

    with pytest.raises(NotTheAuthor):
        store.share(ACTIVITY, author_id="ex_invitato", now=NOW)
