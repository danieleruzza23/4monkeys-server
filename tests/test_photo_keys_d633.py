"""Le chiavi delle riservate viaggiano cifrate per chi le riceve (D633, R112).

Il server tiene byte che non sa aprire: quel che si prova qui e' che **la
chiave in chiaro non esista piu'** — nemmeno in un database di prima — e che
le chiavi cifrate siano un canale, non un archivio: se ne vanno con unlike,
blocco, uscita e scadenza.
"""

from __future__ import annotations

import sqlite3
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest
from test_community_profiles import NOW, profile_of, register

from four_monkeys_api.store import LIKE_TTL, CommunityPhoto, Store, WrappedPhotoKey

RAGNO_PUB = "B" + "A" * 86
CHIODO_PUB = "B" + "Q" * 86
KEY_ID = "k" * 43
KEY = WrappedPhotoKey(position=2, key_id=KEY_ID, wrapped=b"w" * 48, nonce=b"n" * 12, mac=b"m" * 16)


@pytest.fixture
def store() -> Store:
    created = Store()
    yield created
    created.close()


def two_with_keys(store: Store) -> tuple[str, str]:
    """`ragno` con una riservata, e la sua chiave posata per `chiodo`."""
    ragno = register(store, "ragno")
    chiodo = register(store, "chiodo")
    store.publish_community_profile(replace(profile_of(ragno), public_key=RAGNO_PUB))
    store.publish_community_profile(replace(profile_of(chiodo), public_key=CHIODO_PUB))
    store.publish_community_photos(
        ragno,
        (
            CommunityPhoto(position=1, blob=b"pubblica"),
            CommunityPhoto(position=2, blob=b"cifrata", nonce=b"n", mac=b"m", key_id=KEY_ID),
        ),
    )
    put = store.put_photo_keys(
        owner_id=ragno,
        reader_id=chiodo,
        owner_pub=RAGNO_PUB,
        reader_pub=CHIODO_PUB,
        keys=(KEY,),
        now=NOW,
    )
    assert put == 1, "niente posato: il test non proverebbe nulla"
    return ragno, chiodo


def keys_left(store: Store) -> int:
    with store._read() as db:
        return db.execute("SELECT COUNT(*) AS n FROM community_photo_keys").fetchone()["n"]


class TestTheKeyIsNotOnTheServer:
    def test_no_column_holds_a_plain_key(self, store: Store) -> None:
        with store._read() as db:
            columns = {row["name"] for row in db.execute("PRAGMA table_info(community_photos)")}
        assert "share_key" not in columns
        assert "key_id" in columns

    def test_an_old_database_loses_its_keys_and_their_photos(self, tmp_path: Path) -> None:
        """**Un database di prima porta chiavi in chiaro** (R112): all'avvio la
        colonna se ne va, e con lei le riservate che apriva."""
        path = tmp_path / "vecchio.sqlite"
        old = Store(str(path))
        ragno = register(old, "ragno")
        old.publish_community_profile(profile_of(ragno))
        old.close()
        raw = sqlite3.connect(path)
        raw.execute("ALTER TABLE community_photos DROP COLUMN key_id")
        raw.execute("ALTER TABLE community_photos ADD COLUMN share_key TEXT")
        raw.execute(
            "INSERT INTO community_photos (user_id, position, blob, share_key)"
            " VALUES (?, 1, x'01', NULL), (?, 2, x'02', 'Y2hpYXZl')",
            (ragno, ragno),
        )
        raw.commit()
        raw.close()

        reopened = Store(str(path))
        with reopened._read() as db:
            columns = {row["name"] for row in db.execute("PRAGMA table_info(community_photos)")}
            positions = [
                row["position"] for row in db.execute("SELECT position FROM community_photos")
            ]
        reopened.close()

        assert "share_key" not in columns
        assert positions == [1]


class TestTheKeysAreAChannel:
    def test_they_open_only_for_todays_keys(self, store: Store) -> None:
        ragno, chiodo = two_with_keys(store)
        assert store.photo_keys_for(owner_id=ragno, reader_id=chiodo) == {2: KEY}

        # Un telefono nuovo per chi legge: la chiave posata per quello vecchio tace.
        store.publish_community_profile(replace(profile_of(chiodo), public_key="B" + "w" * 86))
        assert store.photo_keys_for(owner_id=ragno, reader_id=chiodo) == {}

    def test_unlike_takes_them_away(self, store: Store) -> None:
        ragno, chiodo = two_with_keys(store)
        store.unlike(liker_id=ragno, liked_id=chiodo)
        assert keys_left(store) == 0

    def test_a_block_in_either_direction_takes_them_away(self, store: Store) -> None:
        ragno, chiodo = two_with_keys(store)
        store.block(blocker_id=chiodo, blocked_id=ragno, now=NOW)
        assert keys_left(store) == 0

    def test_nothing_is_put_between_blocked_people(self, store: Store) -> None:
        ragno, chiodo = two_with_keys(store)
        store.block(blocker_id=chiodo, blocked_id=ragno, now=NOW)
        store.unblock(blocker_id=chiodo, blocked_id=ragno)
        store.block(blocker_id=ragno, blocked_id=chiodo, now=NOW)
        put = store.put_photo_keys(
            owner_id=ragno,
            reader_id=chiodo,
            owner_pub=RAGNO_PUB,
            reader_pub=CHIODO_PUB,
            keys=(KEY,),
            now=NOW,
        )
        assert put == 0

    @pytest.mark.parametrize("who", ["owner", "reader"])
    def test_leaving_takes_them_away_in_both_directions(self, store: Store, who: str) -> None:
        ragno, chiodo = two_with_keys(store)
        store.forget_community_member(ragno if who == "owner" else chiodo)
        assert keys_left(store) == 0

    def test_they_expire_with_the_likes(self, store: Store) -> None:
        two_with_keys(store)
        assert store.purge_photo_keys(NOW + LIKE_TTL - timedelta(minutes=1)) == 0
        assert store.purge_photo_keys(NOW + LIKE_TTL + timedelta(minutes=1)) == 1
        assert keys_left(store) == 0
