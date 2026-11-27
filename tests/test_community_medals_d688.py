"""Le medaglie della carta Community (D688).

**Dichiarate dal telefono, non verificabili** (R140): il server tiene solo
quelle dell'elenco chiuso, e una sconosciuta si salta invece di far rifiutare
il profilo (D536).
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from test_community_api import FakeGoogle, bearer, enter, make_client, sign_in_as

from four_monkeys_api.medals import MEDAL_IDS
from four_monkeys_api.store import Store


@pytest.fixture
def store() -> Store:
    created = Store()
    yield created
    created.close()


@pytest.fixture
def google() -> FakeGoogle:
    return FakeGoogle()


@pytest.fixture
def client(store: Store, google: FakeGoogle) -> TestClient:
    with make_client(store, google) as created:
        yield created


@pytest.fixture
def ragno(client: TestClient, google: FakeGoogle) -> dict[str, str]:
    return sign_in_as(client, google, "riccardo@example.invalid", "ragno")


@pytest.fixture
def chiodo(client: TestClient, google: FakeGoogle) -> dict[str, str]:
    return sign_in_as(client, google, "chiodo@example.invalid", "chiodo")


def card_of(client, who, tag: str) -> dict:
    cards = client.get("/community/cards", headers=bearer(who)).json()
    return next(card for card in cards if card["user_tag"] == tag)


def test_an_old_app_publishes_without_medals(client, ragno, chiodo) -> None:
    assert enter(client, ragno).status_code == 204
    enter(client, chiodo)
    assert card_of(client, chiodo, "ragno")["medals"] == []


def test_medals_reach_the_card_in_list_order(client, ragno, chiodo) -> None:
    sent = ["europe", "altitude_3000", "all_disciplines"]
    assert enter(client, ragno, medals=sent).status_code == 204
    enter(client, chiodo)
    assert card_of(client, chiodo, "ragno")["medals"] == [
        "altitude_3000",
        "all_disciplines",
        "europe",
    ]


def test_an_unknown_medal_is_skipped_not_a_refusal(client, ragno, chiodo) -> None:
    assert enter(client, ragno, medals=["mars", "asia"]).status_code == 204
    enter(client, chiodo)
    assert card_of(client, chiodo, "ragno")["medals"] == ["asia"]


def test_the_match_and_the_refresh_carry_the_medals(client, ragno, chiodo) -> None:
    enter(client, ragno, medals=["oceania"])
    enter(client, chiodo)
    client.put("/community/likes/chiodo", headers=bearer(ragno))
    client.put("/community/likes/ragno", headers=bearer(chiodo))
    matches = client.get("/community/matches", headers=bearer(chiodo)).json()
    assert [m["medals"] for m in matches] == [["oceania"]]

    client.put("/community/card-refreshes", headers=bearer(ragno), json={"user_tags": ["chiodo"]})
    refreshes = client.get("/community/card-refreshes", headers=bearer(chiodo)).json()
    assert [r["medals"] for r in refreshes] == [["oceania"]]


def test_the_list_matches_the_app() -> None:
    """L'allineamento con app e web lo controlla `tools/check_wire_names.py`."""
    assert len(MEDAL_IDS) == 32
    assert MEDAL_IDS[15] == "plan_b"
    assert MEDAL_IDS[-1] == "chicked"
    assert MEDAL_IDS[0] == "altitude_2000"
    assert MEDAL_IDS[6] == "altitude_8000"


def test_the_column_survives_the_store(store: Store) -> None:
    columns = {row["name"] for row in store._db.execute("PRAGMA table_info(community_profiles)")}
    assert "medals" in columns
