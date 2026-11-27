"""Lo stile della carta Community (D643g, ADR 0010 fase 7).

L'elenco chiuso e' **quel che e' pubblicato adesso**: uno stile ritirato o mai
pubblicato non fa rifiutare la carta, diventa Standard (`None`). La **forma**
dell'id invece si rifiuta: e' un campo che finisce in colonna.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from test_community_api import NOW, FakeGoogle, bearer, enter, make_client, sign_in_as

from four_monkeys_api import catalogs
from four_monkeys_api.store import Store

SHA = "0" * 64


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


def publish_style(store: Store, style_id: str) -> None:
    store.publish_package(
        {
            "zone": "global",
            "kind": "styles",
            "detail": style_id,
            "version": "1",
            "url": f"https://esempio.invalid/{style_id}.zip",
            "sha256": SHA,
            "bytes": 1000,
        },
        by=None,
        now=NOW,
    )


def card_of(client, who, tag: str) -> dict:
    cards = client.get("/community/cards", headers=bearer(who)).json()
    return next(card for card in cards if card["user_tag"] == tag)


def test_styles_is_a_kind_and_a_subject() -> None:
    from four_monkeys_api import upgrades

    assert "styles" in catalogs.KINDS
    assert "styles" in upgrades.SUBJECTS


def test_an_old_app_publishes_without_a_style(client, ragno, chiodo) -> None:
    assert enter(client, ragno).status_code == 204
    enter(client, chiodo)
    assert card_of(client, chiodo, "ragno")["style"] is None


def test_a_published_style_reaches_the_card(client, store, ragno, chiodo) -> None:
    publish_style(store, "liberty")
    assert enter(client, ragno, style="liberty").status_code == 204
    enter(client, chiodo)
    assert card_of(client, chiodo, "ragno")["style"] == "liberty"


def test_an_unpublished_style_is_standard_not_a_refusal(client, ragno, chiodo) -> None:
    assert enter(client, ragno, style="cyberpunk").status_code == 204
    enter(client, chiodo)
    assert card_of(client, chiodo, "ragno")["style"] is None


def test_standard_is_no_style(client, ragno, chiodo) -> None:
    assert enter(client, ragno, style="standard").status_code == 204
    enter(client, chiodo)
    assert card_of(client, chiodo, "ragno")["style"] is None


def test_a_withdrawn_style_turns_standard_on_reading(client, store, ragno, chiodo) -> None:
    """Ritirato **dopo** che la carta l'ha preso: la carta resta, in Standard."""
    publish_style(store, "liberty")
    enter(client, ragno, style="liberty")
    enter(client, chiodo)
    store.withdraw_package(zone="global", kind="styles", detail="liberty")
    assert card_of(client, chiodo, "ragno")["style"] is None


def test_an_id_out_of_shape_is_refused(client, ragno) -> None:
    for bad in ("../liberty", "Liberty", "1984", "x" * 41, ""):
        assert enter(client, ragno, style=bad).status_code == 422, bad


def test_the_match_carries_the_style(client, store, ragno, chiodo) -> None:
    """`MatchOut` ripete i campi della carta: senza, l'Album perderebbe lo stile."""
    publish_style(store, "liberty")
    enter(client, ragno, style="liberty")
    enter(client, chiodo)
    client.put("/community/likes/chiodo", headers=bearer(ragno))
    client.put("/community/likes/ragno", headers=bearer(chiodo))

    matches = client.get("/community/matches", headers=bearer(chiodo)).json()
    assert [m["style"] for m in matches] == ["liberty"]


def test_the_card_refresh_carries_the_style(client, store, ragno, chiodo) -> None:
    publish_style(store, "liberty")
    enter(client, ragno, style="liberty")
    enter(client, chiodo)
    client.put("/community/card-refreshes", headers=bearer(ragno), json={"user_tags": ["chiodo"]})
    refreshes = client.get("/community/card-refreshes", headers=bearer(chiodo)).json()
    assert [r["style"] for r in refreshes] == ["liberty"]


def test_the_column_survives_the_store(store: Store) -> None:
    """La colonna nuova si legge e si scrive: `INSERT` e lettura la nominano."""
    columns = {row["name"] for row in store._db.execute("PRAGMA table_info(community_profiles)")}
    assert "style" in columns


def test_the_upgrades_listing_reads_a_style_line() -> None:
    from four_monkeys_api import upgrades

    parsed = upgrades._parse("styles:global:liberty:3:41234")
    entry = parsed[("styles", "global", "liberty")]
    assert entry.version == "3"
    assert entry.bytes_ == 41234


def test_a_style_is_published_in_global_with_its_id() -> None:
    """La forma di una voce `styles` la controlla il server (S1), non il telefono."""
    assert catalogs.style_shape_ok("global", "styles", "liberty")
    assert not catalogs.style_shape_ok("IT-25", "styles", "liberty")
    for bad in (None, "", "1984", "../x", "Liberty"):
        assert not catalogs.style_shape_ok("global", "styles", bad), bad
    assert catalogs.style_shape_ok("IT-25", "maps", None)


def test_a_crooked_style_line_in_the_seed_is_skipped() -> None:
    env = {
        "FOUR_MONKEYS_CATALOGS": (
            f"global|styles|liberty|1|10|https://esempio.invalid/l.zip|{SHA},"
            f"global|styles|1984|1|10|https://esempio.invalid/x.zip|{SHA}"
        )
    }
    assert [p.detail for p in catalogs.seed_from_env(env)] == ["liberty"]
