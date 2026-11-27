"""D703 (14): i tetti di dimensione dell'app si governano dalla console."""

from __future__ import annotations

from fastapi.testclient import TestClient
from test_community_api import NOW, client, google, store

from four_monkeys_api import parameters
from four_monkeys_api.store import Store

__all__ = ["client", "google", "store"]


def test_i_semi_sono_200_mb_e_1_gb(client: TestClient) -> None:
    risposta = client.get("/limits")

    assert risposta.status_code == 200
    assert risposta.json() == {
        "import_file_max_mb": 200,
        "map_zone_max_mb": 1024,
        "pro_plan_enforced": 0,
    }


def test_la_console_vince_sul_seme(client: TestClient, store: Store) -> None:
    store.set_platform_parameter(
        parameters.IMPORT_FILE_MAX_MB, value=50, reason="prova", by="op", now=NOW
    )

    assert client.get("/limits").json()["import_file_max_mb"] == 50


def test_estremi_scritti() -> None:
    assert parameters.BOUNDS[parameters.IMPORT_FILE_MAX_MB] == (50, 2000)
    assert parameters.BOUNDS[parameters.MAP_ZONE_MAX_MB] == (50, 8000)


def test_senza_gettone(client: TestClient) -> None:
    """Pubblico come `/disciplines`: uguale per tutti, riferito a nessuno."""
    assert client.get("/limits", headers={}).status_code == 200


def test_limiti_del_base_spenti_finche_la_console_tace(client: TestClient, store: Store) -> None:
    """D869: spento e' il seme; acceso dalla console, `/limits` lo dice."""
    assert client.get("/limits").json()["pro_plan_enforced"] == 0
    store.set_platform_parameter(
        parameters.PRO_PLAN_ENFORCED, value=1, reason="lancio", by="op", now=NOW
    )
    assert client.get("/limits").json()["pro_plan_enforced"] == 1
    assert parameters.BOUNDS[parameters.PRO_PLAN_ENFORCED] == (0, 1)
    assert parameters.CHOICES[parameters.PRO_PLAN_ENFORCED] == {0: "plan_off", 1: "plan_on"}
