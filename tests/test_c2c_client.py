import json
import urllib.error
from pathlib import Path

import pytest

from four_monkeys_api import c2c_client
from four_monkeys_api.c2c_client import C2CClient, C2CError

FIX = Path(__file__).parent / "fixtures" / "c2c"


def finto(risposte: dict[str, bytes]):
    chiesti: list[str] = []

    def fetch(url: str) -> bytes:
        chiesti.append(url)
        if url not in risposte:
            raise C2CError("http_404")
        return risposte[url]

    return fetch, chiesti


def test_l_elenco_scorre_le_pagine() -> None:
    pagina = lambda ids, total: json.dumps(
        {"total": total, "documents": [{"document_id": i} for i in ids]}
    ).encode()
    base = "https://api.camptocamp.org/routes?a=280000&act=rock_climbing&limit=100&offset="
    fetch, chiesti = finto(
        {base + "0": pagina(range(100), 150), base + "100": pagina(range(100, 150), 150)}
    )
    vie = C2CClient(fetch, pause=lambda: None).list_routes("280000", "rock_climbing")
    assert len(vie) == 150 and len(chiesti) == 2


def test_l_elenco_reale_si_legge_con_i_suoi_documenti() -> None:
    corpo = (FIX / "list_280000_rock_p0.json").read_bytes()
    base = "https://api.camptocamp.org/routes?a=280000&act=rock_climbing&limit=100&offset="
    fetch, chiesti = finto({base + "0": corpo})
    vie = C2CClient(fetch, pause=lambda: None).list_routes("280000", "rock_climbing")
    assert [v["document_id"] for v in vie] == [1955930, 1954269]
    assert len(chiesti) == 1


def test_una_via() -> None:
    corpo = (FIX / "route_1449413.json").read_bytes()
    fetch, _ = finto({"https://api.camptocamp.org/routes/1449413": corpo})
    assert C2CClient(fetch, pause=lambda: None).route("1449413")["global_rating"] == "TD"


def test_json_rotto_e_un_errore_detto() -> None:
    fetch, _ = finto({"https://api.camptocamp.org/routes/1": b"<html>"})
    with pytest.raises(C2CError) as e:
        C2CClient(fetch, pause=lambda: None).route("1")
    assert e.value.reason == "bad_json"


def test_urllib_fetch_dice_il_motivo_del_guasto(monkeypatch: pytest.MonkeyPatch) -> None:
    def urlopen_404(*_args, **_kwargs):
        raise urllib.error.HTTPError("https://x", 404, "Not Found", {}, None)

    monkeypatch.setattr(c2c_client.urllib.request, "urlopen", urlopen_404)
    with pytest.raises(C2CError) as e:
        c2c_client.urllib_fetch("https://x")
    assert e.value.reason == "http_404"

    def urlopen_rete(*_args, **_kwargs):
        raise urllib.error.URLError("nessuna rete")

    monkeypatch.setattr(c2c_client.urllib.request, "urlopen", urlopen_rete)
    with pytest.raises(C2CError) as e:
        c2c_client.urllib_fetch("https://x")
    assert e.value.reason == "network"


def test_urllib_fetch_lettura_incompleta_e_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def urlopen_tronco(*_args, **_kwargs):
        raise c2c_client.http.client.IncompleteRead(b"x")

    monkeypatch.setattr(c2c_client.urllib.request, "urlopen", urlopen_tronco)
    with pytest.raises(C2CError) as e:
        c2c_client.urllib_fetch("https://x")
    assert e.value.reason == "network"
