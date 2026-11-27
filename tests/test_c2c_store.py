"""Le vie c2c viste dal giro (D918): una volta sola, scartate che non tornano, giro riletto."""

from datetime import UTC, datetime

from four_monkeys_api.store import Store

NOW = datetime(2026, 11, 27, 10, 0, tzinfo=UTC)


def riga(cid: str, state: str = "new") -> dict:
    return {
        "c2c_id": cid,
        "zone": "IT-21-piemonte",
        "discipline": "climbing",
        "title": "Via " + cid,
        "route_type": "multi",
        "state": state,
        "reason": None,
    }


def test_un_candidato_entra_una_volta_sola() -> None:
    store = Store()
    assert store.add_c2c_candidates([riga("1"), riga("2")], now=NOW) == 2
    assert store.add_c2c_candidates([riga("1")], now=NOW) == 0
    assert store.known_c2c_candidate_ids() == {"1", "2"}


def test_scartata_non_torna_new() -> None:
    store = Store()
    store.add_c2c_candidates([riga("1")], now=NOW)
    assert store.decide_c2c(["1"], state="discarded", by="op-1", now=NOW) == 1
    store.add_c2c_candidates([riga("1")], now=NOW)
    assert [r["state"] for r in store.c2c_candidates()] == ["discarded"]


def test_si_decide_solo_una_nuova() -> None:
    store = Store()
    store.add_c2c_candidates([riga("1", state="discarded")], now=NOW)
    assert store.decide_c2c(["1"], state="imported", by="op-1", now=NOW, commit="abc") == 0


def test_il_giro_si_rilegge_con_l_esito() -> None:
    store = Store()
    sid = store.start_c2c_scan(now=NOW)
    store.finish_c2c_scan(sid, now=NOW, outcome={"failed": {"280000": "timeout"}, "new": 3})
    last = store.last_c2c_scan()
    assert last["outcome"]["failed"] == {"280000": "timeout"} and last["finished_at"]


def test_l_abbinamento_si_salva() -> None:
    store = Store()
    row = {**riga("1"), "match_kind": "sure", "match_route_id": "Z:1", "match_label": "A › B › C"}
    store.add_c2c_candidates([row], now=NOW)
    got = store.c2c_candidates()[0]
    assert (got["match_kind"], got["match_route_id"], got["match_label"]) == (
        "sure",
        "Z:1",
        "A › B › C",
    )
    store.add_c2c_candidates([riga("2")], now=NOW)
    assert store.c2c_candidates()[1]["match_kind"] is None


def test_linked_e_uno_stato() -> None:
    store = Store()
    store.add_c2c_candidates([riga("1")], now=NOW)
    assert store.decide_c2c(["1"], state="linked", by="op-1", now=NOW) == 1
