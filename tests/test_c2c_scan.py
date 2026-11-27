"""Il giro delle vie nuove e lo scarico delle scelte (D918)."""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from c2c_repos import git, repos, write_package  # noqa: F401

from four_monkeys_api import c2c_scan
from four_monkeys_api.c2c_client import C2CError
from four_monkeys_api.c2c_scan import Scanner, is_running, load_areas
from four_monkeys_api.genesi import Genesi, GenesiError
from four_monkeys_api.store import Store

NOW = datetime(2026, 11, 27, 10, tzinfo=UTC)
AREAS = {
    "areas": {"280000": "IT-21-piemonte", "280066": "IT-21-piemonte"},
    "ambiguous": {"999": ["A", "B"]},
}
FIX = Path(__file__).parent / "fixtures" / "c2c"
OLD = "IT-21:routes:routes-climbing:0007"


class Client:
    def __init__(self, per_area: dict[str, list[dict]], broken: set[str] = frozenset()) -> None:
        self.per_area, self.broken = per_area, broken

    def list_routes(self, area_id: str, activity: str) -> list[dict]:
        if area_id in self.broken:
            raise C2CError("network")
        return [d for d in self.per_area.get(area_id, []) if activity in d["activities"]]

    def route(self, c2c_id: str) -> dict:
        return json.loads((FIX / f"route_{c2c_id}.json").read_text(encoding="utf-8"))


def doc(i: int, cot: str = "multi", act: str = "rock_climbing", title: str | None = None) -> dict:
    return {
        "document_id": i,
        "activities": [act],
        "climbing_outdoor_type": cot,
        "locales": [{"lang": "it", "title": title or f"Via {i}"}],
    }


def scanner(repos, client, areas=AREAS, store=None, clock=lambda: NOW):  # noqa: F811
    _, work = repos
    return Scanner(store or Store(), client, Genesi(work, None), areas, clock)


def test_aree_vere_caricate() -> None:
    assert load_areas()["areas"]


def test_trova_le_nuove_e_scarta_le_falesie(repos) -> None:  # noqa: F811
    store = Store()
    client = Client({"280000": [doc(9), doc(2), doc(3, cot="single")]})
    esito = scanner(repos, client, store=store).run()
    assert esito["new"] == 1 and esito["discarded"] == 1
    got = {r["c2c_id"]: (r["state"], r["reason"]) for r in store.c2c_candidates()}
    assert got == {"2": ("new", None), "3": ("discarded", "crag")}  # 9 e' gia' in Genesi


def test_un_area_rotta_non_ferma_le_altre(repos) -> None:  # noqa: F811
    client = Client({"280066": [doc(5)]}, broken={"280000"})
    esito = scanner(repos, client).run()
    assert esito["failed"]["280000"].startswith("network")
    assert esito["new"] == 1 and esito["ambiguous"] == ["999"]


def test_settimanale(repos) -> None:  # noqa: F811
    store = Store()
    s = scanner(repos, Client({}), store=store)
    assert s.due()
    s.run()
    assert not s.due()
    assert scanner(repos, Client({}), store=store, clock=lambda: NOW + timedelta(days=8)).due()


def test_file_di_zona_mancante_va_in_failed_e_prosegue(repos) -> None:  # noqa: F811
    areas = {"areas": {"1": "IT-99-nulla", "280000": "IT-21-piemonte"}, "ambiguous": {}}
    store = Store()
    client = Client({"1": [doc(7)], "280000": [doc(2)]})
    esito = scanner(repos, client, areas=areas, store=store).run()
    assert esito["failed"] == {"1": "file (climbing)"}
    assert [r["c2c_id"] for r in store.c2c_candidates()] == ["2"]


def test_abbinamento_sicuro_salvato_nel_giro(repos) -> None:  # noqa: F811
    _, work = repos
    path = Genesi(work, None).zone_file("IT-21-piemonte", "climbing")
    data = json.loads(path.read_text(encoding="utf-8"))
    data["luoghi"][0]["pareti"][0]["itinerari"].append(
        {"id": "IT-21:routes:routes-climbing:0008", "nome": "Via Cassin", "quotaMassima": 2450}
    )
    write_package(path, data)
    git(work, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-am", "altra fonte")
    store = Store()
    d = doc(2, title="Via Cassin")
    d["locales"][0]["title_prefix"] = "Torre Castello"
    d["elevation_max"] = 2450
    scanner(repos, Client({"280000": [d, doc(3, title="Tutt altro")]}), store=store).run()
    rows = {r["c2c_id"]: r for r in store.c2c_candidates()}
    assert rows["2"]["state"] == "new" and rows["2"]["match_kind"] == "sure"
    assert rows["2"]["match_route_id"] == "IT-21:routes:routes-climbing:0008"
    assert rows["2"]["match_label"].endswith("Via Cassin")
    assert rows["3"]["match_kind"] is None


def test_errore_inatteso_chiude_comunque_il_giro(repos) -> None:  # noqa: F811
    class Rotto(Client):
        def list_routes(self, area_id, activity):
            raise RuntimeError("boom")

    store = Store()
    with pytest.raises(RuntimeError):
        scanner(repos, Rotto({}), store=store).run()
    last = store.last_c2c_scan()
    assert last["finished_at"] is not None and last["outcome"]["error"] == "RuntimeError"
    assert not is_running()


def test_un_giro_alla_volta(repos) -> None:  # noqa: F811
    s = scanner(repos, Client({}))
    assert not is_running()
    with c2c_scan._LOCK:
        assert is_running()
        assert not s.start_in_background()
    assert s.start_in_background()
    for t in threading.enumerate():
        if t.name == "c2c-scan":
            t.join(10)
    assert not is_running()


def _candidate(store: Store, cid: str, **kw) -> None:
    row = {
        "c2c_id": cid,
        "zone": "IT-21-piemonte",
        "discipline": "climbing",
        "title": f"Via {cid}",
        "route_type": "multi",
        "state": "new",
        "reason": None,
    }
    store.add_c2c_candidates([{**row, **kw}], now=NOW)


def test_scarico_marca_imported_col_commit(repos) -> None:  # noqa: F811
    origin, _ = repos
    store = Store()
    _candidate(store, "1449413")
    s = scanner(repos, Client({}), store=store)
    res = s.import_selected(["1449413"], by="admin", reason="prova")
    assert res["imported"] == 1 and res["linked"] == 0 and res["refused"] == {}
    assert res["commit"] == git(origin, "rev-parse", "main").strip()
    row = store.c2c_candidates()[0]
    assert row["state"] == "imported" and row["commit_sha"] == res["commit"]
    assert row["decided_by"] == "admin"


def test_scarico_come_link(repos) -> None:  # noqa: F811
    _, work = repos
    store = Store()
    _candidate(store, "55", match_kind="sure", match_route_id=OLD, match_label="x")
    res = scanner(repos, Client({}), store=store).import_selected(
        ["55"], by="admin", reason="p", link=["55"]
    )
    assert res["linked"] == 1 and res["imported"] == 0 and res["commit"]
    assert store.c2c_candidates()[0]["state"] == "linked"
    text = Genesi(work, None).zone_file("IT-21-piemonte", "climbing").read_text(encoding="utf-8")
    assert "routes/55" in text


def test_link_senza_abbinamento_rifiutato(repos) -> None:  # noqa: F811
    store = Store()
    _candidate(store, "55")
    res = scanner(repos, Client({}), store=store).import_selected(
        ["55"], by="admin", reason="p", link=["55"]
    )
    assert res == {"imported": 0, "linked": 0, "commit": None, "refused": {"55": "no_match"}}
    assert store.c2c_candidates()[0]["state"] == "new"


def test_solo_link_con_ids_vuoto(repos) -> None:  # noqa: F811
    store = Store()
    _candidate(store, "55", match_kind="sure", match_route_id=OLD, match_label="x")
    res = scanner(repos, Client({}), store=store).import_selected(
        [], by="admin", reason="p", link=["55"]
    )
    assert res["linked"] == 1 and res["imported"] == 0 and res["refused"] == {}
    assert store.c2c_candidates()[0]["state"] == "linked"


def test_liste_diverse_nessun_id_sparisce(repos) -> None:  # noqa: F811
    store = Store()
    _candidate(store, "1449413")
    _candidate(store, "55", match_kind="sure", match_route_id=OLD, match_label="x")
    _candidate(store, "56")  # senza abbinamento
    res = scanner(repos, Client({}), store=store).import_selected(
        ["1449413", "77"], by="admin", reason="p", link=["55", "56"]
    )
    assert res["imported"] == 1 and res["linked"] == 1
    assert res["refused"] == {"77": "not_new", "56": "no_match"}
    states = {r["c2c_id"]: r["state"] for r in store.c2c_candidates()}
    assert states == {"1449413": "imported", "55": "linked", "56": "new"}


def test_id_in_ids_e_in_link_vince_il_link(repos) -> None:  # noqa: F811
    store = Store()
    _candidate(store, "55", match_kind="sure", match_route_id=OLD, match_label="x")
    res = scanner(repos, Client({}), store=store).import_selected(
        ["55"], by="admin", reason="p", link=["55"]
    )
    assert res["linked"] == 1 and res["imported"] == 0
    assert store.c2c_candidates()[0]["state"] == "linked"


def test_abbinamento_sparito_rifiuta_solo_quella_riga(repos) -> None:  # noqa: F811
    store = Store()
    _candidate(store, "1449413")
    _candidate(store, "55", match_kind="sure", match_route_id=OLD, match_label="x")
    _candidate(store, "56", match_kind="sure", match_route_id="IT-21:routes:routes-climbing:9999")
    res = scanner(repos, Client({}), store=store).import_selected(
        ["1449413"], by="admin", reason="p", link=["55", "56"]
    )
    assert res["refused"] == {"56": "match_gone"}
    assert res["imported"] == 1 and res["linked"] == 1 and res["commit"]
    states = {r["c2c_id"]: r["state"] for r in store.c2c_candidates()}
    assert states == {"1449413": "imported", "55": "linked", "56": "new"}


def test_documento_malformato_nel_giro_si_salta_e_si_conta(repos) -> None:  # noqa: F811
    store = Store()
    senza_id = {"activities": ["rock_climbing"], "climbing_outdoor_type": "multi"}
    titolo_rotto = {**doc(4), "locales": [None]}
    client = Client({"280000": [doc(2), senza_id, titolo_rotto, doc(3)]})
    esito = scanner(repos, client, store=store).run()
    assert esito["error"] is None and esito["new"] == 2
    assert esito["bad_docs"] == 2 and esito["bad_doc_ids"] == ["4"]
    assert {r["c2c_id"] for r in store.c2c_candidates()} == {"2", "3"}


def test_bad_doc_ids_al_massimo_dieci(repos) -> None:  # noqa: F811
    bad = [{**doc(100 + i), "locales": [None]} for i in range(12)]
    esito = scanner(repos, Client({"280000": bad})).run()
    assert esito["bad_docs"] == 12 and len(esito["bad_doc_ids"]) == 10


def test_scarico_di_un_documento_malformato_e_bad_doc(repos) -> None:  # noqa: F811
    class C(Client):
        def route(self, c2c_id):
            if c2c_id == "bad":
                return {"document_id": 1, "locales": [None]}
            return super().route(c2c_id)

    store = Store()
    _candidate(store, "bad")
    _candidate(store, "1449413")
    res = scanner(repos, C({}), store=store).import_selected(["bad", "1449413"], by="a", reason="p")
    assert res["refused"] == {"bad": "bad_doc"} and res["imported"] == 1


def test_push_rifiutato_lascia_new(repos, tmp_path: Path) -> None:  # noqa: F811
    origin, _ = repos
    other = tmp_path / "other"
    git(tmp_path, "clone", str(origin), str(other))

    class Avanti(Client):
        def route(self, c2c_id):
            # Dopo il pull dello scarico, un altro clone spinge: il nostro push e' rifiutato.
            (other / "x.txt").write_text("x", encoding="utf-8")
            git(other, "add", "-A")
            git(other, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-m", "avanti")
            git(other, "push", "origin", "main")
            return super().route(c2c_id)

    store = Store()
    _candidate(store, "1449413")
    with pytest.raises(GenesiError) as e:
        scanner(repos, Avanti({}), store=store).import_selected(["1449413"], by="a", reason="p")
    assert e.value.reason == "push"
    assert store.c2c_candidates()[0]["state"] == "new"


def test_una_via_404_non_ferma_le_altre(repos) -> None:  # noqa: F811
    class C(Client):
        def route(self, c2c_id):
            if c2c_id == "404":
                raise C2CError("http_404")
            return super().route(c2c_id)

    store = Store()
    _candidate(store, "404")
    _candidate(store, "1449413")
    res = scanner(repos, C({}), store=store).import_selected(["404", "1449413"], by="a", reason="p")
    assert res["refused"] == {"404": "http_404"} and res["imported"] == 1
    assert {r["c2c_id"]: r["state"] for r in store.c2c_candidates()} == {
        "404": "new",
        "1449413": "imported",
    }


def test_file_zona_mancante_non_lascia_mezzi_file(repos) -> None:  # noqa: F811
    _, work = repos
    store = Store()
    _candidate(store, "1449413")
    _candidate(store, "1699037", zone="IT-99-nulla")
    with pytest.raises(GenesiError):
        scanner(repos, Client({}), store=store).import_selected(
            ["1449413", "1699037"], by="a", reason="p"
        )
    assert git(work, "status", "--porcelain") == ""
    assert {r["state"] for r in store.c2c_candidates()} == {"new"}


def test_scarico_non_aspetta_un_giro_in_corso(repos) -> None:  # noqa: F811
    store = Store()
    _candidate(store, "1449413")
    s = scanner(repos, Client({}), store=store)
    with c2c_scan._LOCK, pytest.raises(c2c_scan.ScanRunning):
        s.import_selected(["1449413"], by="a", reason="p")
    assert store.c2c_candidates()[0]["state"] == "new"
    assert not is_running()


def test_errore_qualunque_dopo_la_scrittura_ripulisce(repos) -> None:  # noqa: F811
    _, work = repos
    store = Store()
    _candidate(store, "1449413")

    class G(Genesi):
        def append(self, zone, discipline, items):
            super().append(zone, discipline, items)
            raise RuntimeError("bug")

    s = Scanner(store, Client({}), G(work, None), AREAS, lambda: NOW)
    with pytest.raises(RuntimeError):
        s.import_selected(["1449413"], by="a", reason="p")
    assert git(work, "status", "--porcelain") == ""
    assert store.c2c_candidates()[0]["state"] == "new"
    assert not is_running()


def _scan_row(store: Store, *, started: datetime, finished: bool, error: str | None = None):
    sid = store.start_c2c_scan(now=started)
    if finished:
        store.finish_c2c_scan(sid, now=started, outcome={"new": 0, "failed": {}, "error": error})


def test_due_dopo_un_guasto_o_un_giro_interrotto(repos) -> None:  # noqa: F811
    day = timedelta(days=1)
    mk = lambda st, clock: scanner(repos, Client({}), store=st, clock=clock)
    # Finito bene, ieri: non e' ora.
    st = Store()
    _scan_row(st, started=NOW - day, finished=True)
    assert not mk(st, lambda: NOW).due()
    # Finito con errore: si riprova fra un'ora, non a ogni richiesta.
    st = Store()
    _scan_row(st, started=NOW - timedelta(minutes=10), finished=True, error="genesi_pull")
    assert not mk(st, lambda: NOW).due()
    st = Store()
    _scan_row(st, started=NOW - timedelta(minutes=61), finished=True, error="genesi_pull")
    assert mk(st, lambda: NOW).due()
    # «In corso» da 3 ore (processo morto): si rifa'; da 10 minuti no.
    st = Store()
    _scan_row(st, started=NOW - timedelta(hours=3), finished=False)
    assert mk(st, lambda: NOW).due()
    st = Store()
    _scan_row(st, started=NOW - timedelta(minutes=10), finished=False)
    assert not mk(st, lambda: NOW).due()
    # Vecchio di 7 giorni: si rifa'.
    st = Store()
    _scan_row(st, started=NOW - 7 * day, finished=True)
    assert mk(st, lambda: NOW).due()
    # Mai se un giro e' in corso.
    st = Store()
    with c2c_scan._LOCK:
        assert not mk(st, lambda: NOW).due()


def test_decide_che_cade_dopo_il_push_si_recupera_al_secondo_giro(repos) -> None:  # noqa: F811
    origin, _ = repos
    store = Store()
    _candidate(store, "1449413")
    s = scanner(repos, Client({}), store=store)
    real = store.decide_c2c
    calls = {"n": 0}

    def flaky(*a, **kw):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("db")
        return real(*a, **kw)

    store.decide_c2c = flaky
    with pytest.raises(RuntimeError):
        s.import_selected(["1449413"], by="a", reason="p")
    pushed = git(origin, "rev-parse", "main").strip()
    assert store.c2c_candidates()[0]["state"] == "new"
    res = s.import_selected(["1449413"], by="a", reason="p")
    # Nessun nuovo commit: la via c'e' gia' su GitHub. La sigla del primo si perde (commit None).
    assert res["commit"] is None and res["imported"] == 1
    assert git(origin, "rev-parse", "main").strip() == pushed
    assert store.c2c_candidates()[0]["state"] == "imported"


def test_finish_che_cade_non_nasconde_l_errore_vero(repos) -> None:  # noqa: F811
    class Rotto(Client):
        def list_routes(self, area_id, activity):
            raise RuntimeError("boom")

    store = Store()
    store.finish_c2c_scan = lambda *a, **k: (_ for _ in ()).throw(OSError("disk"))
    with pytest.raises(RuntimeError) as e:
        scanner(repos, Rotto({}), store=store).run()
    assert isinstance(e.value.__cause__, OSError)
