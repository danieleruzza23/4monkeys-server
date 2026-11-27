from __future__ import annotations

import json
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest
from c2c_repos import IDENT, git, repos, via  # noqa: F401

from four_monkeys_api.c2c_import import Converted
from four_monkeys_api.genesi import Genesi, GenesiError

# Il repository dei dati sta accanto al monorepo: se manca (CI) la prova salta.
REAL = (
    Path(__file__).resolve().parents[3].parent
    / "Genesi-database"
    / "itinerari"
    / "AT-2-karnten-climbing.json"
)
OLD = "IT-21:routes:routes-climbing:0007"


def _read(g: Genesi) -> dict:
    return json.loads(g.zone_file("IT-21-piemonte", "climbing").read_text(encoding="utf-8"))


def test_id_noti(repos) -> None:  # noqa: F811
    _, work = repos
    assert Genesi(work, None).known_c2c_ids() == {"9"}


def test_aggiunge_in_coda_e_salta_i_doppioni(repos) -> None:  # noqa: F811
    _, work = repos
    g = Genesi(work, None)
    assert g.append("IT-21-piemonte", "climbing", [via("Nuova", "10"), via("Vecchia", "9")]) == 1
    ids = [i["id"] for i in _read(g)["luoghi"][0]["pareti"][0]["itinerari"]]
    assert ids == [OLD, "IT-21:routes:routes-climbing:0008"]


def test_luogo_e_parete_nuovi_hanno_la_forma_dei_file_veri(repos) -> None:  # noqa: F811
    _, work = repos
    g = Genesi(work, None)
    route = via("Nuova", "10")[1].route
    conv = Converted(place="Altrove", wall="Parete X", aspect="NE", route=route)
    g.append("IT-21-piemonte", "climbing", [("10", conv)])
    place = _read(g)["luoghi"][1]
    assert list(place) == ["nome", "paese", "pareti", "lat", "lon"] and place["paese"] == "IT"
    wall = place["pareti"][0]
    assert list(wall) == ["nome", "disciplina", "esposizione", "itinerari", "lat", "lon"]
    assert list(wall["itinerari"][0])[:2] == ["id", "nome"]


def test_commit_e_push(repos) -> None:  # noqa: F811
    origin, work = repos
    g = Genesi(work, None)
    g.append("IT-21-piemonte", "climbing", [via("Nuova", "10")])
    sha = g.commit_and_push("itinerari: 1 via c2c (D918)")
    assert git(origin, "rev-parse", "main").strip() == sha


def test_push_rifiutato_torna_indietro(repos, tmp_path: Path) -> None:  # noqa: F811
    origin, work = repos
    other = tmp_path / "other"
    git(tmp_path, "clone", str(origin), str(other))
    (other / "x").write_text("x")
    git(other, *IDENT, "add", "-A")
    git(other, *IDENT, "commit", "-m", "x")
    git(other, "push", "origin", "main")
    g = Genesi(work, None)
    partenza = g.head()
    g.append("IT-21-piemonte", "climbing", [via("Nuova", "10")])
    with pytest.raises(GenesiError) as e:
        g.commit_and_push("m")
    assert e.value.reason == "push" and g.head() == partenza
    assert git(work, "status", "--porcelain") == ""


def test_aggiunge_il_link_a_una_via_esistente(repos) -> None:  # noqa: F811
    _, work = repos
    g = Genesi(work, None)
    assert g.add_link("IT-21-piemonte", "climbing", OLD, "55")
    links = _read(g)["luoghi"][0]["pareti"][0]["itinerari"][0]["links"]
    assert links[-1] == {
        "provider": "camptocamp",
        "url": "https://www.camptocamp.org/routes/55",
        "siteName": None,
    }
    assert g.known_c2c_ids() == {"9", "55"}


def test_il_link_doppio_non_si_aggiunge(repos) -> None:  # noqa: F811
    _, work = repos
    g = Genesi(work, None)
    assert not g.add_link("IT-21-piemonte", "climbing", OLD, "9")
    assert git(work, "status", "--porcelain") == ""


def test_via_inesistente_e_un_errore(repos) -> None:  # noqa: F811
    _, work = repos
    g = Genesi(work, None)
    with pytest.raises(GenesiError) as e:
        g.add_link("IT-21-piemonte", "climbing", "IT-21:routes:routes-climbing:9999", "55")
    assert e.value.reason == "file"
    with pytest.raises(GenesiError) as e2:
        g.add_link("IT-99-nulla", "climbing", "x", "55")
    assert e2.value.reason == "file"


def test_file_vero_append_e_link_toccano_solo_righe_nuove(tmp_path: Path) -> None:
    if not REAL.exists():
        pytest.skip("Genesi-database non presente")
    repo = tmp_path / "r"
    (repo / "itinerari").mkdir(parents=True)
    shutil.copy(REAL, repo / "itinerari" / REAL.name)
    git(repo, "init", "-b", "main")
    git(repo, *IDENT, "add", "-A")
    git(repo, *IDENT, "commit", "-m", "seed")
    g = Genesi(repo, None)
    data = json.loads((repo / "itinerari" / REAL.name).read_text(encoding="utf-8"))
    place = data["luoghi"][0]
    wall = place["pareti"][0]
    cid = "999999999"
    link = {
        "provider": "camptocamp",
        "siteName": None,
        "url": f"https://www.camptocamp.org/routes/{cid}",
    }
    conv = Converted(
        place=place["nome"],
        wall=wall["nome"],
        aspect=wall["esposizione"],
        route={"nome": "Prova", "links": [link]},
    )
    zone = REAL.name.removesuffix("-climbing.json")
    assert g.append(zone, "climbing", [(cid, conv)]) == 1
    assert g.add_link(zone, "climbing", wall["itinerari"][0]["id"], "888888888")

    def numstat() -> list[str]:
        out = git(repo, "diff", "--numstat")
        return out.split()

    stat = numstat()
    assert stat[1] == "0" and int(stat[0]) > 0


def _zone_path(work: Path) -> Path:
    return work / "itinerari" / "IT-21-piemonte-climbing.json"


def _rewrite(f: Path, d: dict) -> None:
    f.write_bytes((json.dumps(d, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))


def test_formato_non_riscrivibile_non_si_tocca(repos) -> None:  # noqa: F811
    _, work = repos
    f = _zone_path(work)
    f.write_text(json.dumps(json.loads(f.read_text("utf-8")), indent=4) + "\n", encoding="utf-8")
    prima = f.read_bytes()
    g = Genesi(work, None)
    for call in (
        lambda: g.append("IT-21-piemonte", "climbing", [via("Nuova", "10")]),
        lambda: g.add_link("IT-21-piemonte", "climbing", OLD, "55"),
    ):
        with pytest.raises(GenesiError, match="formato non riscrivibile") as e:
            call()
        assert e.value.reason == "file"
    assert f.read_bytes() == prima


def test_json_corrotto_e_un_genesi_error(repos) -> None:  # noqa: F811
    _, work = repos
    _zone_path(work).write_text("{non json", encoding="utf-8")
    g = Genesi(work, None)
    for call in (
        g.known_c2c_ids,
        lambda: g.append("IT-21-piemonte", "climbing", [via("N", "10")]),
        lambda: g.add_link("IT-21-piemonte", "climbing", OLD, "55"),
    ):
        with pytest.raises(GenesiError) as e:
            call()
        assert e.value.reason == "file" and e.value.__cause__ is not None


def test_chiave_mancante_e_un_genesi_error(repos) -> None:  # noqa: F811
    _, work = repos
    f = _zone_path(work)
    d = json.loads(f.read_text("utf-8"))
    del d["luoghi"][0]["pareti"][0]["itinerari"]
    _rewrite(f, d)
    g = Genesi(work, None)
    for call in (
        g.known_c2c_ids,
        lambda: g.append("IT-21-piemonte", "climbing", [via("N", "10")]),
        lambda: g.add_link("IT-21-piemonte", "climbing", OLD, "55"),
    ):
        with pytest.raises(GenesiError) as e:
            call()
        assert e.value.reason == "file" and isinstance(e.value.__cause__, KeyError)


def test_url_c2c_senza_barra_e_un_genesi_error(repos) -> None:  # noqa: F811
    _, work = repos
    f = _zone_path(work)
    d = json.loads(f.read_text("utf-8"))
    d["luoghi"][0]["pareti"][0]["itinerari"][0]["links"][0]["url"] = "senzabarra"
    _rewrite(f, d)
    with pytest.raises(GenesiError) as e:
        Genesi(work, None).known_c2c_ids()
    assert e.value.reason == "file"


def test_ritorno_fallito_non_nasconde_il_push(repos) -> None:  # noqa: F811
    _, work = repos

    def fake(cmd, **kw):
        verb = cmd[1]
        code = 1 if verb in ("push", "reset") else 0
        err = f"{verb} rifiutato" if code else ""
        return subprocess.CompletedProcess(cmd, code, stdout="abc\n", stderr=err)

    g = Genesi(work, None, run=fake)
    with pytest.raises(GenesiError) as e:
        g.commit_and_push("m")
    assert e.value.reason == "push"
    assert "push rifiutato" in str(e.value) and "ritorno" in str(e.value)
    assert "reset rifiutato" in str(e.value)


def test_chiave_ssh_con_spazi_e_citata(tmp_path: Path) -> None:
    key = tmp_path / "la mia chiave"
    g = Genesi(tmp_path, key)
    assert g._env["GIT_SSH_COMMAND"] == f"ssh -i {shlex.quote(str(key))} -o IdentitiesOnly=yes"


def test_discard_changes_toglie_modificati_e_nuovi(repos) -> None:  # noqa: F811
    _, work = repos
    g = Genesi(work, None)
    g.append("IT-21-piemonte", "climbing", [via("Nuova", "55")])
    extra = work / "itinerari" / "X-climbing.json"
    extra.write_text("{}", encoding="utf-8")
    g.discard_changes()
    assert git(work, "status", "--porcelain") == ""


def test_has_route(repos) -> None:  # noqa: F811
    _, work = repos
    g = Genesi(work, None)
    assert g.has_route("IT-21-piemonte", "climbing", OLD)
    assert not g.has_route("IT-21-piemonte", "climbing", "IT-21:routes:routes-climbing:9999")
