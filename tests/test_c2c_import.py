import json
from pathlib import Path

from four_monkeys_api.c2c_import import convert, is_crag

FIX = Path(__file__).parent / "fixtures" / "c2c"


def doc(i: int) -> dict:
    return json.loads((FIX / f"route_{i}.json").read_text(encoding="utf-8"))


def test_arrampicata_solo_dato_di_fatto() -> None:
    c = convert(doc(1449413), "climbing")
    assert c.place == "Torre Castello"  # summit principale (D801 a)
    assert c.wall == "Torre Castello"
    assert c.aspect == "W"
    r = c.route
    assert (r["nome"], r["gradoMassimo"], r["spittatura"], r["sviluppo"]) == (
        "Direttissima Ribaldone",
        "TD",
        "P3",
        220.0,
    )
    assert r["links"] == [
        {
            "provider": "camptocamp",
            "url": "https://www.camptocamp.org/routes/1449413",
            "siteName": None,
        }
    ]
    assert set(r) == {
        "nome",
        "gradoObbligatorio",
        "gradoMassimo",
        "spittatura",
        "tiri",
        "sviluppo",
        "lunghezzaKm",
        "pendioMassimo",
        "quotaMassima",
        "links",
    }


def test_alpinismo_parete_cima_titolo() -> None:
    d = doc(1903641)
    c = convert(d, "mountaineering")
    assert c.wall == "Uia di Ciamarella – Parete E e cresta E dal Pian della Mussa"  # D596
    assert c.route["gradoObbligatorio"] is None
    assert c.route["nome"] == "Parete E e cresta E dal Pian della Mussa"


def test_ghiaccio_misto_grado_impegno() -> None:
    c = convert(doc(1903641), "ice_mixed")
    assert c.route["gradoObbligatorio"] == "III"
    assert c.route["gradoMassimo"] == "PD"


def test_senza_summit_principale_il_luogo_e_l_area() -> None:
    c = convert(doc(1699037), "mountaineering")
    assert c.place == "Provincia di Cuneo"  # titolo come lo da' title_of (D268)
    assert c.route["quotaMassima"] == 2540.0
    assert c.route["nome"] == "Est"
    assert c.aspect == "E"


def test_scialpinismo_senza_grado_nome_dal_versante() -> None:
    d = {
        "document_id": 1,
        "locales": [{"lang": "it", "title": "Via X"}],
        "orientations": ["NW"],
        "global_rating": "PD",
        "engagement_rating": "III",
        "height_diff_up": 900,
    }
    c = convert(d, "skialp")
    assert c.route["gradoObbligatorio"] is None
    assert c.route["gradoMassimo"] is None
    assert c.route["nome"] == "Nord-ovest"
    assert c.route["sviluppo"] == 900.0


def test_falesia() -> None:
    assert not is_crag(doc(1449413), "climbing")
    assert is_crag({"climbing_outdoor_type": "single"}, "climbing")
    assert not is_crag({"climbing_outdoor_type": "single"}, "mountaineering")


def test_niente_testo_altrui() -> None:
    d = doc(1449413)
    d["locales"][0]["description"] = "RELAZIONE"
    assert "RELAZIONE" not in json.dumps(convert(d, "climbing").route)
