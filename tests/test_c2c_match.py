"""Doppioni da altre fonti (D918, regola D903): sicuro, dubbio, nessuno."""

from four_monkeys_api.c2c_import import Converted
from four_monkeys_api.c2c_match import Match, ZoneRoute, match, normalize


def via(rid, place, wall, name, top=None, aspect=None, c2c=False):
    return ZoneRoute(
        route_id=rid, place=place, wall=wall, name=name, top=top, aspect=aspect, has_c2c=c2c
    )


def conv(place="Grignetta", wall="Torre Cecilia", top=2100.0, aspect="SE"):
    return Converted(place=place, wall=wall, aspect=aspect, route={"quotaMassima": top})


def test_normalize() -> None:
    assert normalize("  Via  Cassin–Ratti (Sperone) ") == "via cassin ratti sperone"
    assert normalize("Gübelin") == "gubelin"


def test_stessa_via_da_altra_fonte_e_sicura() -> None:
    m = match(
        conv(), "Via Cassin", [via("Z:1", "Grignetta", "Torre Cecilia", "Via Cassin", 2110, "S")]
    )
    assert m == Match(kind="sure", route_id="Z:1", label="Grignetta › Torre Cecilia › Via Cassin")


def test_quota_troppo_diversa_non_e_sicura() -> None:
    m = match(conv(), "Via Cassin", [via("Z:1", "Grignetta", "Torre Cecilia", "Via Cassin", 2300)])
    assert m.kind == "doubt"


def test_nome_simile_e_dubbio() -> None:
    m = match(conv(), "Via Cassin Rat", [via("Z:1", "Grignetta", "Torre Cecilia", "Cassin-Ratti")])
    assert m.kind == "doubt" and m.route_id == "Z:1"


def test_gia_col_link_c2c_non_si_confronta() -> None:
    m = match(
        conv(), "Via Cassin", [via("Z:1", "Grignetta", "Torre Cecilia", "Via Cassin", c2c=True)]
    )
    assert m.kind is None


def test_due_sicure_diventano_dubbio() -> None:
    routes = [
        via("Z:1", "Grignetta", "Torre Cecilia", "Via Cassin"),
        via("Z:2", "Grignetta", "Torre Cecilia", "Via Cassin"),
    ]
    assert match(conv(), "Via Cassin", routes).kind == "doubt"


def test_alpinismo_confronta_la_parete() -> None:
    m = match(
        conv(place="Hochalmspitze", wall="Hochalmspitze – Traumfänger", aspect="S", top=3360.0),
        "Traumfänger",
        [via("Z:9", "Hochalmspitze", "Hochalmspitze – Traumfänger", "Sud", 3360)],
    )
    assert m.kind == "sure"


def test_niente_di_simile() -> None:
    m = match(conv(), "Direttissima", [via("Z:1", "Grignetta", "Torre Cecilia", "Via Cassin")])
    assert m.kind is None


def test_via_iniziale_ignorata_e_parete_uguale_vale_come_luogo() -> None:
    m = match(
        conv(place="Provincia di Savona"),
        "Oppio",
        [via("Z:1", "Finale Ligure", "Torre Cecilia", "Via Oppio")],
    )
    assert m.kind == "sure" and m.route_id == "Z:1"


def test_parete_contenuta_vale_come_luogo() -> None:
    m = match(
        conv(place="Provincia di Savona", wall="Bric Pianarella - Paretone"),
        "Via Aubry",
        [via("Z:1", "Finale Ligure", "Bric Pianarella", "Aubry")],
    )
    assert m.kind == "sure"


def test_parete_di_tre_lettere_non_e_contenimento() -> None:
    m = match(
        conv(place="Provincia di Savona", wall="Rocca Sud"),
        "Via Aubry",
        [via("Z:1", "Finale Ligure", "Sud", "Aubry")],
    )
    assert m.kind is None
