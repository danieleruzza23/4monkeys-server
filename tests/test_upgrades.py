"""Il controllo delle versioni (D275).

**Quel che si prova qui e' che la domanda non lasci traccia e non chieda un
gettone**: e' il secondo endpoint senza autenticazione dopo `/health`, ed e'
cosi' apposta — legare le zone scaricate a un account darebbe il registro di
chi va dove che D215 e D237 evitano.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from four_monkeys_api import catalogs, upgrades
from four_monkeys_api.app import create_app
from four_monkeys_api.config import Settings
from four_monkeys_api.store import Store


@pytest.fixture
def client() -> Iterator[TestClient]:
    store = Store()
    app = create_app(
        settings=Settings(
            database_path=":memory:",
            google_client_id="123456.apps.googleusercontent.com",
            dev_mode=False,
        ),
        store=store,
    )
    with TestClient(app) as created:
        yield created


def check(client: TestClient, installed: list[dict[str, object]]):
    """La domanda dell'avvio, **senza nessun `authorization`**."""
    return client.post("/upgrade", json={"installed": installed})


def test_senza_gettone_risponde(client):
    """**La riga che regge D275**: nessun `authorization`, e il server risponde.

    Se un giorno qualcuno "sistema" questo endpoint aggiungendo `authenticated`,
    questa prova diventa rossa — ed e' l'unico posto che se ne accorgerebbe.
    """
    response = check(client, [{"subject": "app", "version": "0.0.1"}])

    assert response.status_code == 200
    assert response.json()["upgrades"][0]["subject"] == "app"


def test_la_versione_uguale_non_e_un_aggiornamento(client):
    response = check(client, [{"subject": "app", "version": upgrades._APP}])

    assert response.json()["upgrades"] == []


def test_un_app_piu_nuova_della_pubblicata_non_e_un_avviso():
    """D917: la build di prova 1.0.3 contro la 1.0.0 pubblicata."""
    env = {"FOUR_MONKEYS_APP_VERSION": "1.0.0"}

    assert upgrades.outdated([{"subject": "app", "version": "1.0.3"}], env) == []
    assert (
        upgrades.outdated(
            [{"subject": "app", "version": "1.0.10"}], {"FOUR_MONKEYS_APP_VERSION": "1.0.9"}
        )
        == []
    )


def test_un_app_piu_vecchia_e_un_avviso():
    env = {"FOUR_MONKEYS_APP_VERSION": "1.0.10"}

    found = upgrades.outdated([{"subject": "app", "version": "1.0.9"}], env)

    assert [each.version for each in found] == ["1.0.10"]


def test_un_pacchetto_piu_nuovo_del_listino_non_e_un_avviso():
    env = {"FOUR_MONKEYS_UPGRADES": "map:IT-25:3"}

    assert upgrades.outdated([{"subject": "map", "version": "4", "zone": "IT-25"}], env) == []


def test_una_versione_non_numerica_si_confronta_per_uguaglianza():
    assert upgrades._is_older("beta", "1.0.0")
    assert not upgrades._is_older("1.0", "1.0.0")


def test_una_zona_senza_pacchetto_non_produce_avvisi():
    """Assente vuol dire "niente da aggiornare", non "sconosciuto"."""
    found = upgrades.outdated(
        [{"subject": "map", "version": "3", "zone": "IT-25"}],
        env={},
    )

    assert found == []


def test_il_listino_arriva_dall_ambiente():
    """Come `refuges.py` (D196): si aggiorna senza rilasciare una versione."""
    found = upgrades.outdated(
        [{"subject": "map", "version": "2", "zone": "IT-25"}],
        env={"FOUR_MONKEYS_UPGRADES": "map:IT-25:3"},
    )

    assert [(each.subject, each.zone, each.version) for each in found] == [("map", "IT-25", "3")]


def test_il_dettaglio_distingue_due_pacchetti_della_stessa_zona():
    """Gli itinerari di arrampicata non sono quelli di skialp."""
    env = {
        "FOUR_MONKEYS_UPGRADES": ("catalog:IT-25:routes-climbing:7,catalog:IT-25:routes-skialp:2")
    }

    found = upgrades.outdated(
        [
            {
                "subject": "catalog",
                "version": "7",
                "zone": "IT-25",
                "detail": "routes-climbing",
            },
            {
                "subject": "catalog",
                "version": "1",
                "zone": "IT-25",
                "detail": "routes-skialp",
            },
        ],
        env=env,
    )

    # Solo lo skialp e' vecchio: l'arrampicata e' gia' alla 7.
    assert [each.detail for each in found] == ["routes-skialp"]


def test_una_riga_storta_nel_listino_non_toglie_le_altre():
    """Salta invece di sollevare, come `refuges.py`."""
    env = {"FOUR_MONKEYS_UPGRADES": "questa-non-ha-senso,map:IT-25:3,,x:y"}

    found = upgrades.outdated(
        [{"subject": "map", "version": "1", "zone": "IT-25"}],
        env=env,
    )

    assert len(found) == 1


def test_un_soggetto_sconosciuto_si_salta(client):
    """Un'app piu' nuova che chiede di una cosa che questo server non pubblica.

    **Non e' un 422**: far fallire tutto il giro toglierebbe l'avviso anche
    sulle cose che il server sa confrontare, ed e' esattamente il caso in cui
    l'app e' avanti e la richiesta serve di piu'.
    """
    response = check(
        client,
        [
            {"subject": "qualcosa-di-nuovo", "version": "1"},
            {"subject": "app", "version": "0.0.1"},
        ],
    )

    assert response.status_code == 200
    assert [each["subject"] for each in response.json()["upgrades"]] == ["app"]


def test_il_byte_viaggia_dove_c_e():
    """300 MB e 40 KB sono due decisioni diverse, con una tacca di rete."""
    found = upgrades.outdated(
        [{"subject": "map", "version": "1", "zone": "IT-25"}],
        env={"FOUR_MONKEYS_UPGRADES": "map:IT-25:3:9321597"},
    )

    assert found[0].bytes_ == 9321597


def test_niente_resta_sul_server(client):
    """**La domanda non si trattiene** (D275).

    Non c'e' una tabella da guardare, quindi si prova quel che si puo': la
    stessa domanda fatta due volte da' la stessa risposta, e nessuna riga del
    quadro diagnostico cresce. Se un giorno qualcuno memorizzasse le richieste,
    servirebbe una tabella — e questa prova non basterebbe a trovarlo.
    """
    installed = [{"subject": "map", "version": "1", "zone": "IT-25"}]

    first = check(client, installed).json()
    second = check(client, installed).json()

    assert first == second


def test_una_richiesta_enorme_e_rifiutata(client):
    """Un tetto: senza, una richiesta sola farebbe lavorare il server a vuoto."""
    response = check(
        client,
        [{"subject": "map", "version": "1", "zone": f"IT-{n}"} for n in range(400)],
    )

    assert response.status_code == 422


# --- il catalogo dell'attrezzatura (D303) ---------------------------------


def test_il_catalogo_attrezzatura_e_un_soggetto_suo():
    """`gear` si confronta come gli altri, con la sua zona convenzionale.

    **Non e' un `catalog` con la zona vuota** (D303): un casco e' un casco
    ovunque, e riusare `catalog` metterebbe due significati nella stessa
    colonna — quello per zona e quello globale — senza che il listino sappia
    piu' quale dei due sta leggendo.
    """
    env = {"FOUR_MONKEYS_UPGRADES": f"gear:{upgrades.GEAR_ZONE}:4:41234"}

    found = upgrades.outdated(
        [{"subject": "gear", "version": "1", "zone": upgrades.GEAR_ZONE}],
        env=env,
    )

    assert len(found) == 1
    assert found[0].subject == "gear"
    assert found[0].version == "4"
    assert found[0].bytes_ == 41234


def test_il_catalogo_gia_aggiornato_non_e_un_avviso():
    """La stessa versione non produce niente: e' l'uguaglianza di D275."""
    env = {"FOUR_MONKEYS_UPGRADES": f"gear:{upgrades.GEAR_ZONE}:4"}

    found = upgrades.outdated(
        [{"subject": "gear", "version": "4", "zone": upgrades.GEAR_ZONE}],
        env=env,
    )

    assert found == []


def test_il_catalogo_attrezzatura_non_si_confonde_con_quelli_di_zona():
    """**Due soggetti, due chiavi.**

    Pubblicare il catalogo degli itinerari di una zona non deve far risultare
    vecchio il catalogo dell'attrezzatura, ne' viceversa: senza soggetti
    distinti la stessa chiave servirebbe due cose diverse.
    """
    env = {"FOUR_MONKEYS_UPGRADES": "catalog:IT-25:routes-climbing:7"}

    found = upgrades.outdated(
        [{"subject": "gear", "version": "1", "zone": upgrades.GEAR_ZONE}],
        env=env,
    )

    assert found == []


def test_il_catalogo_attrezzatura_passa_senza_gettone(client):
    """Vale anche per `gear` quel che vale per gli altri (D275): niente auth."""
    response = check(
        client,
        [{"subject": "gear", "version": "1", "zone": upgrades.GEAR_ZONE}],
    )

    assert response.status_code == 200


def test_il_set_di_icone_invecchia_come_il_catalogo():
    """**`icons` e' un soggetto suo** (D328): stessa zona di `gear`, chiave diversa."""
    env = {"FOUR_MONKEYS_UPGRADES": "icons:global:equip:v2"}
    installed = [
        {
            "subject": "icons",
            "version": "v1",
            "zone": "global",
            "detail": "equip",
        }
    ]

    found = upgrades.outdated(installed, env)

    assert [(p.subject, p.version) for p in found] == [("icons", "v2")]


def test_il_set_aggiornato_non_si_ripropone():
    """Stessa versione = niente da aggiornare, come per ogni altro soggetto."""
    env = {"FOUR_MONKEYS_UPGRADES": "icons:global:equip:v2"}
    installed = [{"subject": "icons", "version": "v2", "zone": "global", "detail": "equip"}]

    assert upgrades.outdated(installed, env) == []


def test_uno_stile_non_invecchia_un_altro():
    """**Lo stile sta nel dettaglio**, e la chiave e' a tre pezzi (D328c).

    Chi ha `equip` non deve sentirsi dire che e' vecchio perche' e' uscito
    un `outline`: sono due set, non due versioni dello stesso.
    """
    env = {"FOUR_MONKEYS_UPGRADES": "icons:global:outline:v9"}
    installed = [{"subject": "icons", "version": "v1", "zone": "global", "detail": "equip"}]

    assert upgrades.outdated(installed, env) == []


def test_il_set_e_il_catalogo_non_si_coprono():
    """**Stessa zona, soggetto diverso**: `gear` e `icons` restano due voci (D305d)."""
    env = {"FOUR_MONKEYS_UPGRADES": "gear:global:5,icons:global:equip:v2"}
    installed = [
        {"subject": "gear", "version": "4", "zone": "global"},
        {"subject": "icons", "version": "v1", "zone": "global", "detail": "equip"},
    ]

    found = upgrades.outdated(installed, env)

    assert sorted(p.subject for p in found) == ["gear", "icons"]


# -- D647: il listino della console accende l'avviso -------------------------

SHA = "a" * 64


def _publish(client: TestClient, zone: str, kind: str, detail: str | None, version: str) -> None:
    store: Store = client.app.state.test_store  # type: ignore[attr-defined]
    store.publish_package(
        {
            "zone": zone,
            "kind": kind,
            "detail": detail,
            "version": version,
            "url": "https://esempio.invalid/p.zip",
            "sha256": SHA,
            "bytes": 1200,
        },
        by=None,
        now=datetime.now(UTC),
    )


@pytest.fixture
def listed() -> Iterator[TestClient]:
    store = Store()
    app = create_app(
        settings=Settings(
            database_path=":memory:",
            google_client_id="123456.apps.googleusercontent.com",
            dev_mode=False,
        ),
        store=store,
    )
    app.state.test_store = store
    with TestClient(app) as created:
        yield created


@pytest.mark.parametrize(
    ("kind", "zone", "detail", "subject", "declared"),
    [
        ("styles", "global", "cut", "styles", "cut"),
        ("icons", "global", None, "icons", "equip"),
        ("gear", "global", None, "gear", None),
        ("maps", "IT-25", "maps-base", "map", "maps-base"),
        ("shelters", "IT-25", "shelters-refuge", "catalog", "shelters-refuge"),
        ("routes", "IT-25", "routes-climbing", "catalog", "routes-climbing"),
    ],
)
def test_una_voce_ripubblicata_dalla_console_e_un_avviso(
    listed, kind, zone, detail, subject, declared
):
    _publish(listed, zone, kind, detail, "2")
    installed = {"subject": subject, "version": "1", "zone": zone, "detail": declared}

    response = check(listed, [installed])

    assert response.status_code == 200
    found = response.json()["upgrades"]
    assert [(u["subject"], u["version"], u["zone"], u["detail"]) for u in found] == [
        (subject, "2", zone, declared)
    ]

    # Scaricata la versione nuova, l'avviso sparisce.
    assert check(listed, [{**installed, "version": "2"}]).json()["upgrades"] == []


def test_il_listino_vince_sull_ambiente(monkeypatch):
    monkeypatch.setenv("FOUR_MONKEYS_UPGRADES", "styles:global:cut:3")
    package = catalogs.Package(
        zone="global", kind="styles", version="4", url="https://x.invalid", sha256=SHA, detail="cut"
    )
    installed = [{"subject": "styles", "version": "3", "zone": "global", "detail": "cut"}]

    found = upgrades.outdated(installed, listed=[package])

    assert [p.version for p in found] == ["4"]


def test_la_vetrina_non_e_un_soggetto():
    package = catalogs.Package(
        zone="global", kind="showcase", version="2", url="https://x.invalid", sha256=SHA
    )
    assert upgrades.from_package(package) is None


def test_classic_si_legge_equip_da_tutti_e_due_i_lati():
    """D766: un telefono con l'app vecchia dichiara `classic`, un listino non
    ripubblicato lo annuncia; tutt'e due sono `equip`, e l'avviso non tace."""
    old_phone = [{"subject": "icons", "version": "v1", "zone": "global", "detail": "classic"}]
    found = upgrades.outdated(old_phone, env={"FOUR_MONKEYS_UPGRADES": "icons:global:equip:v2"})
    assert [(item.detail, item.version) for item in found] == [("equip", "v2")]

    new_phone = [{"subject": "icons", "version": "v1", "zone": "global", "detail": "equip"}]
    found = upgrades.outdated(new_phone, env={"FOUR_MONKEYS_UPGRADES": "icons:global:classic:v2"})
    assert [(item.detail, item.version) for item in found] == [("equip", "v2")]


def test_equip_e_target_si_aggiornano_ognuno_per_conto_suo():
    """D766: due set di icone, due voci; quello aggiornato non trascina l'altro."""
    env = {"FOUR_MONKEYS_UPGRADES": "icons:global:equip:v2,icons:global:target:v1"}
    installed = [
        {"subject": "icons", "version": "v1", "zone": "global", "detail": "equip"},
        {"subject": "icons", "version": "v1", "zone": "global", "detail": "target"},
    ]
    found = upgrades.outdated(installed, env=env)
    assert [(item.detail, item.version) for item in found] == [("equip", "v2")]
