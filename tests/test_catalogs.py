"""L'indice dei pacchetti pubblicati (D272).

**Quel che si prova qui e' che l'indice sia *pubblico* e *verificabile***: si
risponde senza gettone — un catalogo pubblico e' pubblico, ed e' l'unica cosa
senza autenticazione oltre a `/health` e `/upgrade` (S1) — e ogni voce porta la
sua impronta, o il device non potrebbe verificare niente prima di importare.

Le voci **non hanno niente che punti a un utente**, come `crowding_plans`
(D215): l'indice si legge, non registra chi ha chiesto cosa.
"""

from __future__ import annotations

import collections.abc as _abc
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from four_monkeys_api import catalogs
from four_monkeys_api.app import create_app
from four_monkeys_api.config import Settings
from four_monkeys_api.store import Store

#: Un'impronta valida: 64 cifre esadecimali.
SHA = "f310bd0413e2e4512b27f4046d418664e8e1d3bf31603c2a70e23de06c167e4d"

#: Una voce intera, nella forma del listino.
GRIGNETTA = f"IT-25|maps||3|9321597|https://esempio.invalid/it-25.pmtiles|{SHA}"


#: Lo `Store` dell'app sotto prova: i test seminano qui.
STORE: dict[str, Store] = {}


@pytest.fixture
def client() -> _abc.Iterator[TestClient]:
    store = Store()
    STORE["it"] = store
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


def index(client: TestClient, listino: str, zone: str | None = None):
    """L'indice, **senza nessun `authorization`**.

    **Semina prima di chiedere** (D404): il listino sta nel database e
    l'ambiente e' il seme del primo avvio, ma qui l'app e' gia' partita —
    quindi si semina qui, che e' il momento in cui il listino di questa prova
    esiste. Prova la stessa cosa di prima: cosa risponde l'indice dato un
    listino.

    **Il listino arriva come argomento e non dall'ambiente**, o la prova
    dipenderebbe dal `.env` della macchina che la esegue: quel file e' vero,
    cambia quando qualcuno pubblica davvero un pacchetto, e una voce in piu'
    li' dentro tingerebbe di rosso prove che non c'entrano niente. E' gia'
    successo.
    """
    catalogs.seed(STORE["it"], datetime.now(UTC), {"FOUR_MONKEYS_CATALOGS": listino})
    params = {"zone": zone} if zone else None
    return client.get("/catalogs", params=params)


def test_senza_gettone_risponde(client):
    """**La riga che regge D272d**: nessun `authorization`, e il server risponde.

    Se un giorno qualcuno "sistemasse" questo endpoint aggiungendo
    `authenticated`, questa prova diventa rossa — ed e' l'unico posto che se ne
    accorgerebbe.
    """
    response = index(client, GRIGNETTA)

    assert response.status_code == 200
    assert response.json()["packages"][0]["zone"] == "IT-25"


def test_ogni_voce_porta_la_sua_impronta(client):
    """**Senza impronta il device non puo' verificare** (D272c).

    Un catalogo scaricato entra nel database dell'app: chi controlla lo storage
    deciderebbe cosa c'e' dentro i telefoni.
    """
    package = index(client, GRIGNETTA).json()["packages"][0]

    assert package["sha256"] == SHA
    assert package["url"].startswith("https://")


def test_una_voce_senza_impronta_non_si_annuncia():
    """Una riga che non si puo' verificare **non entra nell'indice**.

    Non e' un dettaglio di validazione: se una voce senza impronta passasse,
    la verifica di D272c diventerebbe facoltativa — e una difesa facoltativa
    non e' una difesa.
    """
    env = {"FOUR_MONKEYS_CATALOGS": "IT-25|maps||3|9321597|https://esempio.invalid/x.pmtiles|"}

    assert catalogs.seed_from_env(env) == []


def test_un_impronta_storta_non_si_annuncia():
    """Nemmeno una che **sembra** un'impronta: la forma si controlla."""
    env = {
        "FOUR_MONKEYS_CATALOGS": "IT-25|maps||3|9321597|https://esempio.invalid/x.pmtiles|non-una-impronta"
    }

    assert catalogs.seed_from_env(env) == []


def test_solo_https():
    """Un `http://` nel listino e' una svista che nessuno vedrebbe.

    L'impronta dice che i byte sono quelli attesi, **non** che nessuno abbia
    guardato quali zone si scaricano — e quelle dicono dove uno va (D215).
    """
    env = {"FOUR_MONKEYS_CATALOGS": f"IT-25|maps||3|9321597|http://esempio.invalid/x.pmtiles|{SHA}"}

    assert catalogs.seed_from_env(env) == []


def test_un_tipo_sconosciuto_si_salta():
    """I tipi sono quelli di `PackageKind` (D271) piu' `gear` (D303)."""
    env = {"FOUR_MONKEYS_CATALOGS": f"IT-25|canzoni||3|10|https://esempio.invalid/x|{SHA}"}

    assert catalogs.seed_from_env(env) == []


def test_una_riga_storta_non_toglie_le_altre():
    """**Si salta invece di sollevare**, come `refuges.py` e `upgrades.py`.

    Un server fermo e' peggio di un pacchetto in meno.
    """
    env = {"FOUR_MONKEYS_CATALOGS": f"riga-senza-senso,{GRIGNETTA}"}

    found = catalogs.seed_from_env(env)

    assert len(found) == 1
    assert found[0].zone == "IT-25"


def test_l_indice_si_puo_chiedere_per_zona(client):
    """La schermata Database si sceglie **una zona alla volta** (D271)."""
    other = f"IT-34|maps||1|500|https://esempio.invalid/it-34.pmtiles|{SHA}"
    packages = index(client, f"{GRIGNETTA},{other}", zone="IT-25").json()["packages"]

    assert len(packages) == 1
    assert packages[0]["zone"] == "IT-25"


def test_il_catalogo_attrezzatura_sta_nell_indice(client):
    """`gear` si pubblica come gli altri, con la sua zona convenzionale (D303)."""
    gear = f"{catalogs.GEAR_ZONE}|gear||4|41234|https://esempio.invalid/gear.json|{SHA}"
    package = index(client, gear).json()["packages"][0]

    assert package["kind"] == "gear"
    assert package["zone"] == catalogs.GEAR_ZONE


def test_il_set_di_icone_sta_nell_indice(client):
    """`icons` e' il quinto tipo di pacchetto (D310), pubblicato come gli altri."""
    icons = f"{catalogs.GEAR_ZONE}|icons||1|82345|https://esempio.invalid/icons.zip|{SHA}"
    package = index(client, icons).json()["packages"][0]

    assert package["kind"] == "icons"
    assert package["zone"] == catalogs.GEAR_ZONE


def test_le_immagini_delle_vetrine_stanno_nell_indice(client):
    """`showcase` e' il sesto tipo di pacchetto (D443), pubblicato come gli altri.

    **Zona convenzionale come `gear` e `icons`**: una vetrina e' la stessa
    ovunque, e metterla fra le zone la farebbe scaricare una volta per zona.
    """
    images = f"{catalogs.GEAR_ZONE}|showcase||3|91234|https://esempio.invalid/showcase.zip|{SHA}"
    package = index(client, images).json()["packages"][0]

    assert package["kind"] == "showcase"
    assert package["zone"] == catalogs.GEAR_ZONE


def test_le_icone_non_si_confondono_col_catalogo_attrezzatura(client):
    """**Zona uguale, tipo diverso**: due voci, non una che copre l'altra.

    Le icone dicono *come si disegna*, il catalogo *cosa esiste* (D305d): un
    pacchetto che ne portasse due sarebbe due cose con un nome solo. Condividono
    `GEAR_ZONE`, quindi se la chiave non tenesse conto del tipo una delle due
    sparirebbe dall'indice senza che niente lo dica.
    """
    gear = f"{catalogs.GEAR_ZONE}|gear||4|41234|https://esempio.invalid/gear.json|{SHA}"
    icons = f"{catalogs.GEAR_ZONE}|icons||1|82345|https://esempio.invalid/icons.zip|{SHA}"
    packages = index(client, f"{gear},{icons}").json()["packages"]

    assert {package["kind"] for package in packages} == {"gear", "icons"}


def test_l_indice_non_nomina_nessun_utente(client):
    """**Nessuna colonna che punti a un utente** (D272), come `crowding_plans`.

    Se un giorno servisse sapere chi ha scaricato cosa, sarebbe il registro di
    chi va dove che D215 e D237 esistono per evitare: non si aggiunge.
    """
    package = index(client, GRIGNETTA).json()["packages"][0]

    for forbidden in ("user", "user_id", "account", "tag", "email", "device"):
        assert forbidden not in package


def test_la_stessa_domanda_da_la_stessa_risposta(client):
    """**Niente resta**: l'indice si legge, non registra chi ha chiesto."""
    assert index(client, GRIGNETTA).json() == index(client, GRIGNETTA).json()


def test_l_ordine_non_dipende_da_come_e_scritto_il_listino():
    """Due server con lo stesso listino rispondono la stessa cosa."""
    other = f"IT-34|maps||1|500|https://esempio.invalid/it-34.pmtiles|{SHA}"

    forward = catalogs.seed_from_env({"FOUR_MONKEYS_CATALOGS": f"{GRIGNETTA},{other}"})
    backward = catalogs.seed_from_env({"FOUR_MONKEYS_CATALOGS": f"{other},{GRIGNETTA}"})

    # **A ordinare e' la lettura, non il seme** (D404): il seme porta le voci,
    # `published()` le mette in fila. Qui si confronta l'insieme, e che la fila
    # sia stabile lo prova `test_l_ordine_e_stabile` leggendo dal database.
    assert {p.zone for p in forward} == {p.zone for p in backward}


def test_una_voce_corretta_sostituisce_la_vecchia():
    """A parita' di chiave vince **l'ultima riga**: si corregge in fondo."""
    fixed = f"IT-25|maps||4|9400000|https://esempio.invalid/it-25.pmtiles|{SHA}"

    found = catalogs.seed_from_env({"FOUR_MONKEYS_CATALOGS": f"{GRIGNETTA},{fixed}"})

    assert len(found) == 1
    assert found[0].version == "4"


def test_il_listino_si_legge_anche_dal_file_env(tmp_path, monkeypatch):
    """**Scriverlo in `.env` funziona**, non da' silenziosamente un listino vuoto.

    Una variabile che si puo' scrivere in due posti e ne funziona uno solo non
    da' errore: da' zero pacchetti, indistinguibile da « non c'e' niente
    pubblicato ». Prima leggeva solo `os.environ` (D327).
    """
    (tmp_path / ".env").write_text(f"FOUR_MONKEYS_CATALOGS={GRIGNETTA}\n", encoding="utf-8")
    monkeypatch.delenv("FOUR_MONKEYS_CATALOGS", raising=False)
    monkeypatch.chdir(tmp_path)

    assert [p.zone for p in catalogs.seed_from_env()] == ["IT-25"]


def test_l_ambiente_vince_sul_file_env(tmp_path, monkeypatch):
    """Chi esporta la variabile per una prova **sta scavalcando apposta**."""
    (tmp_path / ".env").write_text(f"FOUR_MONKEYS_CATALOGS={GRIGNETTA}\n", encoding="utf-8")
    other = f"IT-34|maps||1|500|https://esempio.invalid/it-34.pmtiles|{SHA}"
    monkeypatch.setenv("FOUR_MONKEYS_CATALOGS", other)
    monkeypatch.chdir(tmp_path)

    assert [p.zone for p in catalogs.seed_from_env()] == ["IT-34"]


def test_il_seme_non_rimette_in_piedi_quel_che_e_stato_ritirato(monkeypatch):
    """**Il guasto che D403 e D404 esistono per evitare.**

    Si semina, si ritira una voce, si riavvia: se tornasse, un ritiro varrebbe
    fino al riavvio successivo — e nel frattempo l'Admin ha creduto di averlo
    fatto. Qui il listino ne tiene **due**, cosi' toglierne una non svuota la
    tabella: e' il caso normale, e quello che conta.
    """
    other = f"IT-34|maps||1|500|https://esempio.invalid/it-34.pmtiles|{SHA}"
    monkeypatch.setenv("FOUR_MONKEYS_CATALOGS", f"{GRIGNETTA},{other}")
    store = Store()
    assert catalogs.seed(store, datetime.now(UTC)) == 2

    assert store.withdraw_package(zone="IT-25", kind="maps", detail=None) is True

    # Il riavvio.
    assert catalogs.seed(store, datetime.now(UTC)) == 0
    assert [p.zone for p in catalogs.published(store)] == ["IT-34"]


def test_svuotato_del_tutto_il_seme_torna_a_parlare(monkeypatch):
    """Il caso limite dichiarato di D403, e **qui morde piu' che sui rifugi**.

    Un pacchetto **si cancella** (non si spegne come una disciplina, D383),
    quindi ritirando l'ultimo la tabella resta vuota — e a tabella vuota il seme
    parla di nuovo. Chi ritira tutto e riavvia se li ritrova.

    Non e' un difetto ma il prezzo della condizione «se e' vuota»: un secondo
    stato («gia' seminato») sarebbe una riga in piu' da tenere allineata per un
    caso che si presenta togliendo **tutto** il listino. Vale la pena saperlo, e
    questo test e' dove sta scritto.
    """
    monkeypatch.setenv("FOUR_MONKEYS_CATALOGS", GRIGNETTA)
    store = Store()
    catalogs.seed(store, datetime.now(UTC))
    store.withdraw_package(zone="IT-25", kind="maps", detail=None)

    assert catalogs.seed(store, datetime.now(UTC)) == 1
