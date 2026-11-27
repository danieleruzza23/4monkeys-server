"""Le discipline registrate, e il server che non interpreta niente (D341).

**Quel che si prova qui**: che il registro sia *pubblico* — si risponde senza
gettone, come `/catalogs`, perche' quali discipline esistono e' un dato uguale
per tutti e riferito a nessuno —, che le **quattro core non si registrino** e
che una riga storta **si salti** invece di fermare il server.
"""

from __future__ import annotations

import collections.abc as _abc
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from four_monkeys_api import disciplines
from four_monkeys_api.app import create_app
from four_monkeys_api.config import Settings
from four_monkeys_api.store import Store

#: Una voce intera, nella forma del registro.
CANYONING = "canyoning|Canyoning|#2E6DA4|water|1|5"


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


def semina() -> None:
    """Porta nel database quel che il test ha appena scritto nell'ambiente.

    **Il registro sta nel database** (D404) e l'ambiente e' il seme del primo
    avvio; qui l'ambiente lo scrive il test *dopo* che l'app e' partita, quindi
    si semina nel momento in cui quella variabile esiste.
    """
    now = datetime.now(UTC)
    disciplines.seed(STORE["it"], now)
    disciplines.seed_fields(STORE["it"], now)


def index(client: TestClient):
    """Il registro, **senza nessun `authorization`**."""
    semina()
    return client.get("/disciplines")


def test_senza_gettone_risponde(client, monkeypatch):
    """Nessun `authorization`, e il server risponde.

    Se un giorno qualcuno "sistemasse" questo endpoint aggiungendo
    `authenticated`, questa prova diventa rossa — ed e' l'unico posto che se ne
    accorgerebbe. Chiedere chi guarda direbbe chi pratica cosa (D215, D237).
    """
    monkeypatch.setenv("FOUR_MONKEYS_DISCIPLINES", CANYONING)

    response = index(client)

    assert response.status_code == 200
    assert [d["id"] for d in response.json()["disciplines"]] == ["canyoning"]


def test_registro_vuoto_non_e_un_errore(client, monkeypatch):
    """Il caso normale oggi: non ce n'e' nessuna registrata, e va bene cosi'.

    L'app ha le sue quattro dentro (D336): un registro vuoto non le toglie.
    """
    monkeypatch.setenv("FOUR_MONKEYS_DISCIPLINES", "")

    response = index(client)

    assert response.status_code == 200
    assert response.json()["disciplines"] == []


def test_i_nomi_sul_filo_sono_quelli_che_l_app_legge(client, monkeypatch):
    """`materialIcon` e `order`, non snake_case (D333).

    Sono le chiavi che `parseDisciplines` legge dall'asset: due nomi per lo
    stesso campo sarebbero due forme da tenere allineate a mano.
    """
    monkeypatch.setenv("FOUR_MONKEYS_DISCIPLINES", CANYONING)

    entry = index(client).json()["disciplines"][0]

    assert set(entry) == {"id", "name", "colour", "materialIcon", "enabled", "order"}
    assert entry["materialIcon"] == "water"
    assert entry["order"] == 5


def test_le_quattro_core_non_si_registrano(monkeypatch):
    """Sarebbe il modo di spegnere l'arrampicata dal listino (D336)."""
    for core in disciplines.CORE:
        monkeypatch.setenv("FOUR_MONKEYS_DISCIPLINES", f"{core}|Falsa|#000000|water|0|1")
        assert disciplines.seed_from_env() == []


def test_un_id_malformato_salta_la_riga(monkeypatch):
    """La stessa regex dell'app, e una riga storta non ferma il server."""
    for bad in ("Canyoning", "9canyon", "a", "via-ferrata", ""):
        monkeypatch.setenv("FOUR_MONKEYS_DISCIPLINES", f"{bad}|Nome|#2E6DA4|water,{CANYONING}")
        found = disciplines.seed_from_env()

        # La riga buona entra lo stesso: un server fermo e' peggio di una
        # disciplina in meno.
        assert [d.id for d in found] == ["canyoning"], bad


def test_un_colore_illeggibile_salta_la_riga(monkeypatch):
    """Il server non lo interpreta, ma ne verifica la forma.

    Un colore che il device non sa leggere gli farebbe scartare la voce (D336):
    annunciare quel che si sa gia' inutilizzabile e' peggio che non annunciarlo.
    """
    for bad in ("nero", "#FFF", "#GGGGGG", "2E6DA4"):
        monkeypatch.setenv("FOUR_MONKEYS_DISCIPLINES", f"ferrata|Ferrata|{bad}|water")
        assert disciplines.seed_from_env() == []


def test_un_nome_o_un_glifo_vuoto_saltano_la_riga(monkeypatch):
    monkeypatch.setenv("FOUR_MONKEYS_DISCIPLINES", "ferrata||#2E6DA4|water")
    assert disciplines.seed_from_env() == []

    monkeypatch.setenv("FOUR_MONKEYS_DISCIPLINES", "ferrata|Ferrata|#2E6DA4|")
    assert disciplines.seed_from_env() == []


def test_un_glifo_sconosciuto_passa_lo_stesso(monkeypatch):
    """**L'elenco chiuso dei glifi sta nell'app**, non qui.

    Tenerne una copia sarebbe un secondo elenco da allineare a mano: quel che
    l'app non conosce, l'app lo scarta.
    """
    monkeypatch.setenv("FOUR_MONKEYS_DISCIPLINES", "ferrata|Via ferrata|#2E6DA4|kitesurfing")

    assert [d.icon for d in disciplines.seed_from_env()] == ["kitesurfing"]


def test_una_spenta_c_e_lo_stesso(monkeypatch):
    """Sparisce dagli elenchi ma non dai dati (D333).

    Il device deve sapere che esiste per disegnare le uscite che la nominano.
    """
    monkeypatch.setenv("FOUR_MONKEYS_DISCIPLINES", "ferrata|Via ferrata|#2E6DA4|water|0")

    found = disciplines.seed_from_env()

    assert [d.id for d in found] == ["ferrata"]
    assert found[0].enabled is False


def test_l_ultima_riga_vince(monkeypatch):
    """Chi corregge una voce la riscrive in fondo."""
    monkeypatch.setenv(
        "FOUR_MONKEYS_DISCIPLINES",
        "canyoning|Vecchio|#000000|water,canyoning|Nuovo|#2E6DA4|water",
    )

    assert [d.name for d in disciplines.seed_from_env()] == ["Nuovo"]


def test_l_ordine_e_stabile(monkeypatch):
    """Due server con lo stesso registro rispondono la stessa cosa."""
    monkeypatch.setenv(
        "FOUR_MONKEYS_DISCIPLINES",
        "ferrata|Ferrata|#2E6DA4|water|1|7,canyoning|Canyoning|#2E6DA4|water|1|5",
    )

    # **A ordinare e' la lettura** (D404): si semina e si rilegge, che e' il
    # giro vero — il seme porta le voci, `published()` le mette in fila.
    store = Store()
    disciplines.seed(store, datetime.now(UTC))
    assert [d.id for d in disciplines.published(store)] == ["canyoning", "ferrata"]


def test_si_legge_anche_dal_file_env(monkeypatch, tmp_path):
    """**Se un nome compare in `.env.example`, dev'essere letto dal `.env`**
    (D327).

    Una variabile che si puo' scrivere in due posti e ne funziona uno solo non
    da' errore: da' un registro vuoto, indistinguibile da « non ce n'e' nessuna ».
    """
    monkeypatch.delenv("FOUR_MONKEYS_DISCIPLINES", raising=False)
    (tmp_path / ".env").write_text(f"FOUR_MONKEYS_DISCIPLINES={CANYONING}\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    assert [d.id for d in disciplines.seed_from_env()] == ["canyoning"]


def test_l_ambiente_vince_sul_file(monkeypatch, tmp_path):
    """Chi esporta la variabile per una prova sta scavalcando apposta."""
    (tmp_path / ".env").write_text(
        "FOUR_MONKEYS_DISCIPLINES=ferrata|Dal file|#2E6DA4|water\n", encoding="utf-8"
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("FOUR_MONKEYS_DISCIPLINES", CANYONING)

    assert [d.id for d in disciplines.seed_from_env()] == ["canyoning"]


def test_passando_env_il_file_non_si_legge(tmp_path, monkeypatch):
    """Un test descrive la sua configurazione senza che il `.env` ci finisca."""
    (tmp_path / ".env").write_text(
        "FOUR_MONKEYS_DISCIPLINES=ferrata|Dal file|#2E6DA4|water\n", encoding="utf-8"
    )
    monkeypatch.chdir(tmp_path)

    assert disciplines.seed_from_env(env={}) == []


def test_niente_resta(client, monkeypatch):
    """Nessuna riga che dica chi ha chiesto cosa (D215)."""
    monkeypatch.setenv("FOUR_MONKEYS_DISCIPLINES", CANYONING)

    index(client)
    index(client)

    # Due letture identiche: se qualcosa restasse, la seconda risponderebbe
    # diverso o la prima avrebbe scritto da qualche parte.
    assert index(client).json() == index(client).json()


# --- I campi, e l'annuncio che viaggia con l'indice (D346) -------------------

#: Una voce di campi intera: id, itinerario, uscita, capacita', stima.
CANYONING_FIELDS = (
    "canyoning|picksExistingWall;hasApproachMinutes|hasAttackWindow"
    "|comfortGrade;confidence|pitches;minPerPitchLeader;minPerPitchSecond"
)


def fields(client: TestClient, discipline_id: str = "canyoning"):
    """I campi di una disciplina, **senza nessun `authorization`**."""
    semina()
    return client.get(f"/disciplines/{discipline_id}")


def test_l_annuncio_viaggia_con_l_indice_dei_cataloghi(client, monkeypatch):
    """D346: l'app chiede l'indice, non `/disciplines` a ogni risveglio."""
    monkeypatch.setenv("FOUR_MONKEYS_DISCIPLINES", CANYONING)
    semina()

    body = client.get("/catalogs").json()

    assert [d["id"] for d in body["disciplines"]] == ["canyoning"]
    # **L'annuncio e non i campi**: l'indice va a ogni device, e i campi
    # scendono solo verso chi installa.
    assert "skillFields" not in body["disciplines"][0]


def test_la_zona_non_filtra_le_discipline(client, monkeypatch):
    """Una disciplina non sta in un posto: `?zone=` sceglie i pacchetti."""
    monkeypatch.setenv("FOUR_MONKEYS_DISCIPLINES", CANYONING)

    # Due device che guardano zone diverse devono vedere lo stesso registro, o
    # ne avrebbero due diversi senza che niente lo dica.
    everywhere = client.get("/catalogs").json()["disciplines"]
    somewhere = client.get("/catalogs", params={"zone": "grignetta"}).json()

    assert somewhere["disciplines"] == everywhere


def test_i_campi_si_chiedono_per_disciplina(client, monkeypatch):
    monkeypatch.setenv("FOUR_MONKEYS_DISCIPLINE_FIELDS", CANYONING_FIELDS)

    body = fields(client).json()

    assert body["id"] == "canyoning"
    assert body["routeFields"] == ["picksExistingWall", "hasApproachMinutes"]
    assert body["activityFields"] == ["hasAttackWindow"]
    assert body["skillFields"] == ["comfortGrade", "confidence"]
    assert body["estimate"] == {
        "kind": "pitches",
        "minPerPitchLeader": True,
        "minPerPitchSecond": True,
    }


def test_i_campi_si_chiedono_senza_gettone(client, monkeypatch):
    """Come l'indice: chiedere chi installa cosa direbbe chi pratica cosa."""
    monkeypatch.setenv("FOUR_MONKEYS_DISCIPLINE_FIELDS", CANYONING_FIELDS)

    assert fields(client).status_code == 200


def test_senza_campi_e_404_e_non_un_pacchetto_vuoto(client, monkeypatch):
    """**Un pacchetto vuoto si installerebbe** (D346).

    E il device si ritroverebbe una disciplina fra le Capacita' con un pannello
    senza caselle: il guasto che D346 chiude, rimesso dentro dal server.
    """
    monkeypatch.setenv("FOUR_MONKEYS_DISCIPLINE_FIELDS", "")

    assert fields(client).status_code == 404


def test_una_core_non_ha_un_pacchetto(client, monkeypatch):
    """Le quattro stanno nell'asset: un pacchetto le sovrascriverebbe."""
    monkeypatch.setenv(
        "FOUR_MONKEYS_DISCIPLINE_FIELDS",
        "climbing|picksExistingWall||comfortGrade|pitches",
    )

    assert fields(client, "climbing").status_code == 404


def test_una_stima_illeggibile_diventa_none(client, monkeypatch):
    """Chi non dichiara non eredita (D335): `none`, rientro a mano."""
    monkeypatch.setenv(
        "FOUR_MONKEYS_DISCIPLINE_FIELDS",
        "canyoning|picksExistingWall||comfortGrade|salti;minPerPitchLeader",
    )

    assert fields(client).json()["estimate"] == {"kind": "none"}


def test_i_campi_non_lasciano_niente(client, monkeypatch):
    """Nessuna riga che dica chi ha installato cosa (D215)."""
    monkeypatch.setenv("FOUR_MONKEYS_DISCIPLINE_FIELDS", CANYONING_FIELDS)

    assert fields(client).json() == fields(client).json()


def test_il_seme_non_riaccende_quel_che_e_stato_spento(monkeypatch):
    """**Una disciplina spenta resta spenta al riavvio** (D383, D404).

    Se il seme la riaccendesse, `withdraw` varrebbe fino al riavvio successivo:
    i device tornerebbero a vedere accesa una disciplina ritirata.
    """
    monkeypatch.setenv("FOUR_MONKEYS_DISCIPLINES", CANYONING)
    store = Store()
    assert disciplines.seed(store, datetime.now(UTC)) == 1

    assert store.withdraw_discipline("canyoning") is True

    # Il riavvio.
    assert disciplines.seed(store, datetime.now(UTC)) == 0
    assert [d.enabled for d in disciplines.published(store)] == [False]
