"""I byte delle immagini della Vetrina (D455b).

**I byte vengono da noi** e non dal sito di chi pubblica: un URL verso un terzo
porterebbe l'IP di chi guarda a quell'host, e il vincolo di D412 non e' che il
nostro server non conti chi guarda, e' che **nessuno** lo faccia (D443b).
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from four_monkeys_api.app import create_app
from four_monkeys_api.config import Settings
from four_monkeys_api.showcase import BadImageName, check_image_name
from four_monkeys_api.store import Store


@pytest.fixture
def immagini(tmp_path: Path) -> Path:
    """Una cartella con dentro una copertina, come dopo una pubblicazione."""
    (tmp_path / "copertina.jpg").write_bytes(b"\xff\xd8\xff\xe0 finti byte jpeg")
    return tmp_path


@pytest.fixture
def client(immagini: Path) -> TestClient:
    settings = Settings(
        database_path=":memory:",
        google_client_id=None,
        dev_mode=False,
        showcase_images_path=str(immagini),
    )
    return TestClient(create_app(store=Store(), settings=settings))


class TestUnImmagineSiScarica:
    def test_i_byte_arrivano(self, client: TestClient) -> None:
        risposta = client.get("/showcase/images/copertina.jpg")
        assert risposta.status_code == 200
        assert risposta.content.startswith(b"\xff\xd8\xff")

    def test_non_vuole_nessun_gettone(self, client: TestClient) -> None:
        """Pubblica quanto la voce che la mostra (D441a): chiedere chi la
        guarda direbbe cosa interessa a chi."""
        risposta = client.get("/showcase/images/copertina.jpg")
        assert risposta.status_code == 200

    def test_quel_che_non_c_e_e_404(self, client: TestClient) -> None:
        assert client.get("/showcase/images/mai-vista.jpg").status_code == 404


class TestIlNomeNonPortaFuoriDallaCartella:
    """**Il nome finisce in un `join`**, e senza controllo la rotta servirebbe
    qualunque file il processo sappia leggere.

    **`.` e `..` da soli non sono in questo elenco**: il client HTTP li risolve
    nel percorso *prima di spedire*, quindi `/showcase/images/..` diventa
    `/showcase` e non arriva mai qui. Che vengano rifiutati si prova su
    `check_image_name`, dove la domanda si pone davvero — un test che passasse
    da HTTP proverebbe il client, non il server.
    """

    @pytest.mark.parametrize(
        "nome",
        [
            "../4monkeys.sqlite3",
            "../../etc/passwd",
            "..%2F4monkeys.sqlite3",
            "sotto/copertina.jpg",
            r"..\4monkeys.sqlite3",
            "C:copertina.jpg",
        ],
    )
    def test_un_nome_che_esce_non_serve_niente(self, client: TestClient, nome: str) -> None:
        assert client.get(f"/showcase/images/{nome}").status_code == 404

    def test_un_database_accanto_alle_immagini_non_esce(
        self, client: TestClient, immagini: Path
    ) -> None:
        """Anche **dentro** la cartella si serve solo cio' che e' un'immagine:
        l'estensione e' un elenco positivo, non una lista di esclusioni."""
        (immagini / "4monkeys.sqlite3").write_bytes(b"SQLite format 3\x00")
        assert client.get("/showcase/images/4monkeys.sqlite3").status_code == 404


class TestSenzaCartellaDichiarata:
    def test_non_si_serve_niente(self) -> None:
        """Vuoto vuol dire **nessuna immagine**, non una cartella di ripiego."""
        settings = Settings(database_path=":memory:", google_client_id=None, dev_mode=False)
        client = TestClient(create_app(store=Store(), settings=settings))
        assert client.get("/showcase/images/copertina.jpg").status_code == 404


class TestLaRegolaDelNome:
    """Si prova anche **sotto la rotta**: e' una regola del dominio, e chi la
    chiamera' domani (un export, un altro server) non passa da HTTP."""

    def test_un_nome_normale_passa(self) -> None:
        assert check_image_name("copertina.jpg") == "copertina.jpg"
        assert check_image_name("  logo.PNG  ") == "logo.PNG"

    @pytest.mark.parametrize(
        "nome",
        ["", "   ", "..", ".", "a/b.jpg", r"a\b.jpg", "C:x.jpg", ".jpg", "note.txt"],
    )
    def test_quel_che_non_e_un_nome_si_rifiuta(self, nome: str) -> None:
        with pytest.raises(BadImageName):
            check_image_name(nome)

    def test_niente_svg(self) -> None:
        """Un SVG e' un documento che si esegue, e questi file arrivano da chi
        vende (D443)."""
        with pytest.raises(BadImageName):
            check_image_name("logo.svg")
