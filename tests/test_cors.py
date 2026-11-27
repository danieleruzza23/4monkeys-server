"""Chi puo' chiamare il server da un browser (D276).

**Trovato provando, non da un test**: le pagine erano scritte, i 43 test del web
verdi, e il primo browser vero non e' riuscito a ritirare la busta — il server
non nominava nessuna origine, e il browser rifiutava da se'. Questi test stanno
qui perche' quel guasto non aveva nessuno che lo vedesse, ed era invisibile da
tutte e due le parti del ponte.

Quel che si prova non e' che il middleware c'e': e' che **senza la variabile non
passa nessuno**, che `*` non e' un modo di scriverla, e che il permesso resta
stretto a quel che il web fa davvero — guardare (D270c).
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from four_monkeys_api.app import create_app
from four_monkeys_api.config import Settings, settings_from_env

WEB = "http://localhost:3000"


def client_with(*origins: str) -> TestClient:
    app = create_app(
        settings=Settings(
            database_path=":memory:",
            google_client_id=None,
            dev_mode=True,
            web_origins=origins,
        ),
    )
    return TestClient(app)


def preflight(client: TestClient, origin: str, method: str = "GET") -> object:
    """La domanda che il browser fa **prima** della richiesta vera."""
    return client.options(
        "/me/web-session",
        headers={
            "Origin": origin,
            "Access-Control-Request-Method": method,
            "Access-Control-Request-Headers": "authorization",
        },
    )


class TestElencoPositivo:
    def test_l_origine_nominata_passa(self) -> None:
        response = preflight(client_with(WEB), WEB)

        assert response.status_code == 200
        assert response.headers["access-control-allow-origin"] == WEB

    def test_un_origine_non_nominata_non_passa(self) -> None:
        # Il caso vero: una pagina qualunque che provi a ritirare la busta dal
        # computer di chi l'ha aperta.
        response = preflight(client_with(WEB), "https://altrove.example")

        assert "access-control-allow-origin" not in response.headers

    def test_senza_la_variabile_non_passa_nessuno(self) -> None:
        # **Assente e chiuso, non assente e aperto**: e' il verso che rende il
        # giorno del deploy diverso da quello dello sviluppo.
        response = preflight(client_with(), WEB)

        assert "access-control-allow-origin" not in response.headers

    def test_la_richiesta_normale_resta_servita_senza_origine(self) -> None:
        # Il telefono non manda `Origin` e non deve accorgersi di niente: CORS
        # e' una regola dei browser, non un'autorizzazione (S1 sta altrove).
        response = client_with().delete("/me/web-session")

        assert response.status_code == 401


class TestQuantoStretto:
    def test_solo_GET_perche_da_web_si_guarda(self) -> None:
        # D270c: non c'e' il canale per scrivere. Che il gettone web non
        # autorizzerebbe comunque un PUT (D273b) non toglie valore a dirlo qui:
        # due difese, e la seconda costa una riga.
        response = preflight(client_with(WEB), WEB, method="PUT")

        # Il preflight fallisce (400) e l'elenco che il browser legge dice
        # `GET` e basta: sono i due segnali con cui il browser si ferma prima
        # di mandare la richiesta vera.
        assert response.status_code == 400
        assert response.headers["access-control-allow-methods"] == "GET"

    def test_l_header_ammesso_e_solo_quello_del_gettone(self) -> None:
        response = preflight(client_with(WEB), WEB)
        allowed = response.headers["access-control-allow-headers"].lower()

        assert "authorization" in allowed

    def test_niente_credenziali(self) -> None:
        # Il gettone sta nell'header, mai in un cookie: concedere le credenziali
        # aggiungerebbe una superficie che nessuno usa.
        response = preflight(client_with(WEB), WEB)

        assert "access-control-allow-credentials" not in response.headers


class TestPairingDaBrowser:
    """L'unica scrittura che un browser puo' chiedere (D317).

    **Trovato provando col server acceso**, come D276 prima di lui: il QR era
    scritto, i test verdi, e ogni preflight di `/web-pairing` tornava 400 con
    la pagina che diceva «il server non risponde». Il permesso di `POST` esiste
    **solo su questa rotta**: quel che si prova qui e' soprattutto che altrove
    non c'e'.
    """

    @staticmethod
    def pairing(client: TestClient, origin: str, path: str = "/web-pairing") -> object:
        return client.options(
            path,
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type",
            },
        )

    def test_il_preflight_del_pairing_passa(self) -> None:
        response = self.pairing(client_with(WEB), WEB)

        assert response.status_code == 200
        assert response.headers["access-control-allow-origin"] == WEB
        assert response.headers["access-control-allow-methods"] == "POST"
        # Il corpo e' JSON: senza questo il browser non manda la richiesta vera.
        assert "content-type" in response.headers["access-control-allow-headers"].lower()

    def test_la_POST_vera_passa_e_porta_l_origine(self) -> None:
        # Il preflight che passa non basta: se la risposta vera non nomina
        # l'origine, il browser la butta e il sintomo e' identico.
        response = client_with(WEB).post(
            "/web-pairing",
            json={"browser_pub": "x" * 43, "browser_mac": "y" * 43},
            headers={"Origin": WEB},
        )

        assert response.status_code == 201
        assert response.headers["access-control-allow-origin"] == WEB

    def test_POST_resta_chiusa_su_ogni_altra_rotta(self) -> None:
        # Il punto di tenerlo per rotta invece di allargare il middleware: una
        # pagina qualunque non deve poter **tentare** scritture altrove.
        response = self.pairing(client_with(WEB), WEB, path="/me/web-session")

        assert response.status_code == 400

    def test_un_origine_non_nominata_non_appaia(self) -> None:
        response = self.pairing(client_with(WEB), "https://altrove.example")

        assert "access-control-allow-origin" not in response.headers

    def test_senza_la_variabile_non_appaia_nessuno(self) -> None:
        response = self.pairing(client_with(), WEB)

        assert "access-control-allow-origin" not in response.headers

    def test_niente_credenziali_nemmeno_qui(self) -> None:
        response = self.pairing(client_with(WEB), WEB)

        assert "access-control-allow-credentials" not in response.headers


class TestIlTestimoneDelBrowser:
    """Le rotte del testimone (D743): `POST` e `DELETE` col gettone del browser.

    Nominate come `/web-pairing`, e per la stessa ragione: il permesso vale
    dove serve. Una `DELETE` dal browser su una rotta di account resta chiusa.
    """

    @staticmethod
    def ask(client: TestClient, origin: str, method: str, path: str = "/web-baton") -> object:
        return client.options(
            path,
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": method,
                "Access-Control-Request-Headers": "authorization, content-type",
            },
        )

    def test_chiedere_e_restituire_passano(self) -> None:
        for method in ("POST", "DELETE"):
            response = self.ask(client_with(WEB), WEB, method)
            assert response.status_code == 200, method
            assert response.headers["access-control-allow-origin"] == WEB
            assert method in response.headers["access-control-allow-methods"]
            assert "authorization" in response.headers["access-control-allow-headers"].lower()

    def test_DELETE_resta_chiusa_sulle_rotte_di_account(self) -> None:
        response = self.ask(client_with(WEB), WEB, "DELETE", path="/me/web-baton")
        assert response.status_code == 400

    def test_un_origine_non_nominata_non_chiede(self) -> None:
        response = self.ask(client_with(WEB), "https://altrove.example", "POST")
        assert "access-control-allow-origin" not in response.headers


class TestDallAmbiente:
    def test_elenco_separato_da_virgola(self) -> None:
        settings = settings_from_env(
            {"FOUR_MONKEYS_WEB_ORIGINS": "http://localhost:3000, https://4monkeys.example"}
        )

        assert settings.web_origins == (
            "http://localhost:3000",
            "https://4monkeys.example",
        )

    def test_la_barra_finale_non_fa_due_origini_diverse(self) -> None:
        # Un browser manda `Origin` senza barra: con la barra scritta nel `.env`
        # il confronto fallirebbe, e il sintomo sarebbe «il server non risponde».
        settings = settings_from_env({"FOUR_MONKEYS_WEB_ORIGINS": "http://localhost:3000/"})

        assert settings.web_origins == ("http://localhost:3000",)

    def test_variabile_assente_vuol_dire_nessuna_origine(self) -> None:
        assert settings_from_env({}).web_origins == ()

    def test_variabile_vuota_vuol_dire_nessuna_origine(self) -> None:
        assert settings_from_env({"FOUR_MONKEYS_WEB_ORIGINS": "  ,  "}).web_origins == ()

    def test_asterisco_non_e_un_origine_e_si_toglie(self) -> None:
        # Chi lo scrive voleva «tutti»: ottenere in silenzio «solo l'origine che
        # si chiama asterisco» sarebbe peggio che non fare niente.
        settings = settings_from_env({"FOUR_MONKEYS_WEB_ORIGINS": "*,http://localhost:3000"})

        assert settings.web_origins == ("http://localhost:3000",)

    def test_solo_asterisco_non_apre_niente(self) -> None:
        assert settings_from_env({"FOUR_MONKEYS_WEB_ORIGINS": "*"}).web_origins == ()
