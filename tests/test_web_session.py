"""La busta della sessione web: il server la porta e non la apre (D270, D315).

Qui non si prova che gli endpoint rispondono 200. Si prova la **promessa** su
cui D270 regge — che il server sia un corriere e non un lettore, e che dopo
un'ora non resti niente. Se questi test diventassero verdi con una busta
leggibile o sopravvissuta, l'eccezione di ADR 0002 non sarebbe piu' difendibile.
"""

from __future__ import annotations

from base64 import b64encode
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from four_monkeys_api.app import create_app
from four_monkeys_api.auth import AuthError, GoogleIdentity
from four_monkeys_api.config import Settings
from four_monkeys_api.store import WEB_PAIRING_TTL, WEB_SNAPSHOT_TTL, Store
from four_monkeys_api.sweeper import Sweeper

CLIENT_ID = "123456.apps.googleusercontent.com"
NOW = datetime(2026, 7, 31, 8, 0, tzinfo=UTC)


class FakeGoogle:
    """Google che dice quel che gli si fa dire, senza toccare la rete."""

    def __init__(self) -> None:
        self.by_token: dict[str, GoogleIdentity] = {}

    def add(self, id_token: str, email: str) -> None:
        self.by_token[id_token] = GoogleIdentity(
            email=email,
            email_verified=True,
            audience=CLIENT_ID,
            issuer="https://accounts.google.com",
            expires_at=NOW + timedelta(minutes=30),
        )

    def verify(self, id_token: str) -> GoogleIdentity:
        identity = self.by_token.get(id_token)
        if identity is None:
            raise AuthError("token sconosciuto")
        return identity


@pytest.fixture
def google() -> FakeGoogle:
    return FakeGoogle()


@pytest.fixture
def store() -> Store:
    created = Store()
    yield created
    created.close()


@pytest.fixture
def client(store: Store, google: FakeGoogle) -> TestClient:
    app = create_app(
        settings=Settings(database_path=":memory:", google_client_id=CLIENT_ID, dev_mode=True),
        store=store,
        verifier=google,
        now=lambda: NOW,
    )
    with TestClient(app, client=("127.0.0.1", 50000)) as created:
        yield created


def sign_in(client: TestClient, google: FakeGoogle, email: str) -> dict[str, str]:
    google.add(f"id-{email}", email)
    response = client.post("/auth/google", json={"id_token": f"id-{email}"})
    assert response.status_code == 200
    return response.json()


def bearer(session: dict[str, str]) -> dict[str, str]:
    return {"Authorization": f"Bearer {session['token']}"}


BLOB = b"\x00\x01cifrato-non-leggibile\xff"
NONCE = b"dodici-byte!"
MAC = b"sedici-byte-esatti!!"

#: Le due meta' pubbliche dello scambio (D315a). Qui sono stringhe qualunque:
#: quel che si prova e' **il giro**, non la crittografia — quella ha il suo
#: guardiano nel ponte Dart→web.
BROWSER_PUB = "pubblica-del-browser"
DEVICE_PUB = "pubblica-del-telefono"

#: L'appaiamento dei test che parlano allo `Store` senza passare per le rotte.
PAIRING = "app-1"

#: I sigilli delle due pubbliche col segreto del QR (D533a): il server li porta
#: e non li sa ne' leggere ne' rifare.
BROWSER_MAC = "sigillo-del-browser"
DEVICE_MAC = "sigillo-del-telefono"


def open_pairing(client: TestClient, browser_pub: str = BROWSER_PUB) -> str:
    """Il browser chiede un appaiamento e riceve l'id da mettere nel QR."""
    response = client.post(
        "/web-pairing", json={"browser_pub": browser_pub, "browser_mac": BROWSER_MAC}
    )
    assert response.status_code == 201
    return str(response.json()["pairing_id"])


def posted(blob: bytes = BLOB, *, pairing_id: str, device_pub: str = DEVICE_PUB) -> dict[str, str]:
    return {
        "blob": b64encode(blob).decode(),
        "nonce": b64encode(NONCE).decode(),
        "mac": b64encode(MAC).decode(),
        "pairing_id": pairing_id,
        "device_pub": device_pub,
        "device_mac": DEVICE_MAC,
    }


def open_web(client: TestClient, session: dict[str, str], blob: bytes = BLOB) -> str:
    """Il giro intero: il browser apre, il telefono posa. Torna il `pairing_id`."""
    pairing_id = open_pairing(client)
    put = client.put(
        "/me/web-session", json=posted(blob, pairing_id=pairing_id), headers=bearer(session)
    )
    assert put.status_code == 200
    return pairing_id


def una_busta_posata(store: Store) -> str:
    """Una busta nello `Store`, senza passare per le rotte. Torna lo `user_id`."""
    user = store.create_user(
        user_id="u-ragno", email="ragno@example.org", user_tag="ragno", now=NOW
    )
    store.put_web_snapshot(
        user_id=user.user_id,
        blob=BLOB,
        nonce=NONCE,
        mac=MAC,
        pairing_id=PAIRING,
        device_pub=DEVICE_PUB,
        device_mac=DEVICE_MAC,
        now=NOW,
    )
    return user.user_id


class TestPosaERitira:
    def test_chi_posa_ritira_la_stessa_busta(self, client: TestClient, google: FakeGoogle) -> None:
        me = sign_in(client, google, "ragno@example.org")
        pairing_id = open_pairing(client)

        put = client.put("/me/web-session", json=posted(pairing_id=pairing_id), headers=bearer(me))
        assert put.status_code == 200
        assert put.json()["expires_at"]

        got = client.get(f"/web-session/{pairing_id}")
        assert got.status_code == 200
        atteso = posted(pairing_id=pairing_id)
        assert got.json()["blob"] == atteso["blob"]
        assert got.json()["nonce"] == atteso["nonce"]
        assert got.json()["mac"] == atteso["mac"]
        # **La pubblica del telefono torna col resto** (D315a): senza di lei il
        # browser ha byte e nessun modo di derivare la chiave che li apre.
        assert got.json()["device_pub"] == DEVICE_PUB
        # **E il suo sigillo** (D533a): senza, il browser non sa se la pubblica
        # e' quella del telefono o una messa li' dal server.
        assert got.json()["device_mac"] == DEVICE_MAC

    def test_senza_busta_non_c_e_niente(self, client: TestClient) -> None:
        # 404 e non 204: «non c'e' nessuna sessione» e «la sessione e' vuota»
        # sono cose diverse, e la seconda non esiste. Ed e' 404 anche per un id
        # inventato: distinguere direbbe a chi prova che ha trovato qualcosa.
        assert client.get("/web-session/mai-esistito").status_code == 404

    def test_un_appaiamento_aperto_e_non_compiuto_non_serve_niente(
        self, client: TestClient
    ) -> None:
        # Il browser ha disegnato il QR e nessun telefono ha ancora inquadrato:
        # non c'e' busta, e la risposta e' la stessa di un id inventato.
        pairing_id = open_pairing(client)

        assert client.get(f"/web-session/{pairing_id}").status_code == 404

    def test_una_busta_nuova_sostituisce_quella_di_prima(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        # Due buste vive vorrebbero dire che chiudere una sessione ne lascia
        # un'altra leggibile, e nessuno saprebbe quale delle due.
        me = sign_in(client, google, "ragno@example.org")
        primo = open_web(client, me, b"prima")
        secondo = open_web(client, me, b"seconda")

        got = client.get(f"/web-session/{secondo}")
        assert got.json()["blob"] == b64encode(b"seconda").decode()

        # E l'appaiamento della busta sostituita **non apre piu' niente**: se
        # aprisse, chiudere una sessione ne lascerebbe un'altra leggibile.
        assert client.get(f"/web-session/{primo}").status_code == 404

    def test_quel_che_non_e_base64_si_rifiuta(self, client: TestClient, google: FakeGoogle) -> None:
        # Posare byte che nessuno aprira' sarebbe un guasto scoperto dal
        # browser, cioe' dalla parte sbagliata del ponte.
        me = sign_in(client, google, "ragno@example.org")
        bad = posted(pairing_id=open_pairing(client)) | {"blob": "non-base64!!"}
        assert client.put("/me/web-session", json=bad, headers=bearer(me)).status_code == 422

    def test_su_un_appaiamento_inventato_non_si_posa(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        # **Nessun browser la aspetta**: una busta posata su un id che non
        # esiste e' irraggiungibile, e il telefono crederebbe riuscito un giro
        # che non lo e'.
        me = sign_in(client, google, "ragno@example.org")
        response = client.put(
            "/me/web-session", json=posted(pairing_id="mai-aperto"), headers=bearer(me)
        )

        assert response.status_code == 404


class TestIlPairingIdNonAutorizza:
    """D315b: sta nel QR, quindi si assume **noto a chi guarda lo schermo**."""

    def test_il_ritiro_non_vuole_credenziali_e_non_potrebbe(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        # **Il rovescio di D273b**: il browser non ha un account (D24), quindi
        # non c'e' nessun gettone che potrebbe portare. Quel che lo autorizza e'
        # la chiave che non ha mai mandato a nessuno — chi ritira senza averla
        # si porta via byte che non apre.
        pairing_id = open_web(client, sign_in(client, google, "ragno@example.org"))

        assert client.get(f"/web-session/{pairing_id}").status_code == 200

    def test_si_consegna_una_volta_sola(self, client: TestClient, google: FakeGoogle) -> None:
        # **Non e' un ripiego** (D315b): la privata del browser muore col tab,
        # quindi una pagina ricaricata non riuserebbe comunque questo id — rifa'
        # il QR. Consegnare all'infinito farebbe dell'id un bersaglio.
        pairing_id = open_web(client, sign_in(client, google, "ragno@example.org"))

        assert client.get(f"/web-session/{pairing_id}").status_code == 200
        assert client.get(f"/web-session/{pairing_id}").status_code == 404

    def test_il_ritiro_non_straccia_la_busta(
        self, client: TestClient, store: Store, google: FakeGoogle
    ) -> None:
        # **Si spegne il ritiro, non si butta la busta**: la sessione web vive
        # la sua ora (D28) e il device puo' ancora stracciarla col logout. Se il
        # ritiro cancellasse la riga, il logout dal telefono non avrebbe piu'
        # niente da stracciare e non se ne accorgerebbe nessuno.
        me = sign_in(client, google, "ragno@example.org")
        pairing_id = open_web(client, me)
        client.get(f"/web-session/{pairing_id}")

        user_id = client.get("/me", headers=bearer(me)).json()["user_id"]
        assert store.web_snapshot(user_id=user_id, now=NOW) is not None

    def test_chiedere_un_appaiamento_non_vuole_credenziali(self, client: TestClient) -> None:
        # **Non e' un buco in S1**: non agisce su nessun account e non ne nomina
        # nessuno. Crea una riga con una chiave pubblica e un id, che finche' un
        # telefono autenticato non la compie non apre e non tocca niente.
        assert (
            client.post(
                "/web-pairing", json={"browser_pub": BROWSER_PUB, "browser_mac": BROWSER_MAC}
            ).status_code
            == 201
        )

    def test_senza_sigillo_non_c_e_appaiamento(self, client: TestClient) -> None:
        # D533a: una pubblica senza sigillo il telefono la rifiuterebbe comunque.
        assert client.post("/web-pairing", json={"browser_pub": BROWSER_PUB}).status_code == 422

    def test_l_id_lo_fa_il_server(self, client: TestClient) -> None:
        # Se lo scegliesse chi chiama, due tab potrebbero chiedere lo stesso e
        # il secondo si troverebbe la busta del primo.
        assert open_pairing(client) != open_pairing(client)

    def test_il_telefono_legge_la_pubblica_del_browser(self, client: TestClient) -> None:
        # Il QR porta l'id, non la chiave: il telefono inquadra corto e chiede
        # qui il resto (D315a).
        pairing_id = open_pairing(client)

        response = client.get(f"/web-pairing/{pairing_id}")
        assert response.status_code == 200
        assert response.json()["browser_pub"] == BROWSER_PUB
        assert response.json()["browser_mac"] == BROWSER_MAC

    def test_un_appaiamento_inventato_non_si_legge(self, client: TestClient) -> None:
        # «non c'e'» e «e' storto» sono la stessa cosa per chi tira a indovinare.
        assert client.get("/web-pairing/mai-aperto").status_code == 404

    def test_compiuto_l_appaiamento_non_c_e_piu(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        # **L'attesa finisce quando il telefono inquadra**, non quando il
        # browser ritira: da li' la riga che conta e' la busta, e una pubblica
        # del browser lasciata indietro non serve a nessuno.
        pairing_id = open_web(client, sign_in(client, google, "ragno@example.org"))

        assert client.get(f"/web-pairing/{pairing_id}").status_code == 404


class TestSoloIlProprietario:
    def test_si_posa_solo_per_se_stessi(self, client: TestClient, google: FakeGoogle) -> None:
        # **S1**: `caller` viene dal gettone, non dal corpo. Non c'e' nessun
        # `user_id` da mandare, quindi non c'e' modo di posare a nome di un
        # altro — e nessun controllo lato client servirebbe a impedirlo.
        mia = sign_in(client, google, "ragno@example.org")
        pairing_id = open_pairing(client)
        client.put("/me/web-session", json=posted(pairing_id=pairing_id), headers=bearer(mia))

        got = client.get(f"/web-session/{pairing_id}")
        assert got.json()["blob"] == b64encode(BLOB).decode()

    def test_due_buste_non_si_scambiano(self, client: TestClient, google: FakeGoogle) -> None:
        # Ogni appaiamento porta **la busta di chi l'ha compiuto**, e nessuno
        # dei due apre quella dell'altro.
        mia = open_web(client, sign_in(client, google, "ragno@example.org"))
        altrui = open_web(client, sign_in(client, google, "marta@example.org"), b"sua")

        assert client.get(f"/web-session/{mia}").json()["blob"] == b64encode(BLOB).decode()
        assert client.get(f"/web-session/{altrui}").json()["blob"] == b64encode(b"sua").decode()

    def test_senza_gettone_non_si_posa_e_non_si_straccia(self, client: TestClient) -> None:
        # **Da web si guarda perche' non c'e' il canale per scrivere**, non
        # perche' manca la schermata (D273b, confermata da D315).
        pairing_id = open_pairing(client)

        assert client.put("/me/web-session", json=posted(pairing_id=pairing_id)).status_code == 401
        assert client.delete("/me/web-session").status_code == 401


class TestNonRestaNiente:
    """Quel che ADR 0002 chiede da luglio: **nessun residuo dopo la scadenza**."""

    def test_il_logout_straccia_la_busta(self, client: TestClient, google: FakeGoogle) -> None:
        me = sign_in(client, google, "ragno@example.org")
        pairing_id = open_web(client, me)

        assert client.delete("/me/web-session", headers=bearer(me)).status_code == 204
        # Stracciare la busta non lascia in giro un appaiamento che apre il
        # vuoto: apre un 404.
        assert client.get(f"/web-session/{pairing_id}").status_code == 404

    def test_stracciare_due_volte_riesce_in_silenzio(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        # Chi chiude una sessione vuole che dopo non ci sia nulla, e non c'e'.
        me = sign_in(client, google, "ragno@example.org")
        client.delete("/me/web-session", headers=bearer(me))
        assert client.delete("/me/web-session", headers=bearer(me)).status_code == 204

    def test_scaduta_non_si_serve_anche_se_la_scopa_non_e_passata(self, store: Store) -> None:
        # **T5 vale anche qui**: la scopa gira ogni quarto d'ora, e su un server
        # poco visitato anche meno. Fidarsi solo di lei vorrebbe dire servire
        # buste oltre l'ora promessa, quindi la scadenza si controlla **anche**
        # in lettura. Una riga scaduta che c'e' ancora non esiste per chi legge.
        user_id = una_busta_posata(store)
        dopo = NOW + WEB_SNAPSHOT_TTL + timedelta(seconds=1)

        assert store.web_snapshot(user_id=user_id, now=dopo) is None

    def test_per_appaiamento_una_busta_scaduta_non_si_ritira(self, store: Store) -> None:
        # **T5 vale su tutt'e due le letture**: il percorso del browser e' un
        # altro, e la regola «una riga scaduta che c'e' ancora non esiste» non
        # si eredita — va verificata dove si legge. Senza questo test, togliere
        # la scadenza dal ritiro non fa cadere niente.
        una_busta_posata(store)

        quasi = NOW + WEB_SNAPSHOT_TTL - timedelta(minutes=1)
        dopo = NOW + WEB_SNAPSHOT_TTL + timedelta(seconds=1)

        # **Prima il caso scaduto, poi quello vivo**: il ritiro e' monouso, e
        # chiedere prima quello vivo spegnerebbe l'appaiamento lasciando il
        # secondo `assert` verde per consegna gia' avvenuta invece che per
        # scadenza. Il caso in mezzo (R22) serve lo stesso: un ritiro che non
        # serve mai niente passerebbe la meta' di sotto senza che nessuno se ne
        # accorga.
        assert store.claim_web_snapshot(pairing_id=PAIRING, now=dopo) is None
        assert store.claim_web_snapshot(pairing_id=PAIRING, now=quasi) is not None

    def test_la_scopa_la_butta_davvero(self, store: Store) -> None:
        # Non basta che non si serva: la riga deve **sparire**, o il server
        # conserva byte di cui ha promesso di disfarsi.
        una_busta_posata(store)

        dopo = NOW + WEB_SNAPSHOT_TTL + timedelta(seconds=1)
        swept = Sweeper(store).sweep(dopo)

        assert swept.snapshots == 1
        assert store.purge_expired_snapshots(dopo) == 0

    def test_prima_dell_ora_resta(self, store: Store) -> None:
        # Il caso in mezzo (R22): una scopa che buttasse tutto passerebbe i due
        # test di sopra e romperebbe ogni sessione viva.
        user_id = una_busta_posata(store)

        quasi = NOW + WEB_SNAPSHOT_TTL - timedelta(minutes=1)
        assert Sweeper(store).sweep(quasi).snapshots == 0
        assert store.web_snapshot(user_id=user_id, now=quasi) is not None

    def test_l_appaiamento_mai_compiuto_muore_in_cinque_minuti(self, store: Store) -> None:
        # **D315b**: e' l'unica riga di questo giro che un estraneo puo' creare
        # a volonta'. Senza la scopa resterebbero li' a fare massa dopo i loro
        # cinque minuti, e cinque minuti sono il tempo di inquadrare — non
        # quello di consultare, che e' l'ora della busta.
        store.open_web_pairing(
            pairing_id=PAIRING, browser_pub=BROWSER_PUB, browser_mac=BROWSER_MAC, now=NOW
        )

        quasi = NOW + WEB_PAIRING_TTL - timedelta(seconds=1)
        dopo = NOW + WEB_PAIRING_TTL + timedelta(seconds=1)

        assert store.web_pairing(pairing_id=PAIRING, now=quasi) is not None
        assert store.web_pairing(pairing_id=PAIRING, now=dopo) is None
        assert store.purge_expired_snapshots(dopo) == 1


class TestIlTelefonoSiAnnunciaPrima:
    """La pubblica del telefono arriva prima della busta (D676, R127).

    Con le due pubbliche browser e telefono ricavano lo stesso numero, e chi
    inquadra lo sceglie fra tre: **il numero non esiste prima dell'annuncio**.
    """

    def announce(
        self,
        client: TestClient,
        session: dict[str, str],
        pairing_id: str,
        device_pub: str = DEVICE_PUB,
    ) -> int:
        return client.put(
            f"/me/web-pairing/{pairing_id}/device",
            json={"device_pub": device_pub, "device_mac": DEVICE_MAC},
            headers=bearer(session),
        ).status_code

    def test_il_browser_legge_la_pubblica_annunciata(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        session = sign_in(client, google, "ragno@example.org")
        pairing_id = open_pairing(client)
        assert client.get(f"/web-pairing/{pairing_id}/device").status_code == 404

        assert self.announce(client, session, pairing_id) == 204

        read = client.get(f"/web-pairing/{pairing_id}/device")
        assert read.status_code == 200
        assert read.json() == {"device_pub": DEVICE_PUB, "device_mac": DEVICE_MAC}

    def test_annunciare_vuole_il_gettone(self, client: TestClient) -> None:
        pairing_id = open_pairing(client)
        response = client.put(
            f"/me/web-pairing/{pairing_id}/device",
            json={"device_pub": DEVICE_PUB, "device_mac": DEVICE_MAC},
        )
        assert response.status_code == 401

    def test_vale_il_primo_telefono(self, client: TestClient, google: FakeGoogle) -> None:
        ragno = sign_in(client, google, "ragno@example.org")
        altro = sign_in(client, google, "altro@example.org")
        pairing_id = open_pairing(client)

        assert self.announce(client, ragno, pairing_id) == 204
        # Lo stesso di nuovo: idempotente.
        assert self.announce(client, ragno, pairing_id) == 204
        # Un'altra pubblica, o un altro account: no.
        assert self.announce(client, ragno, pairing_id, device_pub="altra") == 409
        assert self.announce(client, altro, pairing_id) == 409

    def test_su_un_appaiamento_inventato_non_si_annuncia(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        session = sign_in(client, google, "ragno@example.org")
        assert self.announce(client, session, "inventato") == 404

    def test_la_busta_e_del_telefono_annunciato(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        ragno = sign_in(client, google, "ragno@example.org")
        altro = sign_in(client, google, "altro@example.org")
        pairing_id = open_pairing(client)
        assert self.announce(client, ragno, pairing_id) == 204

        # Un'altra pubblica: non e' quella del numero mostrato.
        other_pub = client.put(
            "/me/web-session",
            json=posted(pairing_id=pairing_id, device_pub="altra"),
            headers=bearer(ragno),
        )
        assert other_pub.status_code == 409
        # Un altro account con la stessa pubblica: nemmeno.
        other_user = client.put(
            "/me/web-session", json=posted(pairing_id=pairing_id), headers=bearer(altro)
        )
        assert other_user.status_code == 409

        ok = client.put(
            "/me/web-session", json=posted(pairing_id=pairing_id), headers=bearer(ragno)
        )
        assert ok.status_code == 200

    def test_senza_annuncio_la_busta_passa_ancora(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        # Un'app di prima di D676: limite scritto, non un buco nuovo.
        session = sign_in(client, google, "ragno@example.org")
        open_web(client, session)
