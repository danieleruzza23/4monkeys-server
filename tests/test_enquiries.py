"""Le informazioni del rifugio si chiedono, non si pubblicano (D199).

La riga che questi test devono rendere vera e' una sola: **la risposta va solo
a chi ha chiesto**. Tutto il resto — che si possa correggere, che una domanda
ritentata resti una, che un rifugio risponda solo alle proprie — sta intorno a
quella.

Il timer delle 24 ore non e' qui: e' **del dispositivo** (D199), e si prova in
`apps/mobile/test/ui/refuge_info_test.dart`. Qui c'e' la scadenza del server,
che e' un'altra cosa e dura di piu': il tempo in cui la risposta si puo' ancora
**consegnare**, non quello in cui si legge.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from four_monkeys_api.app import create_app
from four_monkeys_api.auth import AuthError, GoogleIdentity
from four_monkeys_api.config import Settings
from four_monkeys_api.store import ENQUIRY_TTL, Store

CLIENT_ID = "123456.apps.googleusercontent.com"
NOW = datetime(2026, 8, 9, 8, 0, tzinfo=UTC)

REFUGE_TAG = "rifprova"
REFUGE_EMAIL = "rifprova@example.org"


class FakeGoogle:
    def __init__(self) -> None:
        self.by_token: dict[str, GoogleIdentity] = {}

    def add(self, id_token: str, email: str) -> None:
        self.by_token[id_token] = GoogleIdentity(
            email=email,
            email_verified=True,
            audience=CLIENT_ID,
            issuer="https://accounts.google.com",
            expires_at=NOW + timedelta(days=400),
        )

    def verify(self, id_token: str) -> GoogleIdentity:
        identity = self.by_token.get(id_token)
        if identity is None:
            raise AuthError("token sconosciuto")
        return identity


class Now:
    """Un orologio che si sposta a mano: le scadenze si provano solo cosi'."""

    def __init__(self) -> None:
        self.at = NOW

    def __call__(self) -> datetime:
        return self.at


@pytest.fixture
def clock() -> Now:
    return Now()


@pytest.fixture
def google() -> FakeGoogle:
    return FakeGoogle()


@pytest.fixture
def store() -> Store:
    created = Store()
    yield created
    created.close()


@pytest.fixture
def client(store: Store, google: FakeGoogle, clock: Now) -> TestClient:
    app = create_app(
        settings=Settings(database_path=":memory:", google_client_id=CLIENT_ID, dev_mode=True),
        store=store,
        verifier=google,
        now=clock,
    )
    with TestClient(app, client=("127.0.0.1", 50000)) as created:
        store.verify_refuge(
            tag="rifprova",
            email="rifprova@example.org",
            verified_by=None,
            now=clock(),
        )
        yield created


def bearer(session: dict[str, str]) -> dict[str, str]:
    return {"Authorization": f"Bearer {session['token']}"}


def sign_in_as(client: TestClient, google: FakeGoogle, email: str, tag: str) -> dict[str, str]:
    google.add(f"id-{email}", email)
    session = client.post("/auth/google", json={"id_token": f"id-{email}"}).json()
    claimed = client.put("/me/tag", headers=bearer(session), json={"user_tag": tag})
    assert claimed.status_code == 200, claimed.text
    return session


def sign_in_refuge(client: TestClient, google: FakeGoogle) -> dict[str, str]:
    """Il rifugio entra e basta: col suo tag personale, che non e' quello del
    registro e non si cambia in quello (spec ruoli)."""
    google.add(f"id-{REFUGE_EMAIL}", REFUGE_EMAIL)
    response = client.post("/auth/google", json={"id_token": f"id-{REFUGE_EMAIL}"})
    assert response.status_code == 200, response.text
    return response.json()


@pytest.fixture
def gente(client: TestClient, google: FakeGoogle) -> dict[str, dict[str, str]]:
    return {
        "asker": sign_in_as(client, google, "riccardo@example.com", "ragno"),
        "other": sign_in_as(client, google, "chiodo@example.com", "chiodo"),
        "refuge": sign_in_refuge(client, google),
    }


def ask(client: TestClient, who: dict[str, str], tag: str = REFUGE_TAG):
    return client.post("/enquiries", headers=bearer(who), json={"refuge_tag": tag})


def answer(client: TestClient, who: dict[str, str], enquiry_id: str, **fields):
    return client.put(
        f"/enquiries/{enquiry_id}",
        headers=bearer(who),
        json={"open": True, "beds": 8, "hours": "6-22", "note": None, **fields},
    )


class TestAsking:
    def test_the_refuge_sees_who_is_asking(
        self, client: TestClient, gente: dict[str, dict[str, str]]
    ) -> None:
        """**Nominale** (D199): un rifugio che risponde deve sapere a chi."""
        assert ask(client, gente["asker"]).status_code == 201

        arrivate = client.get("/refuge/enquiries", headers=bearer(gente["refuge"])).json()

        assert len(arrivate) == 1
        assert arrivate[0]["asker_tag"] == "ragno"
        # Non ha ancora risposto, e si distingue da "ha risposto che e' chiuso":
        # per chi ha chiesto sono due cose molto diverse.
        assert arrivate[0]["answered_at"] is None
        assert arrivate[0]["open"] is None

    def test_asking_twice_is_one_question(
        self, client: TestClient, gente: dict[str, dict[str, str]]
    ) -> None:
        """Su una rete che va e viene ritentare e' il caso normale."""
        ask(client, gente["asker"])
        ask(client, gente["asker"])

        assert len(client.get("/refuge/enquiries", headers=bearer(gente["refuge"])).json()) == 1

    def test_asking_again_clears_yesterdays_answer(
        self, client: TestClient, gente: dict[str, dict[str, str]], clock: Now
    ) -> None:
        """Richiedere non rilegge la risposta di ieri.

        E' l'errore per cui D199 esiste: i posti letto di ieri sera letti come
        quelli di stasera. Se la seconda domanda riesumasse la vecchia riga,
        chi richiede stasera si ritroverebbe davanti otto letti di ieri con una
        data di ieri — e la data si guarda dopo, quando ci si e' gia' fidati.
        """
        first = ask(client, gente["asker"]).json()
        answer(client, gente["refuge"], first["enquiry_id"], beds=8)

        clock.at = NOW + timedelta(hours=20)
        again = ask(client, gente["asker"]).json()

        assert again["answered_at"] is None
        assert again["beds"] is None
        assert again["asked_at"] == clock.at.isoformat().replace("+00:00", "Z")

    def test_only_refuges_can_be_asked(
        self, client: TestClient, gente: dict[str, dict[str, str]]
    ) -> None:
        """Non e' un modo di scrivere a un utente qualunque.

        Senza questo controllo l'endpoint diventerebbe una messaggistica fra
        utenti, che questo prodotto non ha e non ha deciso di avere.
        """
        assert ask(client, gente["asker"], tag="chiodo").status_code == 404
        assert client.get("/refuge/enquiries", headers=bearer(gente["other"])).json() == []

    def test_whoever_holds_the_tag_without_the_mailbox_is_not_asked(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        """Il tag da solo non fa un rifugio: serve la casella del registro (D532d).

        Chi l'ha occupato prima della verifica non riceve le domande, e non
        puo' rispondere con informazioni false.
        """
        asker = sign_in_as(client, google, "riccardo@example.com", "ragno")
        google.add("id-occupante", "occupante@example.com")
        squatter = client.post("/auth/google", json={"id_token": "id-occupante"}).json()
        store.rename_user(user_id=squatter["user_id"], user_tag=REFUGE_TAG)

        assert ask(client, asker).status_code == 404
        assert client.get("/refuge/enquiries", headers=bearer(squatter)).json() == []

    def test_an_enquiry_already_delivered_to_the_squatter_stays_closed(
        self, client: TestClient, google: FakeGoogle, store: Store, clock: Now
    ) -> None:
        """Quel che era arrivato prima della correzione non si legge ne' si risponde (D532d)."""
        asker = sign_in_as(client, google, "riccardo@example.com", "ragno")
        google.add("id-occupante", "occupante@example.com")
        squatter = client.post("/auth/google", json={"id_token": "id-occupante"}).json()
        store.rename_user(user_id=squatter["user_id"], user_tag=REFUGE_TAG)
        store.ask(
            enquiry_id="ask:vecchia",
            asker_id=asker["user_id"],
            refuge_id=squatter["user_id"],
            now=clock(),
        )

        assert client.get("/refuge/enquiries", headers=bearer(squatter)).json() == []
        assert answer(client, squatter, "ask:vecchia").status_code == 404

    def test_an_unknown_tag_says_so(
        self, client: TestClient, gente: dict[str, dict[str, str]]
    ) -> None:
        """404 e non 202, al contrario dell'invito (D80).

        Qui non si scopre niente: quali `@rifTag` esistono e' gia' pubblico —
        registrati in anticipo (D196) e scritti sulla porta. Tacere lascerebbe
        chi ha sbagliato a scrivere ad aspettare per sempre.
        """
        assert ask(client, gente["asker"], tag="rifinventato").status_code == 404

    def test_nobody_asks_themselves(
        self, client: TestClient, gente: dict[str, dict[str, str]], store: Store, clock: Now
    ) -> None:
        # «Anche Utente»: chiedere e' da Utente, e un rifugio puro avrebbe 403 prima.
        store.verify_refuge(
            tag=REFUGE_TAG, email=REFUGE_EMAIL, verified_by=None, now=clock(), user_role=True
        )
        assert ask(client, gente["refuge"]).status_code == 400

    def test_asking_needs_a_session(self, client: TestClient) -> None:
        assert client.post("/enquiries", json={"refuge_tag": REFUGE_TAG}).status_code == 401


class TestAnswering:
    def test_the_answer_reaches_the_one_who_asked(
        self, client: TestClient, gente: dict[str, dict[str, str]]
    ) -> None:
        asked = ask(client, gente["asker"]).json()

        answer(client, gente["refuge"], asked["enquiry_id"], beds=8, hours="6-22")

        mie = client.get("/enquiries", headers=bearer(gente["asker"])).json()
        assert len(mie) == 1
        assert mie[0]["open"] is True
        assert mie[0]["beds"] == 8
        assert mie[0]["hours"] == "6-22"
        assert mie[0]["refuge_tag"] == REFUGE_TAG

    def test_winter_room_beds_reach_the_one_who_asked(
        self, client: TestClient, gente: dict[str, dict[str, str]]
    ) -> None:
        """I posti del locale invernale viaggiano anche da chiuso (D709)."""
        asked = ask(client, gente["asker"]).json()

        risposta = client.put(
            f"/enquiries/{asked['enquiry_id']}",
            headers=bearer(gente["refuge"]),
            json={"open": False, "winter_room": True, "winter_beds": 6},
        )

        assert risposta.status_code == 200
        mie = client.get("/enquiries", headers=bearer(gente["asker"])).json()
        assert mie[0]["winter_room"] is True
        assert mie[0]["winter_beds"] == 6
        assert mie[0]["beds"] is None

    def test_nobody_else_reads_it(
        self, client: TestClient, gente: dict[str, dict[str, str]]
    ) -> None:
        """**La riga di D199 che conta.**

        La risposta di un rifugio non e' un bollettino: e' stata scritta per una
        persona. Un terzo che chiede il proprio elenco non ci trova niente di
        quella conversazione, e non e' perche' l'app non gliela mostra (S1).
        """
        asked = ask(client, gente["asker"]).json()
        answer(client, gente["refuge"], asked["enquiry_id"], beds=8)

        assert client.get("/enquiries", headers=bearer(gente["other"])).json() == []

    def test_closed_is_a_complete_answer(
        self, client: TestClient, gente: dict[str, dict[str, str]]
    ) -> None:
        """Un rifugio chiuso non ha posti letto ne' orari.

        Obbligarlo a riempire tre caselle vuote per dire "sono chiuso" e' il
        modo di non farglielo dire — e un rifugio che non risponde e' peggio di
        uno che risponde di no.
        """
        asked = ask(client, gente["asker"]).json()

        risposta = client.put(
            f"/enquiries/{asked['enquiry_id']}",
            headers=bearer(gente["refuge"]),
            json={"open": False},
        )

        assert risposta.status_code == 200
        assert risposta.json()["open"] is False
        assert risposta.json()["beds"] is None

    def test_an_answer_can_be_corrected(
        self, client: TestClient, gente: dict[str, dict[str, str]]
    ) -> None:
        """Sono arrivate due persone, i letti non sono piu' otto."""
        asked = ask(client, gente["asker"]).json()
        answer(client, gente["refuge"], asked["enquiry_id"], beds=8)

        answer(client, gente["refuge"], asked["enquiry_id"], beds=6)

        mie = client.get("/enquiries", headers=bearer(gente["asker"])).json()
        assert len(mie) == 1, "correggere non produce una seconda risposta"
        assert mie[0]["beds"] == 6

    def test_only_the_refuge_asked_may_answer(
        self, client: TestClient, gente: dict[str, dict[str, str]]
    ) -> None:
        """404 e non 403: un 403 confermerebbe che quella domanda esiste."""
        asked = ask(client, gente["asker"]).json()

        intruso = answer(client, gente["other"], asked["enquiry_id"], beds=99)

        assert intruso.status_code == 404
        assert client.get("/enquiries", headers=bearer(gente["asker"])).json()[0]["beds"] is None

    def test_the_asker_cannot_answer_their_own(
        self, client: TestClient, gente: dict[str, dict[str, str]]
    ) -> None:
        """Scriversi da soli che il rifugio e' aperto con dieci letti."""
        asked = ask(client, gente["asker"]).json()

        assert answer(client, gente["asker"], asked["enquiry_id"]).status_code == 404

    def test_a_refuge_still_sees_what_it_answered(
        self, client: TestClient, gente: dict[str, dict[str, str]]
    ) -> None:
        """Sparire appena risposta renderebbe la correzione impossibile."""
        asked = ask(client, gente["asker"]).json()
        answer(client, gente["refuge"], asked["enquiry_id"], beds=8)

        ancora = client.get("/refuge/enquiries", headers=bearer(gente["refuge"])).json()

        assert len(ancora) == 1
        assert ancora[0]["beds"] == 8


class TestTheServerForgets:
    def test_old_enquiries_go(self, store: Store, client: TestClient, gente) -> None:
        """Il canale non e' l'archivio di nessuno (ADR 0002).

        Il timer che fa sparire la risposta dallo schermo e' del dispositivo e
        dura 24 ore; questo e' l'altra meta' — il server non si tiene per
        sempre chi ha chiesto cosa a chi.
        """
        ask(client, gente["asker"])

        assert store.purge_expired_enquiries(NOW + timedelta(hours=23)) == 0
        assert store.purge_expired_enquiries(NOW + ENQUIRY_TTL + timedelta(seconds=1)) == 1
        assert client.get("/enquiries", headers=bearer(gente["asker"])).json() == []

    def test_the_server_keeps_it_longer_than_the_phone_shows_it(self) -> None:
        """E dura **piu'** delle 24 ore del dispositivo, apposta.

        Se coincidessero, una risposta scritta a ventitre' ore e mezza
        sparirebbe dal server prima che il telefono di chi ha chiesto sia
        tornato in rete a prenderla.
        """
        assert ENQUIRY_TTL > timedelta(hours=24)
