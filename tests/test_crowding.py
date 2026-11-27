"""La contro-notifica dell'affollamento (D201, opzione (a) di R21).

**Fuori dal log**, come le informazioni di D199. Sul log un rifugio non scrive:
e' un membro in sola lettura delle uscite che riceve (D197), e dargli
un'operazione da emettere avrebbe incrinato la frase su cui D197 poggia. Qui
"il rifugio non scrive sul log di nessuno" resta vero senza eccezioni.

Due regole tengono in piedi tutto il resto, e sono quelle che questi test
difendono: **lo manda solo un rifugio**, e **solo a chi lo ha nel gruppo**.
Senza la prima l'endpoint sarebbe una messaggistica fra utenti; senza la
seconda, conoscere un tag basterebbe a raggiungere chiunque.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from four_monkeys_api.app import create_app
from four_monkeys_api.auth import AuthError, GoogleIdentity
from four_monkeys_api.config import Settings
from four_monkeys_api.operations import OperationKind
from four_monkeys_api.store import NOTICE_TTL, Store

CLIENT_ID = "123456.apps.googleusercontent.com"
NOW = datetime(2026, 8, 9, 8, 0, tzinfo=UTC)
DAY = datetime(2026, 8, 15, tzinfo=UTC)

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


def share_with_refuge(client: TestClient, author: dict[str, str], activity_id: str) -> None:
    """L'autore apre un canale e ci mette dentro il rifugio (D197)."""
    client.put(f"/activities/{activity_id}/share", headers=bearer(author))
    client.post(
        f"/activities/{activity_id}/notifications",
        headers=bearer(author),
        json={"user_tag": REFUGE_TAG},
    )
    client.post(
        f"/activities/{activity_id}/operations",
        headers=bearer(author),
        json={
            "op_id": f"op-{activity_id}",
            "kind": OperationKind.activity_shared.value,
            "payload": {"plan": {"target": "Sigaro Dones"}},
        },
    )


@pytest.fixture
def scena(client: TestClient, google: FakeGoogle) -> dict[str, dict[str, str]]:
    """Un rifugio, uno che ce l'ha nel gruppo, e uno che non ce l'ha."""
    refuge = sign_in_refuge(client, google)
    inside = sign_in_as(client, google, "dentro@example.com", "ragno")
    outside = sign_in_as(client, google, "fuori@example.com", "chiodo")

    share_with_refuge(client, inside, "uscita-di-ragno")

    return {"refuge": refuge, "inside": inside, "outside": outside}


def warn(client: TestClient, who: dict[str, str], **fields):
    return client.post(
        "/crowding",
        headers=bearer(who),
        json={
            "user_tags": ["ragno"],
            "route": "Sigaro Dones",
            "wall": "Torrione Costanza",
            "day": DAY.isoformat(),
            "on_target": 3,
            "on_fallback": 2,
            **fields,
        },
    )


class TestSending:
    def test_the_notice_reaches_who_has_the_refuge_in_the_group(
        self, client: TestClient, scena
    ) -> None:
        assert warn(client, scena["refuge"]).json() == {"sent": 1}

        arrivati = client.get("/crowding", headers=bearer(scena["inside"])).json()

        assert len(arrivati) == 1
        assert arrivati[0]["refuge_tag"] == REFUGE_TAG
        assert arrivati[0]["route"] == "Sigaro Dones"

    def test_the_two_numbers_stay_two(self, client: TestClient, scena) -> None:
        """**La riga di D201 fino in fondo al filo.**

        Sommarle qui perderebbe la distinzione proprio nel punto in cui
        viaggia: chi legge vedrebbe cinque cordate dove tre ci vanno e due ci
        andranno solo se il tempo gira storto.
        """
        warn(client, scena["refuge"], on_target=3, on_fallback=2)

        arrivato = client.get("/crowding", headers=bearer(scena["inside"])).json()[0]

        assert arrivato["on_target"] == 3
        assert arrivato["on_fallback"] == 2

    def test_sending_twice_updates_instead_of_piling_up(
        self, client: TestClient, scena, clock: Now
    ) -> None:
        """Chi guarda tre volte e preme tre volte non riempie un telefono.

        Tre righe che dicono la stessa cosa con numeri diversi sono peggio di
        nessuna: chi legge non sa quale credere. L'ultima e' quella buona.
        """
        warn(client, scena["refuge"], on_target=3)
        clock.at = NOW + timedelta(hours=1)
        warn(client, scena["refuge"], on_target=5)

        arrivati = client.get("/crowding", headers=bearer(scena["inside"])).json()

        assert len(arrivati) == 1
        assert arrivati[0]["on_target"] == 5

    def test_a_different_day_is_a_different_notice(self, client: TestClient, scena) -> None:
        warn(client, scena["refuge"], day=DAY.isoformat())
        warn(client, scena["refuge"], day=(DAY + timedelta(days=1)).isoformat())

        assert len(client.get("/crowding", headers=bearer(scena["inside"])).json()) == 2


class TestWhoMaySend:
    def test_only_a_refuge_may_send(self, client: TestClient, scena) -> None:
        """Senza, sarebbe una messaggistica fra utenti.

        Questo prodotto non ne ha una, e non ha deciso di averne una.
        """
        assert warn(client, scena["outside"]).status_code == 403
        assert client.get("/crowding", headers=bearer(scena["inside"])).json() == []

    def test_only_to_whoever_has_it_in_the_group(self, client: TestClient, scena) -> None:
        """**Il permesso di parlare** (D197).

        Il rifugio conta su quel che riceve, quindi puo' rimandare il conteggio
        a quelle persone e a nessun'altra. Senza, conoscere un tag basterebbe a
        raggiungere chiunque.
        """
        risposta = warn(client, scena["refuge"], user_tags=["chiodo"])

        # 202 comunque, come per l'invito (D80): l'endpoint non deve diventare
        # il modo di sapere chi e' iscritto.
        assert risposta.status_code == 202
        assert risposta.json() == {"sent": 0}
        assert client.get("/crowding", headers=bearer(scena["outside"])).json() == []

    def test_a_revoked_channel_takes_the_permission_away(self, client: TestClient, scena) -> None:
        """Chi ha chiuso il canale ha smesso di condividere.

        Da quel momento il rifugio non ha piu' niente in comune con lui, e non
        gli parla piu' — altrimenti "toglierlo dal gruppo" (D197) sarebbe un
        consenso che non si puo' ritirare, che e' il difetto gia' trovato alla
        tappa 3.
        """
        client.post(
            "/activities/uscita-di-ragno/operations",
            headers=bearer(scena["inside"]),
            json={
                "op_id": "op-revoca",
                "kind": OperationKind.activity_revoked.value,
                "payload": {},
            },
        )

        assert warn(client, scena["refuge"]).json() == {"sent": 0}

    def test_an_unknown_tag_is_skipped_without_saying_so(self, client: TestClient, scena) -> None:
        risposta = warn(client, scena["refuge"], user_tags=["inventato", "ragno"])

        assert risposta.status_code == 202
        assert risposta.json() == {"sent": 1}

    def test_sending_needs_a_session(self, client: TestClient) -> None:
        assert (
            client.post(
                "/crowding",
                json={
                    "user_tags": ["ragno"],
                    "route": "Sigaro Dones",
                    "day": DAY.isoformat(),
                    "on_target": 1,
                    "on_fallback": 0,
                },
            ).status_code
            == 401
        )


class TestWhoMayRead:
    def test_nobody_reads_somebody_elses_notices(self, client: TestClient, scena) -> None:
        """Quanta gente e' attesa su una via a cui non vai non ti riguarda."""
        warn(client, scena["refuge"])

        assert client.get("/crowding", headers=bearer(scena["outside"])).json() == []

    def test_reading_needs_a_session(self, client: TestClient) -> None:
        assert client.get("/crowding").status_code == 401


class TestTheyExpire:
    def test_old_notices_go(self, client: TestClient, store: Store, scena) -> None:
        """Passata l'uscita il numero non e' vecchio: e' senza oggetto."""
        warn(client, scena["refuge"])

        assert store.purge_old_notices(NOW + timedelta(days=2)) == 0
        assert store.purge_old_notices(NOW + NOTICE_TTL + timedelta(seconds=1)) == 1
        assert client.get("/crowding", headers=bearer(scena["inside"])).json() == []
