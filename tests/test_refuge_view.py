"""Cosa arriva a un rifugio quando chiede il log, e cosa no (D198).

**Il test che D198 chiede per nome**: che quel che non spetta non sia leggibile
nemmeno chiedendolo. Non "non si vede nella schermata" — la schermata qui non
c'e' proprio: si scrive la `GET` a mano, come farebbe chiunque con il gettone
di un rifugio e mezz'ora di curiosita', e si guarda cosa torna.

Ogni prova e' fatta **due volte**, dallo stesso canale: una da compagno di
cordata e una da rifugio. Un test che guardasse solo la risposta del rifugio
passerebbe anche se il server avesse smesso di mandare quel campo a tutti, che
non e' quel che D198 dice.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from four_monkeys_api.app import create_app
from four_monkeys_api.auth import AuthError, GoogleIdentity
from four_monkeys_api.config import Settings
from four_monkeys_api.operations import OperationKind
from four_monkeys_api.store import Store

CLIENT_ID = "123456.apps.googleusercontent.com"
ACTIVITY = "activity-sigaro-dones"
NOW = datetime(2026, 8, 9, 8, 0, tzinfo=UTC)

#: Il rifugio delle prove e la sua casella, come li registra `refuges.py`.
REFUGE_TAG = "rifprova"
REFUGE_EMAIL = "rifprova@example.org"

#: Un piano intero, come lo manda l'app: **compreso quel che al rifugio non
#: spetta**. Se questo dizionario perdesse `requirements`, i test qui sotto
#: passerebbero senza provare niente.
FULL_PLAN = {
    "date_type": "exact",
    "date": "2026-08-15T05:00:00Z",
    "window_start": None,
    "window_end": None,
    "window_departure_at": None,
    "window_return_at": None,
    "support_type": "refuge",
    "attack_window_start": "2026-08-15T05:00:00Z",
    "attack_window_end": "2026-08-15T07:00:00Z",
    "return_deadline": "2026-08-15T18:00:00Z",
    "target": "Sigaro Dones",
    "fallback": "Cresta Segantini",
    "target_wall": "Torrione Costanza",
    "fallback_wall": "Grignetta",
    # I quattro ripieghi come li manda un device aggiornato (v68, D362): il
    # primo sta **anche** nei campi piatti qui sopra, per chi non l'ha fatto.
    "fallbacks": [
        {"name": "Cresta Segantini", "wall": "Grignetta", "place": "Lecco"},
        {"name": "Boga", "wall": "Grignetta", "place": "Lecco"},
    ],
    "sport": "climbing",
    # Quel che **non** deve uscire (D198): l'equipaggiamento imposto (D142) e'
    # fra il capocordata e la sua cordata.
    "requirements": {"nut": 10, "friend": 8},
}


class FakeGoogle:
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
        store.verify_refuge(
            tag="rifprova",
            email="rifprova@example.org",
            verified_by=None,
            now=NOW,
        )
        yield created


def sign_in(client: TestClient, google: FakeGoogle, email: str) -> dict[str, str]:
    google.add(f"id-{email}", email)
    response = client.post("/auth/google", json={"id_token": f"id-{email}"})
    assert response.status_code == 200
    return response.json()


def bearer(session: dict[str, str]) -> dict[str, str]:
    return {"Authorization": f"Bearer {session['token']}"}


def sign_in_as(client: TestClient, google: FakeGoogle, email: str, tag: str) -> dict[str, str]:
    """Entra e prende il tag chiesto. Fallisce forte se il tag non e' concesso:
    un test che proseguisse con il tag sbagliato proverebbe un'altra cosa."""
    session = sign_in(client, google, email)
    claimed = client.put("/me/tag", headers=bearer(session), json={"user_tag": tag})
    assert claimed.status_code == 200, claimed.text
    assert claimed.json()["user_tag"] == tag
    return session


def sign_in_refuge(client: TestClient, google: FakeGoogle) -> dict[str, str]:
    """Il rifugio entra e basta: col suo tag personale, che non e' quello del
    registro e non si cambia in quello (spec ruoli)."""
    google.add(f"id-{REFUGE_EMAIL}", REFUGE_EMAIL)
    response = client.post("/auth/google", json={"id_token": f"id-{REFUGE_EMAIL}"})
    assert response.status_code == 200, response.text
    return response.json()


@pytest.fixture
def canale(client: TestClient, google: FakeGoogle) -> dict[str, dict[str, str]]:
    """Un'uscita condivisa con dentro un compagno e un rifugio.

    E' la situazione di D197: `@rifprova` sta nel gruppo, quindi riceve. Da qui
    in poi ogni test chiede lo stesso log con due gettoni diversi.
    """
    author = sign_in_as(client, google, "autore@example.com", "ragno")
    mate = sign_in_as(client, google, "compagno@example.com", "chiodo")
    refuge = sign_in_refuge(client, google)

    assert client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author)).status_code == 200
    # Il compagno si **invita**, il rifugio si **avvisa** (D197).
    client.post(
        f"/activities/{ACTIVITY}/invitations",
        headers=bearer(author),
        json={"user_tag": "chiodo"},
    )
    client.post(
        f"/activities/{ACTIVITY}/notifications",
        headers=bearer(author),
        json={"user_tag": REFUGE_TAG},
    )
    client.post(
        f"/activities/{ACTIVITY}/operations",
        headers=bearer(author),
        json={
            "op_id": "op-plan",
            "kind": OperationKind.activity_shared.value,
            "payload": {"author_tag": "ragno", "plan": FULL_PLAN},
        },
    )

    return {"author": author, "mate": mate, "refuge": refuge}


def pull(client: TestClient, session: dict[str, str]) -> list[dict]:
    response = client.get(f"/activities/{ACTIVITY}/operations", headers=bearer(session))
    assert response.status_code == 200, response.text
    return response.json()


def plans(log: list[dict]) -> list[dict]:
    return [
        row["payload"]["plan"]
        for row in log
        if row["kind"] in {OperationKind.activity_shared, OperationKind.plan_updated}
    ]


class TestWhatAPlanCarries:
    def test_the_refuge_does_not_get_the_equipment(
        self, client: TestClient, canale: dict[str, dict[str, str]]
    ) -> None:
        """L'equipaggiamento imposto non esce (D198).

        La prova sta nelle due meta': il compagno **ce l'ha**, il rifugio no.
        Senza la prima riga questo test passerebbe anche se il server avesse
        smesso di mandarlo a chiunque.
        """
        assert plans(pull(client, canale["mate"]))[0]["requirements"] == {
            "nut": 10,
            "friend": 8,
        }

        for plan in plans(pull(client, canale["refuge"])):
            assert "requirements" not in plan

    def test_the_refuge_gets_what_it_needs_to_prepare(
        self, client: TestClient, canale: dict[str, dict[str, str]]
    ) -> None:
        """Sottrarre troppo e' un difetto quanto sottrarre troppo poco.

        Un filtro che togliesse anche l'ora di rientro passerebbe il test qui
        sopra e romperebbe il prodotto: senza, il rifugio non puo' accorgersi
        che un ospite non e' tornato, che e' il motivo per cui riceve qualcosa.
        """
        plan = plans(pull(client, canale["refuge"]))[0]

        assert plan["return_deadline"] == "2026-08-15T18:00:00Z"
        assert plan["target"] == "Sigaro Dones"
        assert plan["fallback"] == "Cresta Segantini"
        # **E solo il primo** (D362b): la lista non esce. Al rifugio servono i
        # letti e dove si va, e la seconda alternativa di una cordata non gli
        # dice niente che non sappia gia'. `PLAN_FIELDS` e' un elenco positivo,
        # quindi `fallbacks` resta fuori senza che nessuno lo tolga — questo
        # test e' quel che se ne accorge se qualcuno ce lo mette.
        assert "fallbacks" not in plan
        # Parete e disciplina: senza, D201 non puo' contare niente — due
        # "Cresta Segantini" su due montagne diverse non sono la stessa via.
        assert plan["target_wall"] == "Torrione Costanza"
        assert plan["sport"] == "climbing"
        # La finestra d'attacco, che e' la chiave del conteggio di D201.
        assert plan["attack_window_start"] == "2026-08-15T05:00:00Z"

    def test_a_window_carries_its_hours(
        self, client: TestClient, canale: dict[str, dict[str, str]]
    ) -> None:
        """Su una finestra il rifugio riceve **anche gli orari** (D233).

        Le due date dicono fra quali giorni si sta, non a che ora si arriva e
        a che ora si riparte: sono le due cose che servono a preparare un
        letto. E l'ora di ritorno e' quella da cui il rifugio calcola il
        ritardo, come `return_deadline` su una data certa — senza, su una
        finestra non potrebbe accorgersi che un ospite non e' tornato.
        """
        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(canale["author"]),
            json={
                "op_id": "op-plan-finestra",
                "kind": OperationKind.plan_updated.value,
                "payload": {
                    "plan": {
                        **FULL_PLAN,
                        "date_type": "window",
                        "date": None,
                        "window_start": "2026-08-15T00:00:00Z",
                        "window_end": "2026-08-17T00:00:00Z",
                        "window_departure_at": "2026-08-15T06:00:00Z",
                        "window_return_at": "2026-08-17T17:00:00Z",
                    }
                },
            },
        )

        plan = plans(pull(client, canale["refuge"]))[-1]
        assert plan["window_departure_at"] == "2026-08-15T06:00:00Z"
        assert plan["window_return_at"] == "2026-08-17T17:00:00Z"
        # E quel che non spetta resta fuori anche qui: la potatura non si
        # allenta perche' il piano ha cambiato forma.
        assert "requirements" not in plan

    def test_a_field_nobody_listed_does_not_leak(
        self, client: TestClient, canale: dict[str, dict[str, str]]
    ) -> None:
        """L'elenco e' **positivo**, e questo test e' il motivo.

        Un campo nuovo aggiunto al piano fra sei mesi uscirebbe da solo verso i
        rifugi se il filtro fosse un elenco di divieti. Qui si manda un campo
        che nessuno ha mai nominato e si verifica che non passi.
        """
        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(canale["author"]),
            json={
                "op_id": "op-plan-2",
                "kind": OperationKind.plan_updated.value,
                "payload": {"plan": {**FULL_PLAN, "inventato_domani": "un segreto"}},
            },
        )

        for plan in plans(pull(client, canale["refuge"])):
            assert "inventato_domani" not in plan

    def test_the_route_itself_does_not_reach_the_refuge(
        self, client: TestClient, canale: dict[str, dict[str, str]]
    ) -> None:
        """La via che viaggia col piano (D606) e' per la cordata.

        Una via scritta da chi organizza porta **le coordinate della sua
        parete**: al rifugio bastano i nomi, e quelle non gli spettano -- ne'
        sull'obiettivo, ne' dentro i ripieghi.
        """
        carried = {"catalog": {"luoghi": [{"nome": "Falesia privata", "lat": 45.9}]}}
        plan = {
            **FULL_PLAN,
            "target_route": carried,
            "fallbacks": [{"name": "Boga", "wall": "Grignetta", "route": carried}],
        }
        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(canale["author"]),
            json={
                "op_id": "op-plan-3",
                "kind": OperationKind.plan_updated.value,
                "payload": {"plan": plan},
            },
        )

        # Alla cordata arriva intera...
        assert any("target_route" in p for p in plans(pull(client, canale["mate"])))
        # ...al rifugio no, in nessuna delle due forme.
        for seen in plans(pull(client, canale["refuge"])):
            assert "target_route" not in seen
            assert "fallbacks" not in seen


class TestWhatTheLogCarries:
    def test_the_refuge_does_not_watch_the_party_form(
        self, client: TestClient, canale: dict[str, dict[str, str]]
    ) -> None:
        """Chi entra e chi esce non e' affare del rifugio (D198).

        Sapere che `@chiodo` ha detto di no a `@ragno` non serve a preparare un
        letto, e un dato che non serve e' un dato che non si manda.
        """
        arrivati = {row["kind"] for row in pull(client, canale["refuge"])}

        assert OperationKind.member_invited not in arrivati
        assert OperationKind.member_notified not in arrivati
        # Il compagno invece le vede: sono la sua cordata.
        assert OperationKind.member_invited in {row["kind"] for row in pull(client, canale["mate"])}

    def test_the_status_appears_only_once_started(
        self, client: TestClient, canale: dict[str, dict[str, str]]
    ) -> None:
        """Prima di partire non c'e' niente da dire (D198).

        Un'uscita `planned` e' un'intenzione, e il rifugio la vede gia' come
        prenotazione. Dichiararla `planned` una seconda volta non aggiunge
        niente.
        """
        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(canale["author"]),
            json={
                "op_id": "op-planned",
                "kind": OperationKind.activity_status_set.value,
                "payload": {"status": "planned"},
            },
        )

        stati = [
            row["payload"]["status"]
            for row in pull(client, canale["refuge"])
            if row["kind"] == OperationKind.activity_status_set
        ]
        assert stati == []

        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(canale["author"]),
            json={
                "op_id": "op-started",
                "kind": OperationKind.activity_status_set.value,
                "payload": {"status": "started"},
            },
        )

        stati = [
            row["payload"]["status"]
            for row in pull(client, canale["refuge"])
            if row["kind"] == OperationKind.activity_status_set
        ]
        assert stati == ["started"]


class TestWhoTheFilterAppliesTo:
    def test_a_mate_still_reads_everything(
        self, client: TestClient, canale: dict[str, dict[str, str]]
    ) -> None:
        """Il filtro e' per i rifugi e per nessun altro.

        Una potatura che scattasse anche per i compagni romperebbe F3 senza che
        nessun test di F3 se ne accorga: quelli guardano due utenti, e nessuno
        dei due e' un rifugio.
        """
        log = pull(client, canale["mate"])

        assert plans(log)[0] == FULL_PLAN
        assert OperationKind.member_invited in {row["kind"] for row in log}

    def test_a_refuge_reads_its_own_channel_whole(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        """Un rifugio che ha aperto un canale suo ne legge tutto.

        Non e' un caso che si produca oggi — un rifugio non pianifica uscite —
        ma potarlo gli nasconderebbe le **sue stesse righe**, che e' il genere
        di difetto che si scopre il giorno che il caso arriva.
        """
        # «Anche Utente»: condividere un'uscita e' da Utente.
        store.verify_refuge(
            tag=REFUGE_TAG, email=REFUGE_EMAIL, verified_by=None, now=NOW, user_role=True
        )
        refuge = sign_in_refuge(client, google)
        mio = "activity-del-rifugio"

        client.put(f"/activities/{mio}/share", headers=bearer(refuge))
        client.post(
            f"/activities/{mio}/operations",
            headers=bearer(refuge),
            json={
                "op_id": "op-mio",
                "kind": OperationKind.activity_shared.value,
                "payload": {"author_tag": refuge["user_tag"], "plan": FULL_PLAN},
            },
        )

        response = client.get(f"/activities/{mio}/operations", headers=bearer(refuge))
        assert response.json()[0]["payload"]["plan"] == FULL_PLAN


class TestTheChainStillAddsUp:
    def test_sequences_and_hashes_are_not_rewritten(
        self, client: TestClient, canale: dict[str, dict[str, str]]
    ) -> None:
        """Il filtro **sottrae**, non riscrive (S4).

        Le righe che restano escono con la sequenza e l'impronta che hanno sul
        server. Rinumerarle per fare bella figura vorrebbe dire che l'impronta
        non torna piu', e la catena e' li' apposta per accorgersi di una riga
        riscritta — riscriverla noi la renderebbe cieca proprio a quello.
        """
        intero = {row["seq"]: row for row in pull(client, canale["mate"])}
        potato = pull(client, canale["refuge"])

        assert potato, "il rifugio deve pur ricevere qualcosa"
        for row in potato:
            originale = intero[row["seq"]]
            assert row["entry_hash"] == originale["entry_hash"]
            assert row["op_id"] == originale["op_id"]
            assert row["actor_id"] == originale["actor_id"]
