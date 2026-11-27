"""Una condivisione se ne va quando ha raggiunto tutti (D202).

La regola in due meta', e la seconda e' quella che la rende applicabile:

- **finche' anche un solo destinatario non ha letto, resta.** Buttarla prima
  vorrebbe dire perdere il piano di chi era senza campo, che e' il caso normale
  in montagna e non quello raro;
- **dopo una settimana senza riuscirci, se ne va lo stesso.** Chi ha cambiato
  telefono o non aprira' mai piu' l'app non deve poter tenere aperto per sempre
  un canale che nessuno leggera' — sarebbe l'archivio che ADR 0002 vieta.

`purge_expired` resta sotto a tutto: trenta giorni e via, consegnato o no.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from four_monkeys_api.app import create_app
from four_monkeys_api.auth import AuthError, GoogleIdentity
from four_monkeys_api.config import Settings
from four_monkeys_api.operations import OperationKind
from four_monkeys_api.store import RATING_WINDOW, UNDELIVERED_TTL, Store

CLIENT_ID = "123456.apps.googleusercontent.com"
ACTIVITY = "activity-sigaro-dones"
NOW = datetime(2026, 8, 9, 8, 0, tzinfo=UTC)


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
        yield created


def bearer(session: dict[str, str]) -> dict[str, str]:
    return {"Authorization": f"Bearer {session['token']}"}


def sign_in_as(client: TestClient, google: FakeGoogle, email: str, tag: str) -> dict[str, str]:
    google.add(f"id-{email}", email)
    session = client.post("/auth/google", json={"id_token": f"id-{email}"}).json()
    claimed = client.put("/me/tag", headers=bearer(session), json={"user_tag": tag})
    assert claimed.status_code == 200, claimed.text
    return session


@pytest.fixture
def cordata(client: TestClient, google: FakeGoogle) -> dict[str, dict[str, str]]:
    """Un'uscita condivisa con due compagni, e un piano gia' scritto."""
    author = sign_in_as(client, google, "autore@example.com", "ragno")
    first = sign_in_as(client, google, "primo@example.com", "chiodo")
    second = sign_in_as(client, google, "secondo@example.com", "moschettone")

    client.put(f"/activities/{ACTIVITY}/share", headers=bearer(author))
    for tag in ("chiodo", "moschettone"):
        client.post(
            f"/activities/{ACTIVITY}/invitations",
            headers=bearer(author),
            json={"user_tag": tag},
        )
    client.post(
        f"/activities/{ACTIVITY}/operations",
        headers=bearer(author),
        json={
            "op_id": "op-plan",
            "kind": OperationKind.activity_shared.value,
            "payload": {"author_tag": "ragno", "plan": {"target": "Sigaro Dones"}},
        },
    )

    return {"author": author, "first": first, "second": second}


def pull(client: TestClient, who: dict[str, str], after: int = 0):
    return client.get(
        f"/activities/{ACTIVITY}/operations",
        headers=bearer(who),
        params={"after": after},
    )


class TestTheReceipt:
    def test_pulling_records_the_delivery(self, client: TestClient, store: Store, cordata) -> None:
        """La ricevuta e' la lettura: il server la vede da se'.

        Non e' l'app a dire "l'ho preso" — sarebbe una richiesta in piu' a ogni
        giro, e un ack perso rimanderebbe la cancellazione di una settimana.
        """
        assert not store.fully_delivered(ACTIVITY)

        pull(client, cordata["first"])
        pull(client, cordata["second"])

        assert store.fully_delivered(ACTIVITY)

    def test_one_missing_is_enough_to_keep_it(
        self, client: TestClient, store: Store, cordata
    ) -> None:
        """**Finche' anche uno solo non ha letto, resta.**"""
        pull(client, cordata["first"])

        assert not store.fully_delivered(ACTIVITY)
        assert store.purge_delivered(NOW) == 0

    def test_a_new_line_reopens_the_delivery(
        self, client: TestClient, store: Store, clock: Now, cordata
    ) -> None:
        """Un piano corretto e' qualcosa di nuovo da consegnare.

        E' il caso che rende sbagliato tenere un booleano invece della
        sequenza: "ha letto" senza dire **fin dove** butterebbe una correzione
        che nessuno ha ancora visto.
        """
        pull(client, cordata["first"])
        pull(client, cordata["second"])
        assert store.fully_delivered(ACTIVITY)

        clock.at = NOW + timedelta(hours=2)
        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(cordata["author"]),
            json={
                "op_id": "op-corretto",
                "kind": OperationKind.plan_updated.value,
                "payload": {"plan": {"target": "Cresta Segantini"}},
            },
        )

        assert not store.fully_delivered(ACTIVITY)
        assert store.purge_delivered(clock.at) == 0

    def test_a_partial_reread_does_not_undo_the_receipt(
        self, client: TestClient, store: Store, clock: Now, cordata
    ) -> None:
        """La ricevuta non torna mai indietro.

        Il caso vero non e' rileggere tutto — `after=0` riporta l'ultima riga
        comunque — e' una lettura che si **ferma prima**: un telefono che
        chiede a partire da un segnalibro vecchio e riceve solo un pezzo di
        coda. Senza il `MAX`, quella lettura parziale abbasserebbe la ricevuta
        e riaprirebbe una condivisione pronta a chiudersi.
        """
        pull(client, cordata["first"])
        pull(client, cordata["second"])
        assert store.fully_delivered(ACTIVITY)

        # Una consegna piu' bassa arrivata dopo: e' quel che succede se due
        # letture si accavallano, o se un giorno qualcuno segnasse la consegna
        # da un'altra strada. Si scrive **sullo store** e non con una `GET`
        # perche' l'endpoint oggi non puo' produrla — ma la regola sta nel
        # metodo, ed e' li' che va tenuta.
        store.delivered(
            ACTIVITY,
            user_id=cordata["first"]["user_id"],
            up_to_seq=1,
            now=clock.at,
        )

        assert store.fully_delivered(ACTIVITY)

    def test_asking_when_there_is_nothing_new_changes_nothing(
        self, client: TestClient, store: Store, cordata
    ) -> None:
        """Chiedere e non ricevere niente non e' una consegna."""
        pull(client, cordata["first"])

        # Il secondo chiede da dopo l'ultima riga: non riceve niente.
        assert pull(client, cordata["second"], after=99).json() == []
        assert not store.fully_delivered(ACTIVITY)


class TestClosingTheChannel:
    def test_delivered_to_everybody_goes(self, client: TestClient, store: Store, cordata) -> None:
        # L'uscita e' **conclusa**: senza, "consegnato" non basta a chiudere il
        # canale, perche' un'uscita viva ha altre righe da scrivere (D208).
        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(cordata["author"]),
            json={
                "op_id": "op-fine",
                "kind": OperationKind.activity_status_set.value,
                "payload": {"status": "returned"},
            },
        )
        pull(client, cordata["author"])
        pull(client, cordata["first"])
        pull(client, cordata["second"])

        # **Passata la finestra dei voti** (D400): finita e consegnata non
        # basta piu', perche' il voto si scrive dopo la fine (D373).
        assert store.purge_delivered(NOW) == 0
        dopo = NOW + RATING_WINDOW + timedelta(seconds=1)
        assert store.purge_delivered(dopo) == 1
        # E sparisce davvero: chi chiede dopo non trova piu' niente.
        assert pull(client, cordata["first"]).status_code == 404

    def test_somebody_who_left_is_not_waited_for(
        self, client: TestClient, store: Store, cordata
    ) -> None:
        """Chi se n'e' andato non conta: non gli spetta piu' niente."""
        pull(client, cordata["first"])
        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(cordata["second"]),
            json={
                "op_id": "op-esco",
                "kind": OperationKind.member_left.value,
                "payload": {},
                "subject_id": cordata["second"]["user_id"],
            },
        )
        # Conclusa, come sopra: qui si prova **chi si aspetta**, non quando si
        # chiude, e senza uno stato terminale non si chiuderebbe comunque (D208).
        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(cordata["author"]),
            json={
                "op_id": "op-fine",
                "kind": OperationKind.activity_status_set.value,
                "payload": {"status": "returned"},
            },
        )

        # Il primo deve rileggere: l'uscita del secondo e' una riga nuova.
        pull(client, cordata["author"])
        pull(client, cordata["first"])

        assert store.purge_delivered(NOW + RATING_WINDOW + timedelta(seconds=1)) == 1

    def test_after_a_week_it_goes_anyway(self, client: TestClient, store: Store, cordata) -> None:
        """**Il tetto.** Chi non si collega non tiene aperto per sempre."""
        pull(client, cordata["first"])

        assert store.purge_delivered(NOW + timedelta(days=6)) == 0
        assert store.purge_delivered(NOW + UNDELIVERED_TTL + timedelta(seconds=1)) == 1

    def test_the_week_runs_from_the_last_line(
        self, client: TestClient, store: Store, clock: Now, cordata
    ) -> None:
        """Si conta dall'ultima riga, non dalla condivisione.

        Altrimenti la settimana non sarebbe una finestra di consegna ma una
        scadenza travestita: un piano corretto il sesto giorno sparirebbe il
        settimo, con un giorno solo per arrivare a chi lo aspetta.
        """
        clock.at = NOW + timedelta(days=6)
        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(cordata["author"]),
            json={
                "op_id": "op-tardi",
                "kind": OperationKind.plan_updated.value,
                "payload": {"plan": {"target": "Cresta Segantini"}},
            },
        )

        # Sette giorni dalla condivisione, ma uno solo dall'ultima riga.
        assert store.purge_delivered(NOW + timedelta(days=7, seconds=1)) == 0
        assert store.purge_delivered(clock.at + UNDELIVERED_TTL + timedelta(seconds=1)) == 1

    def test_a_channel_nobody_was_invited_to_is_left_alone(
        self, client: TestClient, store: Store, google: FakeGoogle
    ) -> None:
        """Senza destinatari non c'e' niente da consegnare.

        Restituire "consegnato" lo farebbe sparire un istante dopo il `share`,
        prima che l'autore faccia in tempo a invitare qualcuno. Per questi vale
        la scadenza di sempre.
        """
        author = sign_in_as(client, google, "solo@example.com", "eremita")
        client.put("/activities/da-solo/share", headers=bearer(author))
        client.post(
            "/activities/da-solo/operations",
            headers=bearer(author),
            json={
                "op_id": "op-solo",
                "kind": OperationKind.activity_shared.value,
                "payload": {"author_tag": "eremita", "plan": {}},
            },
        )

        assert not store.fully_delivered("da-solo")
        assert store.purge_delivered(NOW + timedelta(days=30)) == 0

    def test_an_invitation_nobody_answered_is_not_delivered(
        self, client: TestClient, store: Store, google: FakeGoogle
    ) -> None:
        """Invitato e mai collegato: non e' consegna, e il canale resta.

        Senza il controllo sull'ultima riga, "il minimo consegnato copre tutto"
        sarebbe vero per vacuita' — zero copre zero — e la condivisione
        sparirebbe fra l'invito e il primo piano, cioe' proprio mentre chi e'
        stato invitato sta per andare a prenderselo.
        """
        author = sign_in_as(client, google, "muto@example.com", "silenzio")
        # Un destinatario c'e' — altrimenti si proverebbe il caso qui sopra,
        # non questo — ma non e' ancora stata scritta nessuna riga.
        sign_in_as(client, google, "invitato@example.com", "chiodo")
        client.put("/activities/muta/share", headers=bearer(author))
        client.post(
            "/activities/muta/invitations",
            headers=bearer(author),
            json={"user_tag": "chiodo"},
        )

        assert not store.fully_delivered("muta")
        assert store.purge_delivered(NOW) == 0
        # Il tetto pero' vale lo stesso: passata la settimana senza che
        # l'invitato si sia mai collegato, il canale se ne va. E' la meta' che
        # rende la regola applicabile — un invito mandato a un tag sbagliato
        # non deve restare aperto per sempre.
        assert store.purge_delivered(NOW + UNDELIVERED_TTL + timedelta(days=1)) == 1


class TestALiveOutingKeepsItsChannel:
    """**Consegnato non vuol dire finito** (D208).

    Trovato sul campo il 2026-08-09, non dai test: il `GET` rispondeva 404 su
    un'uscita ancora viva, e il piano non arrivava mai. Tutti avevano letto
    tutto quel che c'era *in quel momento* — e in quel momento l'uscita non era
    nemmeno partita.
    """

    def _read_all(self, client: TestClient, cordata) -> None:
        for who in ("author", "first", "second"):
            pull(client, cordata[who])

    def test_a_planned_outing_is_not_swept(self, client: TestClient, store: Store, cordata) -> None:
        """Il caso del rapporto: letto da tutti, ma si parte domani."""
        self._read_all(client, cordata)

        assert store.purge_delivered(NOW) == 0
        assert pull(client, cordata["first"]).status_code == 200

    def test_a_started_outing_is_not_swept(self, client: TestClient, store: Store, cordata) -> None:
        """Il caso peggiore: qualcuno **e' in parete**.

        Chiudere qui vuol dire 404 a chi e' fuori e watchdog spento (D7)
        sull'unica uscita che stava sorvegliando.
        """
        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(cordata["author"]),
            json={
                "op_id": "op-avvio",
                "kind": OperationKind.activity_status_set.value,
                "payload": {"status": "started"},
            },
        )
        self._read_all(client, cordata)

        assert store.purge_delivered(NOW) == 0
        assert pull(client, cordata["first"]).status_code == 200

    def test_an_overdue_outing_is_not_swept(
        self, client: TestClient, store: Store, cordata
    ) -> None:
        """`overdue` non e' terminale: da li' si torna a `returned` (D158).

        Ed e' il momento in cui quel canale serve **di piu'**: e' la strada su
        cui deve poter passare il rientro dichiarato da chiunque (D144).
        """
        for op_id, state in (("op-avvio", "started"), ("op-tardi", "overdue")):
            client.post(
                f"/activities/{ACTIVITY}/operations",
                headers=bearer(cordata["author"]),
                json={
                    "op_id": op_id,
                    "kind": OperationKind.activity_status_set.value,
                    "payload": {"status": state},
                },
            )
        self._read_all(client, cordata)

        assert store.purge_delivered(NOW) == 0
        assert pull(client, cordata["first"]).status_code == 200

    def test_a_finished_outing_still_goes(self, client: TestClient, store: Store, cordata) -> None:
        """E quando **e' finita davvero**, se ne va: D202 vale ancora."""
        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(cordata["author"]),
            json={
                "op_id": "op-fine",
                "kind": OperationKind.activity_status_set.value,
                "payload": {"status": "returned"},
            },
        )
        self._read_all(client, cordata)

        assert store.purge_delivered(NOW + RATING_WINDOW + timedelta(seconds=1)) == 1

    def test_an_outing_never_closed_still_hits_the_ceiling(
        self, client: TestClient, store: Store, cordata
    ) -> None:
        """Il tetto raccoglie chi non ha mai dichiarato il rientro.

        Senza, aspettare uno stato terminale terrebbe aperto per sempre il
        canale di chi si e' dimenticato di chiudere l'uscita — che e' il
        modo piu' comune in cui un'uscita finisce.
        """
        self._read_all(client, cordata)

        assert store.purge_delivered(NOW + UNDELIVERED_TTL + timedelta(seconds=1)) == 1


class TestTheFloorStays:
    def test_thirty_days_still_wins(self, client: TestClient, store: Store, cordata) -> None:
        """`purge_expired` resta il pavimento sotto tutto (ADR 0002, D104).

        Nessuno ha letto e la settimana la salverebbe soltanto se qualcuno
        rispondesse: a trenta giorni se ne va comunque, consegnata o no.
        """
        assert store.purge_expired(NOW + timedelta(days=31)) == 1


class TestTheVoteComesAfterTheEnd:
    """Il voto si da' a uscita conclusa (D373), cioe' **dopo** il terminale."""

    def test_a_returned_channel_is_not_closed_while_a_vote_may_still_come(
        self, client: TestClient, store: Store, clock: Now, cordata
    ) -> None:
        """Il guasto: `returned` chiudeva il canale, e il voto trovava un 404.

        `purge_delivered` chiama `returned` e `cancelled` « gli unici due dopo
        cui nessuno scrive piu' », ma D373 ha introdotto proprio un'operazione
        che si scrive dopo: `activity_rated`. Chiuso il canale, il voto di ogni
        compagno restava sul suo telefono e la media divergeva su ognuno.
        """
        client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(cordata["author"]),
            json={
                "op_id": "op-rientro",
                "kind": OperationKind.activity_status_set.value,
                "payload": {"status": "returned"},
            },
        )
        pull(client, cordata["first"])
        pull(client, cordata["second"])
        assert store.fully_delivered(ACTIVITY)

        store.purge_delivered(clock.at)

        rated = client.post(
            f"/activities/{ACTIVITY}/operations",
            headers=bearer(cordata["first"]),
            json={
                "op_id": "op-voto",
                "kind": OperationKind.activity_rated.value,
                "subject_id": cordata["first"]["user_id"],
                "payload": {"stars": 4, "user_tag": "chiodo"},
            },
        )
        assert rated.status_code == 201, rated.text
