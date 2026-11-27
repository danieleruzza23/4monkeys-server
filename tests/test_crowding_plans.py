"""Il conteggio dell'affollamento sul server di zona (D213, ADR 0004).

**Il server e' un nodo: il traffico gli passa davanti comunque**, e da quel
transito ricava un numero. Non e' un dato in piu' che sale — e' una lettura di
quel che c'e' gia' — ed e' la ragione per cui **il conto torna**: se contasse
solo chi accende un interruttore, il totale sarebbe un pavimento e nessuno
saprebbe di quanto.

Tre cose da tenere:

- **il conto torna**: chi condivide viene contato, abbia acceso o no
  «Pubblica nella Community»;
- **i nomi sono meno del totale**, e la differenza sono le `unknown`. Il
  server conta senza raccogliere nominativi, quindi di quelle sa che ci sono
  e non chi sono;
- **il server non sa di chi sia nessuna riga.** Non e' una promessa di
  comportamento, e' che la colonna non c'e' — un test guarda la tabella.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from four_monkeys_api.app import create_app
from four_monkeys_api.auth import AuthError, GoogleIdentity
from four_monkeys_api.config import Settings
from four_monkeys_api.crowding import MAX_WINDOW_DAYS
from four_monkeys_api.operations import OperationKind
from four_monkeys_api.store import PLAN_TTL, Store

CLIENT_ID = "123456.apps.googleusercontent.com"
NOW = datetime(2026, 8, 10, 8, 0, tzinfo=UTC)
DAY = datetime(2026, 8, 15, tzinfo=UTC)

#: Il rifugio scritto nel codice per le prove (D196, `refuges.py`). La coppia
#: tag piu' casella e' l'unica prova che esista: dichiararsi rifugio non basta.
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


def share(
    client: TestClient,
    who: dict[str, str],
    activity_id: str,
    *,
    target: str = "Sigaro Dones",
    wall: str = "Grignetta",
    fallback: str | None = None,
    fallback_wall: str = "",
    fallbacks: list[tuple[str, str]] | None = None,
    date_type: str = "exact",
    day: datetime | None = DAY,
    attack_from: datetime | None = datetime(2026, 8, 15, 6, tzinfo=UTC),
    attack_to: datetime | None = datetime(2026, 8, 15, 7, tzinfo=UTC),
    op_id: str | None = None,
    kind: OperationKind = OperationKind.activity_shared,
    party: list[str] | None = None,
):
    """Condivide un'uscita: **e' l'unico modo di entrare nel conteggio.**

    Non c'e' nessun endpoint per mettere una riga a mano, ed e' voluto: chi
    potesse scriverle direttamente gonfierebbe il numero di chiunque.
    """
    if kind is OperationKind.activity_shared:
        client.put(f"/activities/{activity_id}/share", headers=bearer(who))

    plan: dict[str, object] = {"date_type": date_type, "target": target, "target_wall": wall}
    if day is not None:
        plan["date"] = day.isoformat()
    if attack_from:
        plan["attack_window_start"] = attack_from.isoformat()
    if attack_to:
        plan["attack_window_end"] = attack_to.isoformat()
    if fallback:
        plan["fallback"] = fallback
        plan["fallback_wall"] = fallback_wall
    if fallbacks is not None:
        # Come li manda un device aggiornato (v68, D362e): la lista **e** il
        # primo nei campi piatti, che e' quel che legge chi non l'ha fatto.
        plan["fallbacks"] = [
            {"name": name, "wall": wall_of, "place": None} for name, wall_of in fallbacks
        ]
        if fallbacks:
            plan["fallback"], plan["fallback_wall"] = fallbacks[0]
    if party is not None:
        plan["party"] = party

    return client.post(
        f"/activities/{activity_id}/operations",
        headers=bearer(who),
        json={
            "op_id": op_id or f"op-{activity_id}",
            "kind": kind.value,
            "payload": {"author_tag": who["user_tag"], "plan": plan},
        },
    )


def count(
    client: TestClient,
    who: dict[str, str],
    *,
    activity_id: str | None = None,
    route: str = "Sigaro Dones",
    wall: str = "Grignetta",
    day: datetime = DAY,
):
    params = {"route": route, "wall": wall, "day": day.isoformat()}
    if activity_id:
        params["activity_id"] = activity_id
    return client.get("/crowding/count", headers=bearer(who), params=params)


def publish(client: TestClient, who: dict[str, str], activity_id: str, published: bool = True):
    return client.put(
        f"/activities/{activity_id}/crowding/name",
        headers=bearer(who),
        json={"published": published},
    )


class TestTheNodeCounts:
    def test_sharing_is_enough_to_be_counted(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        """**Il conto torna**: nessun interruttore da accendere per esserci.

        E' la differenza fra un conteggio e un sondaggio fra volontari: il
        traffico passa dal nodo comunque, e contarlo non fa salire niente di
        nuovo.
        """
        a = sign_in_as(client, google, "a@example.com", "ragno")
        assert share(client, a, "act-a").status_code == 201

        assert len(store.plans_on(route="sigaro dones", wall="grignetta", day=DAY)) == 1

    def test_who_shares_sees_the_others_but_not_themselves(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """Il numero risponde a "chi trovo": contarsi vorrebbe dire che una
        cordata sola in parete ne trova una."""
        a = sign_in_as(client, google, "a@example.com", "ragno")
        b = sign_in_as(client, google, "b@example.com", "chiodo")
        share(client, a, "act-a")
        share(client, b, "act-b")

        got = count(client, a, activity_id="act-a").json()
        assert got["on_target"] == 1
        assert got["participating"] == 1

    def test_alone_on_the_route_finds_nobody(self, client: TestClient, google: FakeGoogle) -> None:
        """Zero e' un valore come gli altri e si scrive (D214)."""
        a = sign_in_as(client, google, "a@example.com", "ragno")
        share(client, a, "act-a")

        got = count(client, a, activity_id="act-a").json()
        assert (got["participating"], got["unknown"], got["tags"]) == (0, 0, [])

    def test_the_fallback_is_counted_on_its_own_route(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """Un'uscita entra nel conteggio **due volte**, su due vie diverse.

        Sull'obiettivo come presenza, sul ripiego come "forse": sono due
        informazioni diverse su due pareti diverse, e tenerne una sola
        perderebbe quella che serve a chi guarda l'altra via.
        """
        a = sign_in_as(client, google, "a@example.com", "ragno")
        b = sign_in_as(client, google, "b@example.com", "chiodo")
        share(client, a, "act-a", fallback="Cresta Segantini", fallback_wall="Grignetta")
        share(client, b, "act-b", target="Cresta Segantini")

        # Chi va sulla Segantini trova una cordata che ce l'ha come ripiego.
        got = count(client, b, activity_id="act-b", route="Cresta Segantini").json()
        assert (got["on_target"], got["on_fallback"]) == (0, 1)

    def test_only_the_first_fallback_is_counted(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """Quattro ripieghi dichiarati, **una riga sola** di ripiego (D362a).

        Contarli tutti darebbe cinque righe per giorno invece di due, e chi
        guarda una via qualunque troverebbe sempre qualcuno: il numero che un
        rifugio legge crescerebbe per un gesto che in parete non porta nessuno.
        Un ripiego non e' una presenza, e' una presenza condizionata.
        """
        a = sign_in_as(client, google, "a@example.com", "ragno")
        b = sign_in_as(client, google, "b@example.com", "chiodo")
        share(
            client,
            a,
            "act-a",
            fallbacks=[
                ("Cresta Segantini", "Grignetta"),
                ("Boga", "Grignetta"),
                ("Cassin", "Grignetta"),
                ("Dorn", "Grignetta"),
            ],
        )

        # Il primo si conta, come sempre.
        share(client, b, "act-b", target="Cresta Segantini")
        got = count(client, b, activity_id="act-b", route="Cresta Segantini").json()
        assert (got["on_target"], got["on_fallback"]) == (0, 1)

        # Dal secondo in poi **nessuno**: quelle vie non hanno nessuna cordata.
        for altra in ("Boga", "Cassin", "Dorn"):
            got = count(client, b, activity_id="act-b", route=altra).json()
            assert (got["on_target"], got["on_fallback"]) == (0, 0), altra

    def test_four_fallbacks_do_not_overwrite_each_other(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        """La chiave dei conteggi **non collide** (D362a).

        `{activity_id}:fallback:{day}` regge finche' di ripieghi se ne conta
        uno. Il giorno in cui se ne contasse piu' d'uno le righe si
        sovrascriverebbero a vicenda **senza nessun errore**: questo test
        misura quante ne restano, che e' l'unico modo di accorgersene.
        """
        a = sign_in_as(client, google, "a@example.com", "ragno")
        share(
            client,
            a,
            "act-a",
            fallbacks=[("Cresta Segantini", "Grignetta"), ("Boga", "Grignetta")],
        )

        # Si guarda la **chiave** delle righe, non l'API dello store: e'
        # l'unico modo di accorgersi di una collisione, che non da' errore.
        with store._read() as db:
            rows = db.execute(
                "SELECT row_id FROM crowding_plans WHERE row_id LIKE 'act-a:%'"
            ).fetchall()

        # Due: l'obiettivo e il primo ripiego, per un giorno solo.
        assert len(rows) == 2
        assert len({row["row_id"] for row in rows}) == 2

    def test_the_two_figures_stay_apart(self, client: TestClient, google: FakeGoogle) -> None:
        """**Sommarle direbbe una cosa falsa** (D201)."""
        a = sign_in_as(client, google, "a@example.com", "ragno")
        b = sign_in_as(client, google, "b@example.com", "chiodo")
        share(client, a, "act-a")
        share(
            client,
            b,
            "act-b",
            target="Altra via",
            fallback="Sigaro Dones",
            fallback_wall="Grignetta",
        )

        got = count(client, a, activity_id="act-a").json()
        assert (got["on_target"], got["on_fallback"]) == (0, 1)

    def test_a_project_is_not_counted(self, client: TestClient, google: FakeGoogle) -> None:
        """Un progetto non ha un giorno: metterlo in un conteggio per giorno
        vorrebbe dire sceglierne uno al posto di chi non l'ha scelto."""
        a = sign_in_as(client, google, "a@example.com", "ragno")
        share(client, a, "act-a", date_type="project", day=None)

        assert count(client, a, activity_id="act-a").json()["participating"] == 0

    def test_a_window_is_not_counted_either(self, client: TestClient, google: FakeGoogle) -> None:
        """Il caso che si dimentica, perche' una finestra *sembra* datata."""
        a = sign_in_as(client, google, "a@example.com", "ragno")
        share(client, a, "act-a", date_type="window", day=DAY)

        assert count(client, a, activity_id="act-a").json()["participating"] == 0

    def test_correcting_the_plan_does_not_count_twice(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        """**Correggere aggiorna, non accumula.**

        Senza, un piano corretto tre volte conterebbe per tre cordate — e un
        numero troppo alto non ha l'aria di un errore.
        """
        a = sign_in_as(client, google, "a@example.com", "ragno")
        share(client, a, "act-a")
        for i in range(3):
            share(
                client,
                a,
                "act-a",
                kind=OperationKind.plan_updated,
                op_id=f"op-fix-{i}",
            )

        assert len(store.plans_on(route="sigaro dones", wall="grignetta", day=DAY)) == 1

    def test_a_plan_that_loses_its_fallback_stops_counting_it(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        """**Il caso in mezzo** (R22): il piano non cresce soltanto, si accorcia.

        Correggendo si puo' **togliere** il ripiego, e lasciare la riga vecchia
        conterebbe una cordata su una via che nessuno ha piu' dichiarato.
        """
        a = sign_in_as(client, google, "a@example.com", "ragno")
        share(client, a, "act-a", fallback="Cresta Segantini", fallback_wall="Grignetta")
        assert store.plans_on(route="cresta segantini", wall="grignetta", day=DAY)

        share(client, a, "act-a", kind=OperationKind.plan_updated, op_id="op-senza")

        assert store.plans_on(route="cresta segantini", wall="grignetta", day=DAY) == []

    def test_far_in_time_is_not_crowding(self, client: TestClient, google: FakeGoogle) -> None:
        """Stesso giorno, stessa via, ore lontane: non ci si incontra."""
        a = sign_in_as(client, google, "a@example.com", "ragno")
        b = sign_in_as(client, google, "b@example.com", "chiodo")
        share(client, a, "act-a")
        share(
            client,
            b,
            "act-b",
            attack_from=datetime(2026, 8, 15, 14, tzinfo=UTC),
            attack_to=datetime(2026, 8, 15, 15, tzinfo=UTC),
        )

        assert count(client, a, activity_id="act-a").json()["participating"] == 0

    def test_the_half_hour_margin_catches_the_edges(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """5–6 e 6:15–7 non si toccano, e in parete si vedono eccome."""
        a = sign_in_as(client, google, "a@example.com", "ragno")
        b = sign_in_as(client, google, "b@example.com", "chiodo")
        share(
            client,
            a,
            "act-a",
            attack_from=datetime(2026, 8, 15, 5, tzinfo=UTC),
            attack_to=datetime(2026, 8, 15, 6, tzinfo=UTC),
        )
        share(
            client,
            b,
            "act-b",
            attack_from=datetime(2026, 8, 15, 6, 15, tzinfo=UTC),
            attack_to=datetime(2026, 8, 15, 7, tzinfo=UTC),
        )

        assert count(client, a, activity_id="act-a").json()["on_target"] == 1

    def test_the_same_name_on_another_wall_is_another_route(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """Due "Cresta Segantini" su due montagne non sono la stessa via."""
        a = sign_in_as(client, google, "a@example.com", "ragno")
        b = sign_in_as(client, google, "b@example.com", "chiodo")
        share(client, a, "act-a", target="Cresta Segantini", wall="Grignetta")
        share(client, b, "act-b", target="Cresta Segantini", wall="Resegone")

        got = count(client, a, activity_id="act-a", route="Cresta Segantini").json()
        assert got["participating"] == 0

    def test_case_does_not_split_a_route_in_two(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """ "Sigaro Dones" e "sigaro dones" sono la stessa via."""
        a = sign_in_as(client, google, "a@example.com", "ragno")
        b = sign_in_as(client, google, "b@example.com", "chiodo")
        share(client, a, "act-a", target="Sigaro Dones")
        share(client, b, "act-b", target="  sigaro dones  ")

        got = count(client, a, activity_id="act-a", route="SIGARO DONES").json()
        assert got["on_target"] == 1

    def test_without_an_activity_it_counts_the_whole_day(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """Chi guarda una via **prima** di pianificarci sopra.

        Senza un'uscita propria non c'e' una finestra rispetto a cui essere
        vicini, e la domanda diventa "quante ce ne sono in giornata" — che e'
        un'altra domanda, e va risposta come tale invece che con zero.
        """
        a = sign_in_as(client, google, "a@example.com", "ragno")
        b = sign_in_as(client, google, "b@example.com", "chiodo")
        curious = sign_in_as(client, google, "c@example.com", "moschettone")
        share(client, a, "act-a")
        share(
            client,
            b,
            "act-b",
            attack_from=datetime(2026, 8, 15, 15, tzinfo=UTC),
            attack_to=datetime(2026, 8, 15, 16, tzinfo=UTC),
        )

        assert count(client, curious).json()["participating"] == 2


class TestTheUnknownOnes:
    def test_who_did_not_publish_is_counted_as_unknown(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """**La cifra che regge tutto.**

        Il server conta senza raccogliere nominativi: di chi non ha acceso
        «Pubblica nella Community» sa che c'e' e non chi e'. Dirlo e' piu'
        onesto che tacerlo, e permette al totale di tornare.
        """
        a = sign_in_as(client, google, "a@example.com", "ragno")
        b = sign_in_as(client, google, "b@example.com", "chiodo")
        c = sign_in_as(client, google, "c@example.com", "moschettone")
        share(client, a, "act-a")
        share(client, b, "act-b")
        share(client, c, "act-c")
        publish(client, b, "act-b")

        got = count(client, a, activity_id="act-a").json()
        assert got["participating"] == 2
        assert got["tags"] == ["chiodo"]
        # Due cordate, un nome: l'altra c'e' e non si sa chi sia.
        assert got["unknown"] == 1

    def test_the_unknown_count_never_goes_negative(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """Se i nomi fossero piu' del totale il conto sarebbe rotto altrove, e
        un -1 nasconderebbe il guasto dietro un numero assurdo."""
        a = sign_in_as(client, google, "a@example.com", "ragno")
        b = sign_in_as(client, google, "b@example.com", "chiodo")
        share(client, a, "act-a")
        share(client, b, "act-b")
        publish(client, b, "act-b")

        got = count(client, a, activity_id="act-a").json()
        assert got["unknown"] == 0

    def test_unpublishing_takes_the_name_back(self, client: TestClient, google: FakeGoogle) -> None:
        """Un ripensamento deve poter tornare indietro: accendere una volta non
        e' per sempre. Chi si toglie **resta contato**, e torna fra le ignote."""
        a = sign_in_as(client, google, "a@example.com", "ragno")
        b = sign_in_as(client, google, "b@example.com", "chiodo")
        share(client, a, "act-a")
        share(client, b, "act-b")
        publish(client, b, "act-b")
        assert count(client, a, activity_id="act-a").json()["tags"] == ["chiodo"]

        publish(client, b, "act-b", published=False)

        got = count(client, a, activity_id="act-a").json()
        assert got["tags"] == []
        assert (got["participating"], got["unknown"]) == (1, 1)

    def test_nobody_can_publish_a_name_on_somebody_elses_outing(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """**Solo l'autore, sulla propria uscita** (S1).

        Altrimenti sarebbe il modo di scrivere il nome di qualcun altro sotto
        un'uscita che non e' sua.
        """
        a = sign_in_as(client, google, "a@example.com", "ragno")
        intruder = sign_in_as(client, google, "b@example.com", "chiodo")
        share(client, a, "act-a")

        assert publish(client, intruder, "act-a").status_code == 404
        assert count(client, a, activity_id="act-a").json()["tags"] == []

    def test_a_published_name_far_in_time_does_not_show(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """Il tag segue la stessa regola della cifra: se non lo si incontra,
        non lo si vede. Altrimenti «Pubblica nella Community» diventerebbe il
        modo di sapere chi c'e' sulla via in giornata."""
        a = sign_in_as(client, google, "a@example.com", "ragno")
        b = sign_in_as(client, google, "b@example.com", "chiodo")
        share(client, a, "act-a")
        share(
            client,
            b,
            "act-b",
            attack_from=datetime(2026, 8, 15, 15, tzinfo=UTC),
            attack_to=datetime(2026, 8, 15, 16, tzinfo=UTC),
        )
        publish(client, b, "act-b")

        assert count(client, a, activity_id="act-a").json()["tags"] == []


class TestTheNameStaysOut:
    def test_the_table_has_no_column_for_who_sent_it(self, store: Store) -> None:
        """**L'anonimato e' una proprieta' della struttura, non una promessa.**

        Questo test guarda le colonne e non il comportamento, ed e' voluto: un
        test sul comportamento passerebbe anche il giorno che qualcuno
        aggiungesse `author_id` "solo per sapere chi cancellare". Le colonne
        ammesse sono un **elenco chiuso**, come il filtro di D198: una colonna
        nuova che possa legare la riga a una persona deve rompere questa prova.
        """
        with store._read() as db:
            columns = {row["name"] for row in db.execute("PRAGMA table_info(crowding_plans)")}

        assert columns == {
            "row_id",
            "route",
            "wall",
            "day",
            "attack_from",
            "attack_to",
            "is_fallback",
            "user_tag",
            # **Una cardinalita', non un'identita'** (D280): "quante persone"
            # non lega la riga a nessuno, e senza di lei la parete saprebbe
            # dire quante cordate ma non quanta gente. I nomi restano fuori:
            # il piano porta i tag degli invitati, e qui ne arriva solo il
            # numero.
            "people",
            "sent_at",
        }

    def test_the_author_tag_in_the_payload_is_not_kept(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        """**Che un dato transiti non e' un permesso di trattenerlo.**

        Il payload contiene `author_tag` — il rifugio ne ha bisogno (D198) — e
        passa davanti al nodo insieme al resto. Il conteggio non lo guarda.
        """
        a = sign_in_as(client, google, "a@example.com", "ragno")
        share(client, a, "act-a")

        stored = store.plans_on(route="sigaro dones", wall="grignetta", day=DAY)
        assert [p.user_tag for p in stored] == [None]


class TestExpiry:
    def test_a_plan_goes_after_its_day(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        """Passato il giorno, il numero non e' vecchio: e' senza oggetto."""
        a = sign_in_as(client, google, "a@example.com", "ragno")
        share(client, a, "act-a")

        assert store.purge_old_plans(DAY) == 0
        assert store.purge_old_plans(DAY + PLAN_TTL + timedelta(seconds=1)) == 1

    def test_it_expires_on_the_day_declared_not_on_when_it_arrived(
        self, client: TestClient, google: FakeGoogle, store: Store, clock: Now
    ) -> None:
        """**Si conta dal giorno dell'uscita, non dall'invio.**

        Un piano mandato tre settimane prima parla lo stesso di quel giorno
        li': scadere a partire dall'invio lo toglierebbe dal conteggio proprio
        mentre si avvicina il momento in cui serve. E' lo stesso errore che
        D202 evita contando la settimana dall'ultima riga scritta.
        """
        a = sign_in_as(client, google, "a@example.com", "ragno")
        clock.at = DAY - timedelta(days=21)
        share(client, a, "act-a")

        assert store.purge_old_plans(DAY - timedelta(days=1)) == 0
        assert count(client, a, activity_id="act-a").status_code == 200


class TestOnePacketTwoReadings:
    """Lo stesso invio, letto due volte in modo diverso (D213, ADR 0004 §2).

    Il pacchetto che raggiunge il rifugio **passa dal server**, che ne legge i
    campi del conteggio saltando l'autore, e prosegue verso il rifugio che lo
    legge per intero. Le due letture sono diverse perche' lo sono i due
    consensi: al server un piano anonimo, al rifugio l'ingresso nel suo gruppo
    (D197, D198).

    Provato **insieme** e non a pezzi: il conteggio anonimo e il filtro per
    rifugio hanno gia' i loro test, ma nessuno dei due vede la cosa che questo
    ADR promette — che dallo stesso invio escano due viste, e che quella del
    server non porti via il nome.
    """

    def test_the_same_share_feeds_the_count_and_reaches_the_refuge(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        author = sign_in_as(client, google, "autore@example.com", "ragno")
        refuge = sign_in_refuge(client, google)

        client.put("/activities/act-a/share", headers=bearer(author))
        client.post(
            "/activities/act-a/notifications",
            headers=bearer(author),
            json={"user_tag": REFUGE_TAG},
        )
        share(client, author, "act-a", op_id="op-uno")

        # **Lettura del server**: la riga c'e' e non ha un nome.
        counted = store.plans_on(route="sigaro dones", wall="grignetta", day=DAY)
        assert len(counted) == 1
        assert counted[0].user_tag is None

        # **Lettura del rifugio**: lo stesso invio, con l'autore.
        got = client.get(
            "/activities/act-a/operations",
            headers=bearer(refuge),
            params={"after": 0},
        )
        assert got.status_code == 200
        shared = [o for o in got.json() if o["kind"] == "activity_shared"]
        assert shared, got.text
        # Il tag vero di chi ha mandato, scritto dal server (D615c).
        assert shared[0]["payload"]["author_tag"] == "ragno"
        assert shared[0]["payload"]["plan"]["target"] == "Sigaro Dones"

    def test_the_refuge_reading_does_not_put_a_name_on_the_count(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        """**Che un dato transiti non e' un permesso di trattenerlo.**

        Il nome passa davanti al nodo diretto al rifugio, e il conteggio resta
        anonimo anche dopo che il rifugio ha letto: se leggere lo riempisse,
        l'anonimato dipenderebbe da chi si collega e quando.
        """
        author = sign_in_as(client, google, "autore@example.com", "ragno")
        refuge = sign_in_refuge(client, google)

        client.put("/activities/act-a/share", headers=bearer(author))
        client.post(
            "/activities/act-a/notifications",
            headers=bearer(author),
            json={"user_tag": REFUGE_TAG},
        )
        share(client, author, "act-a", op_id="op-uno")

        client.get(
            "/activities/act-a/operations",
            headers=bearer(refuge),
            params={"after": 0},
        )

        stored = store.plans_on(route="sigaro dones", wall="grignetta", day=DAY)
        assert [p.user_tag for p in stored] == [None]


class TestTheDayIsToldInSlots:
    """Chi c'e' e **in che fascia**, mai a che ora (D263)."""

    def test_the_detail_says_the_slot_not_the_clock(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """**L'ora esatta non esce.**

        Un orario al minuto accanto a uno `@userTag` direbbe dove sara' quella
        persona, che e' il registro che `crowding_plans` evita non avendo la
        colonna dell'autore.
        """
        a = sign_in_as(client, google, "a@example.com", "ragno")
        share(client, a, "act-a")
        publish(client, a, "act-a")

        body = count(client, a).json()

        assert body["slots"] == [{"tag": "ragno", "slot": "dawn"}]
        # Nessuna forma di orario nella risposta, in nessun campo.
        assert "06:00" not in str(body)

    def test_who_did_not_publish_is_there_without_a_name(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """**Il conto torna anche nel dettaglio** (D215).

        Un elenco coi soli nomi si leggerebbe come «c'erano solo questi», che e'
        proprio l'errore che il conteggio del transito esiste per non fare.
        """
        a = sign_in_as(client, google, "a@example.com", "ragno")
        b = sign_in_as(client, google, "b@example.com", "chiodo")
        share(client, a, "act-a")
        publish(client, a, "act-a")
        share(client, b, "act-b")

        body = count(client, a).json()

        # Senza `activity_id` si guarda la giornata intera, quindi ci sono
        # tutt'e due: uno col nome — ha pubblicato — e uno senza.
        assert body["participating"] == 2
        assert body["slots"] == [
            {"tag": None, "slot": "dawn"},
            {"tag": "ragno", "slot": "dawn"},
        ]

    def test_who_did_not_say_when_goes_last(self, client: TestClient, google: FakeGoogle) -> None:
        """Chi non ha dichiarato l'ora **non e' «presto»**: e' «non si sa».

        Metterlo all'alba direbbe una cosa precisa e falsa, ed e' la stessa
        ragione per cui `slot_of` non ricade su una fascia di comodo.
        """
        a = sign_in_as(client, google, "a@example.com", "ragno")
        b = sign_in_as(client, google, "b@example.com", "chiodo")
        share(client, a, "act-a", attack_from=None, attack_to=None)
        publish(client, a, "act-a")
        share(client, b, "act-b")
        publish(client, b, "act-b")

        slots = count(client, b).json()["slots"]

        assert slots == [{"tag": "chiodo", "slot": "dawn"}, {"tag": "ragno", "slot": None}]


class TestTheMonthIsCountedInOneGo:
    """Il calendario chiede un mese, non trentun giorni (D263)."""

    def test_only_the_days_that_have_something(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """**Nessuna riga di zeri**: chi legge disegna la griglia da se'."""
        a = sign_in_as(client, google, "a@example.com", "ragno")
        share(client, a, "act-a")

        days = client.get(
            "/crowding/month",
            headers=bearer(a),
            params={
                "route": "Sigaro Dones",
                "wall": "Grignetta",
                "first": "2026-08-01T00:00:00+00:00",
                "last": "2026-08-31T00:00:00+00:00",
            },
        ).json()

        assert len(days) == 1
        assert days[0]["participating"] == 1
        assert days[0]["day"].startswith("2026-08-15")

    def test_the_month_carries_no_names(self, client: TestClient, google: FakeGoogle) -> None:
        """**La griglia dice quante, non chi.**

        I tag di un mese intero sarebbero l'agenda di chi frequenta quella via,
        consegnata in un colpo: si scoprono aprendo il giorno, uno per volta.
        """
        a = sign_in_as(client, google, "a@example.com", "ragno")
        share(client, a, "act-a")
        publish(client, a, "act-a")

        body = client.get(
            "/crowding/month",
            headers=bearer(a),
            params={
                "route": "Sigaro Dones",
                "wall": "Grignetta",
                "first": "2026-08-01T00:00:00+00:00",
                "last": "2026-08-31T00:00:00+00:00",
            },
        ).text

        assert "ragno" not in body

    def test_another_month_is_empty_not_wrong(self, client: TestClient, google: FakeGoogle) -> None:
        a = sign_in_as(client, google, "a@example.com", "ragno")
        share(client, a, "act-a")

        days = client.get(
            "/crowding/month",
            headers=bearer(a),
            params={
                "route": "Sigaro Dones",
                "wall": "Grignetta",
                "first": "2026-09-01T00:00:00+00:00",
                "last": "2026-09-30T00:00:00+00:00",
            },
        ).json()

        assert days == []

    def test_an_interval_that_ends_before_it_starts_is_refused(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """422 e non un elenco vuoto: **le due risposte sono diverse.**

        Un intervallo rovesciato e' una richiesta sbagliata, e rispondere `[]`
        la farebbe leggere come «quel mese non ha niente» — chi ha invertito i
        due parametri non avrebbe modo di accorgersene.
        """
        a = sign_in_as(client, google, "a@example.com", "ragno")

        answer = client.get(
            "/crowding/month",
            headers=bearer(a),
            params={
                "route": "Sigaro Dones",
                "first": "2026-08-31T00:00:00+00:00",
                "last": "2026-08-01T00:00:00+00:00",
            },
        )

        assert answer.status_code == 422


def wall_routes(
    client: TestClient,
    who: dict[str, str],
    *,
    wall: str = "Grignetta",
    day: datetime = DAY,
):
    return client.get(
        "/crowding/wall",
        headers=bearer(who),
        params={"wall": wall, "day": day.isoformat()},
    )


class TestLaPareteIntera:
    """Le vie di una parete in un giro solo (D280)."""

    def test_ogni_via_con_le_sue_cordate(self, client: TestClient, google: FakeGoogle) -> None:
        """**Una riga per via**, e le vie senza nessuno non ci sono."""
        a = sign_in_as(client, google, "a@example.com", "alpha")
        b = sign_in_as(client, google, "b@example.com", "bravo")
        share(client, a, "act-a", target="Sigaro Dones")
        share(client, b, "act-b", target="Cresta Segantini")

        rows = wall_routes(client, a).json()

        assert [r["route"] for r in rows] == ["cresta segantini", "sigaro dones"]
        assert all(r["groups"] == 1 for r in rows)

    def test_le_persone_non_sono_le_cordate(self, client: TestClient, google: FakeGoogle) -> None:
        """**Np e Ng sono due domande.**

        Due cordate da tre sono sei persone in coda all'attacco, e la sola
        cifra delle cordate direbbe due.
        """
        a = sign_in_as(client, google, "a@example.com", "alpha")
        b = sign_in_as(client, google, "b@example.com", "bravo")
        share(client, a, "act-a", party=["uno", "due"])
        share(client, b, "act-b", party=["tre", "quattro"])

        row = wall_routes(client, a).json()[0]

        assert row["groups"] == 2
        assert row["people"] == 6

    def test_un_piano_solo_non_gonfia_la_via(self, client: TestClient, google: FakeGoogle) -> None:
        """D640: la lista la scrive il client, il tetto (20) lo tiene il server."""
        a = sign_in_as(client, google, "a@example.com", "alpha")
        share(client, a, "act-a", party=[f"finto{n}" for n in range(500)] + ["uno", "UNO"])

        row = wall_routes(client, a).json()[0]

        assert row["people"] == 20

    def test_lo_stesso_tag_due_volte_e_una_persona(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        a = sign_in_as(client, google, "a@example.com", "alpha")
        share(client, a, "act-a", party=["uno", "Uno", " uno "])

        assert wall_routes(client, a).json()[0]["people"] == 2

    def test_chi_non_dice_quanti_sono_conta_uno(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """**Mai zero**: una cordata senza `party` e' comunque chi l'ha scritta.

        Zero la farebbe sparire dal conteggio delle persone pur restando fra
        quelle delle cordate, cioe' due cifre che si contraddicono.
        """
        a = sign_in_as(client, google, "a@example.com", "alpha")
        share(client, a, "act-a")

        row = wall_routes(client, a).json()[0]

        assert row["groups"] == 1
        assert row["people"] == 1

    def test_la_parete_non_porta_nessun_nome(self, client: TestClient, google: FakeGoogle) -> None:
        """**L'elenco dice quante, non chi.**

        I tag di tutta la parete sarebbero l'agenda di chi la frequenta,
        consegnata in un colpo.
        """
        a = sign_in_as(client, google, "a@example.com", "alpha")
        share(client, a, "act-a")
        publish(client, a, "act-a")

        rows = wall_routes(client, a).json()

        assert "alpha" not in str(rows)
        assert all("tag" not in row and "tags" not in row for row in rows)

    def test_un_altra_parete_e_vuota_non_sbagliata(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        a = sign_in_as(client, google, "a@example.com", "alpha")
        share(client, a, "act-a")

        assert wall_routes(client, a, wall="Badile").json() == []

    def test_due_pareti_non_si_sommano(self, client: TestClient, google: FakeGoogle) -> None:
        """Due vie con lo **stesso nome** su due montagne restano due (D198)."""
        a = sign_in_as(client, google, "a@example.com", "alpha")
        b = sign_in_as(client, google, "b@example.com", "bravo")
        share(client, a, "act-a", target="Via Normale", wall="Grignetta")
        share(client, b, "act-b", target="Via Normale", wall="Badile")

        assert wall_routes(client, a, wall="Grignetta").json()[0]["groups"] == 1
        assert wall_routes(client, a, wall="Badile").json()[0]["groups"] == 1


class TestDaProgettoADataEsatta:
    """Un progetto che riceve una data **entra nel conteggio** (D283).

    Il caso raccontato dal campo: uscita nata come progetto, poi datata, con
    obiettivo e ripiego su **due pareti diverse**. Il test che c'era provava
    solo che un progetto **non** si conti — cioe' meta' della regola, quella
    che non cambia mai. Quel che mancava e' il passaggio: e' li' che il
    conteggio o compare o resta a zero per sempre.
    """

    def test_datare_un_progetto_lo_fa_contare(self, client: TestClient, google: FakeGoogle) -> None:
        a = sign_in_as(client, google, "a@example.com", "alpha")
        share(client, a, "act-a", date_type="project", day=None)
        assert wall_routes(client, a).json() == []

        # Ora la data c'e': la stessa uscita, corretta.
        share(
            client,
            a,
            "act-a",
            kind=OperationKind.plan_updated,
            op_id="op-datata",
        )

        rows = wall_routes(client, a).json()
        assert [r["route"] for r in rows] == ["sigaro dones"]
        assert rows[0]["groups"] == 1
        assert rows[0]["people"] == 1

    def test_obiettivo_e_ripiego_stanno_su_due_pareti(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """**Due righe su due pareti**, e il ripiego resta un ripiego (D201).

        Contarlo fra chi ci va direbbe che ci va di sicuro chi ci andra' solo
        se il tempo gira storto.
        """
        a = sign_in_as(client, google, "a@example.com", "alpha")
        share(
            client,
            a,
            "act-a",
            target="V3",
            wall="P3",
            fallback="Via1",
            fallback_wall="P1",
        )

        target = wall_routes(client, a, wall="P3").json()
        fallback = wall_routes(client, a, wall="P1").json()

        assert target[0]["route"] == "v3"
        assert target[0]["on_target"] == 1
        assert target[0]["on_fallback"] == 0

        assert fallback[0]["route"] == "via1"
        # **Il ripiego non e' un obiettivo**: conta, ma nell'altra colonna.
        assert fallback[0]["on_target"] == 0
        assert fallback[0]["on_fallback"] == 1
        # Su tutte e due c'e' **una** cordata di **una** persona.
        assert target[0]["groups"] == fallback[0]["groups"] == 1
        assert target[0]["people"] == fallback[0]["people"] == 1


class TestIlFusoNonSpezzaLaChiave:
    """**Lo stesso giorno da due fusi e' lo stesso giorno** (D284).

    Il guasto del campo: le righe si scrivono dal piano condiviso, che viaggia
    **in UTC**, e si leggono dal `DateTime` del telefono, che ha il **suo**
    fuso. La chiave era una stringa ISO con l'offset dentro e il confronto in
    SQL e' testuale, quindi `...T00:00:00+00:00` e `...T00:00:00+02:00`
    risultavano due chiavi diverse: la parete tornava **sempre vuota**.

    Nessun test lo prendeva perche' nelle prove scrittura e lettura partivano
    dallo stesso fuso — e' il caso in mezzo di R22, quello che non si scrive.
    """

    def read_from(self, client: TestClient, who: dict, offset_hours: int):
        """Chiede l'affollamento dichiarando un fuso diverso da quello scritto."""
        tz = timezone(timedelta(hours=offset_hours))
        day = datetime(2026, 8, 15, 7, 30, tzinfo=tz)
        return client.get(
            "/crowding/wall",
            headers=bearer(who),
            params={"wall": "Grignetta", "day": day.isoformat()},
        ).json()

    def test_scritto_in_utc_si_legge_da_roma(self, client: TestClient, google: FakeGoogle) -> None:
        a = sign_in_as(client, google, "a@example.com", "alpha")
        share(client, a, "act-a")  # il piano di prova viaggia in UTC

        # Mezzogiorno a Roma e' lo stesso giorno di mezzogiorno a Greenwich.
        assert self.read_from(client, a, 2)[0]["groups"] == 1
        assert self.read_from(client, a, 0)[0]["groups"] == 1

    def test_anche_dai_fusi_lontani(self, client: TestClient, google: FakeGoogle) -> None:
        """Le due estremita': chi guarda dal Giappone e chi dal Cile vedono lo
        stesso giorno dichiarato, non uno spostato."""
        a = sign_in_as(client, google, "a@example.com", "alpha")
        share(client, a, "act-a")

        assert self.read_from(client, a, 9)[0]["groups"] == 1
        assert self.read_from(client, a, -6)[0]["groups"] == 1

    def test_la_mezzanotte_col_fuso_resta_quel_giorno(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """Un'uscita senza ora parte a mezzanotte locale (prova sul telefono,
        31.10): in UTC era il giorno prima, e si contava li'. L'app la manda
        con l'offset, e il giorno resta quello dichiarato."""
        a = sign_in_as(client, google, "a@example.com", "alpha")
        rome = timezone(timedelta(hours=2))
        share(client, a, "act-a", day=datetime(2026, 8, 15, tzinfo=rome))

        assert self.read_from(client, a, 2)[0]["groups"] == 1
        yesterday = datetime(2026, 8, 14, 12, tzinfo=rome)
        assert (
            client.get(
                "/crowding/wall",
                headers=bearer(a),
                params={"wall": "Grignetta", "day": yesterday.isoformat()},
            ).json()
            == []
        )

    def test_il_giorno_dopo_resta_un_altro_giorno(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """**Togliere il fuso non fa collassare i giorni**: la chiave si
        allarga a chi guarda da altrove, non a domani."""
        a = sign_in_as(client, google, "a@example.com", "alpha")
        share(client, a, "act-a")

        tomorrow = datetime(2026, 8, 16, tzinfo=UTC)
        rows = client.get(
            "/crowding/wall",
            headers=bearer(a),
            params={"wall": "Grignetta", "day": tomorrow.isoformat()},
        ).json()
        assert rows == []


class TestLaFinestraContaSuTuttiISuoiGiorni:
    """Una finestra e' in parete **in uno qualunque dei suoi giorni** (D285).

    Mostrarla su nessuno la nasconderebbe a chi guarda proprio quel giorno. Il
    numero si gonfia — quella cordata ci andra' una volta sola — ed e' il verso
    giusto in cui sbagliare: chi legge «tre cordate» e ne trova una ha una
    sorpresa buona, chi legge «nessuna» e trova coda ha l'altra.
    """

    def window(self, client, who, first: datetime, last: datetime | None, op="op-w"):
        plan = {
            "date_type": "window",
            "window_start": first.isoformat(),
            "target": "Sigaro Dones",
            "target_wall": "Grignetta",
            "party": [],
        }
        if last is not None:
            plan["window_end"] = last.isoformat()
        client.put("/activities/act-w/share", headers=bearer(who))
        return client.post(
            "/activities/act-w/operations",
            headers=bearer(who),
            json={
                "op_id": op,
                "kind": OperationKind.activity_shared.value,
                "payload": {"author_tag": who["user_tag"], "plan": plan},
            },
        )

    def on(self, client, who, day: datetime):
        return client.get(
            "/crowding/wall",
            headers=bearer(who),
            params={"wall": "Grignetta", "day": day.isoformat()},
        ).json()

    def test_ogni_giorno_della_finestra_la_vede(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        a = sign_in_as(client, google, "a@example.com", "alpha")
        self.window(client, a, datetime(2026, 8, 20, tzinfo=UTC), datetime(2026, 8, 23, tzinfo=UTC))

        for day in (20, 21, 22, 23):
            rows = self.on(client, a, datetime(2026, 8, day, tzinfo=UTC))
            assert rows and rows[0]["groups"] == 1, f"giorno {day}"

    def test_fuori_dalla_finestra_non_c_e(self, client: TestClient, google: FakeGoogle) -> None:
        """**Si allarga ai suoi giorni, non a tutti.**"""
        a = sign_in_as(client, google, "a@example.com", "alpha")
        self.window(client, a, datetime(2026, 8, 20, tzinfo=UTC), datetime(2026, 8, 23, tzinfo=UTC))

        assert self.on(client, a, datetime(2026, 8, 19, tzinfo=UTC)) == []
        assert self.on(client, a, datetime(2026, 8, 24, tzinfo=UTC)) == []

    def test_una_finestra_senza_fine_dura_un_giorno(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """E' quel che si sa di chi ha dichiarato solo da quando."""
        a = sign_in_as(client, google, "a@example.com", "alpha")
        self.window(client, a, datetime(2026, 8, 20, tzinfo=UTC), None)

        assert self.on(client, a, datetime(2026, 8, 20, tzinfo=UTC))[0]["groups"] == 1
        assert self.on(client, a, datetime(2026, 8, 21, tzinfo=UTC)) == []

    def test_una_finestra_lunghissima_ha_un_tetto(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """**Oltre il tetto e' un progetto travestito**: senza, tre mesi di
        finestra riempirebbero ogni giorno di una via."""
        a = sign_in_as(client, google, "a@example.com", "alpha")
        self.window(
            client, a, datetime(2026, 8, 20, tzinfo=UTC), datetime(2026, 11, 20, tzinfo=UTC)
        )

        last = datetime(2026, 8, 20, tzinfo=UTC) + timedelta(days=MAX_WINDOW_DAYS - 1)
        assert self.on(client, a, last)[0]["groups"] == 1
        assert self.on(client, a, last + timedelta(days=1)) == []

    def test_un_progetto_resta_fuori(self, client: TestClient, google: FakeGoogle) -> None:
        """**Nessun giorno, nessuna riga**: sceglierne uno vorrebbe dire farlo
        al posto di chi non l'ha scelto."""
        a = sign_in_as(client, google, "a@example.com", "alpha")
        share(client, a, "act-p", date_type="project", day=None)

        assert self.on(client, a, DAY) == []

    def test_la_finestra_non_si_sovrascrive_da_se(
        self, client: TestClient, google: FakeGoogle, store: Store
    ) -> None:
        """Il `row_id` porta **anche il giorno**: senza, le righe di una
        finestra si sovrascriverebbero e ne resterebbe una sola."""
        a = sign_in_as(client, google, "a@example.com", "alpha")
        self.window(client, a, datetime(2026, 8, 20, tzinfo=UTC), datetime(2026, 8, 23, tzinfo=UTC))

        with store._read() as db:
            n = db.execute("SELECT COUNT(*) c FROM crowding_plans").fetchone()["c"]
        assert n == 4


class TestAnnullareToglieLeRighe:
    """Un'uscita annullata **non e' gente in parete** (D285).

    Prima `_apply_crowding` guardava solo condivisione e correzione del piano,
    quindi un ripensamento lasciava la cordata a contare fino alla scadenza del
    giorno. Da quando **pianificare basta a farsi contare** ogni uscita crea
    righe, e senza questo ogni ripensamento ne lascerebbe di fantasma.
    """

    def status(self, client, who, status: str, op: str):
        return client.post(
            "/activities/act-a/operations",
            headers=bearer(who),
            json={
                "op_id": op,
                "kind": OperationKind.activity_status_set.value,
                "payload": {
                    "status": status,
                    "at": datetime(2026, 8, 15, 6, tzinfo=UTC).isoformat(),
                },
            },
        )

    def test_annullare_smette_di_contare(self, client: TestClient, google: FakeGoogle) -> None:
        a = sign_in_as(client, google, "a@example.com", "alpha")
        share(client, a, "act-a")
        assert wall_routes(client, a).json()[0]["groups"] == 1

        self.status(client, a, "cancelled", "op-annulla")

        assert wall_routes(client, a).json() == []

    def test_concludere_smette_di_contare(self, client: TestClient, google: FakeGoogle) -> None:
        """Il conteggio **guarda avanti**: chi chiede «quanti ci saranno» non
        vuole chi c'e' gia' stato."""
        a = sign_in_as(client, google, "a@example.com", "alpha")
        share(client, a, "act-a")

        self.status(client, a, "started", "op-parte")
        self.status(client, a, "returned", "op-rientra")

        assert wall_routes(client, a).json() == []

    def test_avviata_conta_ancora(self, client: TestClient, google: FakeGoogle) -> None:
        """**E' il punto**: chi e' partito e' esattamente chi si trova in
        parete, e toglierlo svuoterebbe il conteggio proprio il giorno che
        serve."""
        a = sign_in_as(client, google, "a@example.com", "alpha")
        share(client, a, "act-a")

        self.status(client, a, "started", "op-parte")

        assert wall_routes(client, a).json()[0]["groups"] == 1

    def test_annullare_non_tocca_le_altre_cordate(
        self, client: TestClient, google: FakeGoogle
    ) -> None:
        """Si cancella **per attivita'**, non per via."""
        a = sign_in_as(client, google, "a@example.com", "alpha")
        b = sign_in_as(client, google, "b@example.com", "bravo")
        share(client, a, "act-a")
        share(client, b, "act-b")
        assert wall_routes(client, a).json()[0]["groups"] == 2

        self.status(client, a, "cancelled", "op-annulla")

        assert wall_routes(client, a).json()[0]["groups"] == 1


def test_la_console_cambia_le_persone_per_cordata(
    client: TestClient, google: FakeGoogle, store: Store
) -> None:
    """D640: il tetto di persone e' un parametro (D614), letto a ogni piano."""
    store.set_platform_parameter(
        "crowding_party_max", value=3, reason="prova", by="op-1", now=datetime.now(UTC)
    )
    a = sign_in_as(client, google, "a@example.com", "alpha")
    share(client, a, "act-a", party=["uno", "due", "tre", "quattro"])

    assert wall_routes(client, a).json()[0]["people"] == 3
