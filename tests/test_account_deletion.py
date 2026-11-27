"""Cancellare l'account: **non resta niente, e non torna** (L6, art. 17).

Era l'ultima riga aperta di L6, e la piu' scomoda: l'informativa prometteva un
diritto che il prodotto non sapeva esercitare. Il rischio qui non e' che la
cancellazione fallisca — quello si vede — ma che **passi lasciando indietro una
tabella**, e nessuno se ne accorga finche' qualcuno non guarda il database.

Per questo il test che conta **cerca le tabelle invece di nominarle** (D238):
una tabella nuova che nomini un utente diventa rossa qui, invece di diventare un
dato che qualcuno aveva chiesto di cancellare e che e' rimasto.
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

CLIENT_ID = "client-di-prova.apps.googleusercontent.com"
NOW = datetime(2026, 8, 23, 9, 0, tzinfo=UTC)


class FakeGoogle:
    """Verifica senza rete: la stessa forma usata dagli altri file."""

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
        settings=Settings(
            database_path=":memory:",
            google_client_id=CLIENT_ID,
            dev_mode=True,
        ),
        store=store,
        verifier=google,
        now=lambda: NOW,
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
def ragno(client: TestClient, google: FakeGoogle) -> dict[str, str]:
    return sign_in_as(client, google, "riccardo@example.invalid", "ragno")


@pytest.fixture
def chiodo(client: TestClient, google: FakeGoogle) -> dict[str, str]:
    return sign_in_as(client, google, "chiara@example.invalid", "chiodo")


def rows_naming(store: Store, user_id: str, user_tag: str) -> dict[str, int]:
    """Quante righe nominano questa persona, **tabella per tabella**.

    **Si cercano le tabelle, non si nominano** (D238). Nominarle vorrebbe dire
    che una tabella nuova — dimenticata in `forget_user` — resterebbe
    dimenticata anche qui, e il test direbbe verde su un dato rimasto.

    Si guardano le colonne di **ogni** tabella: se una contiene
    l'identificativo o il tag, quella riga parla di questa persona.
    """
    found: dict[str, int] = {}
    with store._read() as db:
        tables = [
            row["name"]
            for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
            )
        ]
        for table in tables:
            columns = [row["name"] for row in db.execute(f"PRAGMA table_info({table})")]
            if not columns:
                continue
            where = " OR ".join(f"CAST({column} AS TEXT) IN (?, ?)" for column in columns)
            params: list[str] = []
            for _ in columns:
                params.extend((user_id, user_tag))
            count = db.execute(
                f"SELECT COUNT(*) AS n FROM {table} WHERE {where}", params
            ).fetchone()["n"]
            if count:
                found[table] = count
    return found


def a_user_with_data_everywhere(
    store: Store, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
) -> tuple[str, str]:
    """Un utente con righe sparse in piu' tabelle possibile.

    Cancellare un account vuoto non prova niente: il guasto da prendere e' la
    tabella lasciata indietro, e senza righe dentro non c'e' niente da lasciare.
    """
    mio = client.get("/me", headers=bearer(ragno)).json()
    altro = client.get("/me", headers=bearer(chiodo)).json()
    user_id, user_tag = mio["user_id"], mio["user_tag"]

    # Un'attivita' sua, con un'operazione.
    store.share("uscita-sua", author_id=user_id, now=NOW)
    store.append(
        "uscita-sua",
        op_id="op-1",
        actor_id=user_id,
        kind=OperationKind.activity_shared,
        payload={"plan": None},
        now=NOW,
    )

    # Un'attivita' **di un altro**, in cui lui e' membro e ha scritto.
    store.share("uscita-altrui", author_id=altro["user_id"], now=NOW)
    with store._write() as db:
        db.execute(
            "INSERT INTO activity_members (activity_id, user_id, joined_at) VALUES (?, ?, ?)",
            ("uscita-altrui", user_id, NOW.isoformat()),
        )
        db.execute(
            "INSERT INTO enquiries (enquiry_id, asker_id, refuge_id, asked_at) VALUES (?, ?, ?, ?)",
            ("enq-1", user_id, altro["user_id"], NOW.isoformat()),
        )
        db.execute(
            """
            INSERT INTO crowding_notices
                (notice_id, refuge_id, recipient_id, sent_at, route, wall, day,
                 on_target, on_fallback)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "not-1",
                altro["user_id"],
                user_id,
                NOW.isoformat(),
                "Via",
                "Parete",
                "2026-08-24",
                2,
                0,
            ),
        )
        db.execute(
            """
            INSERT INTO web_snapshots
                (user_id, blob, nonce, mac, pairing_id, device_pub, created_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                b"busta",
                b"n",
                b"m",
                "app-1",
                "pubblica",
                NOW.isoformat(),
                NOW.isoformat(),
            ),
        )
        db.execute(
            """
            INSERT INTO crowding_plans
                (row_id, route, wall, day, is_fallback, user_tag, people, sent_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            ("uscita-sua:1", "Via", "Parete", "2026-08-24", 0, user_tag, 2, NOW.isoformat()),
        )
    # Un appaiamento web in cui il **suo** telefono si e' annunciato (D676):
    # la riga porta `device_user_id`, e senza annuncio non lo nominerebbe.
    store.open_web_pairing(
        pairing_id="app-2",
        browser_pub="pub-b",
        browser_mac="mac-b",
        now=NOW,
        ttl=timedelta(minutes=5),
    )
    assert (
        store.announce_web_device(
            pairing_id="app-2", user_id=user_id, device_pub="pub-d", device_mac="mac-d", now=NOW
        )
        == "ok"
    )
    # Un'operazione **dentro l'attivita' di un altro**, scritta da lui.
    # Passa da `append` e non da un `INSERT`: la catena di hash e'
    # quel che rende il log verificabile (S4), e scriverci a mano
    # la spezzerebbe — il test proverebbe un database che il server
    # non produce. `member_joined` e' `SELF_ONLY`: e' precisamente
    # l'operazione che un membro puo' emettere su se stesso (D197).
    store.append(
        "uscita-altrui",
        op_id="op-2",
        actor_id=user_id,
        kind=OperationKind.member_joined,
        payload={},
        now=NOW,
        # Senza soggetto l'operazione non dice **su chi** agisce, e la regola
        # la rifiuta: `SELF_ONLY` non vuol dire «su me stesso per definizione».
        subject_id=user_id,
    )
    return user_id, user_tag


class TestNothingIsLeftBehind:
    def test_the_setup_really_puts_rows_everywhere(
        self, store: Store, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """**Il test che protegge il test.**

        Se un domani lo schema cambia e questi inserimenti smettono di scrivere
        dove credono, il test principale passerebbe **perche' non c'e' niente da
        cancellare** — verde per assenza di dati, non per correttezza. Qui si
        pretende che le righe ci siano davvero, prima di cancellarle.
        """
        user_id, user_tag = a_user_with_data_everywhere(store, client, ragno, chiodo)

        before = rows_naming(store, user_id, user_tag)

        assert before.keys() >= {
            "users",
            "sessions",
            "shared_activities",
            "activity_members",
            "operations",
            "enquiries",
            "crowding_notices",
            "web_snapshots",
            "crowding_plans",
            "web_pairings",
        }

    def test_deleting_the_account_leaves_no_row_naming_them(
        self, store: Store, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """**La riga che conta.** Non «quasi niente»: niente."""
        user_id, user_tag = a_user_with_data_everywhere(store, client, ragno, chiodo)

        gone = client.request("DELETE", "/me", headers=bearer(ragno), json={"user_tag": "ragno"})

        assert gone.status_code == 204, gone.text
        assert rows_naming(store, user_id, user_tag) == {}

    def test_the_magic_link_cannot_resurrect_the_account(
        self, store: Store, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """I magic link si tengono **per email**, non per `user_id`.

        Un link sopravvissuto ricrea l'account al primo click: sarebbe una
        cancellazione che si annulla da se', e `rows_naming` non lo vedrebbe —
        li' dentro non c'e' ne' l'id ne' il tag, solo l'indirizzo.
        """
        a_user_with_data_everywhere(store, client, ragno, chiodo)
        email = "riccardo@example.invalid"
        client.post("/auth/magic-link", json={"email": email})

        client.request("DELETE", "/me", headers=bearer(ragno), json={"user_tag": "ragno"})

        with store._read() as db:
            left = db.execute(
                "SELECT COUNT(*) AS n FROM magic_links WHERE email = ?", (email,)
            ).fetchone()["n"]
        assert left == 0

    def test_someone_elses_activity_survives(
        self, store: Store, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """**Se ne va la sua riga, non il piano di un altro.**

        Cancellare il proprio account non e' un modo di cancellare l'uscita di
        chi ci aveva invitati: quella non e' sua.
        """
        a_user_with_data_everywhere(store, client, ragno, chiodo)

        client.request("DELETE", "/me", headers=bearer(ragno), json={"user_tag": "ragno"})

        assert store.shared("uscita-altrui") is not None
        assert store.shared("uscita-sua") is None


class TestTheConfirmation:
    def test_the_wrong_tag_is_refused_and_nothing_happens(
        self, client: TestClient, ragno: dict[str, str]
    ) -> None:
        """409 e non 403: **il permesso c'e', la conferma no.**

        Chi riceve la risposta deve poter distinguere «non sei autorizzato» da
        «hai scritto il tag sbagliato», o riproverebbe la cosa sbagliata.
        """
        refused = client.request(
            "DELETE", "/me", headers=bearer(ragno), json={"user_tag": "chiodo"}
        )

        assert refused.status_code == 409
        assert client.get("/me", headers=bearer(ragno)).status_code == 200

    def test_the_at_sign_and_the_case_do_not_matter(
        self, client: TestClient, ragno: dict[str, str]
    ) -> None:
        """La chiocciola si tollera: e' come il tag si legge."""
        gone = client.request(
            "DELETE", "/me", headers=bearer(ragno), json={"user_tag": "  @Ragno "}
        )

        assert gone.status_code == 204

    def test_without_a_body_it_does_not_delete(
        self, client: TestClient, ragno: dict[str, str]
    ) -> None:
        """**Un `DELETE` a vuoto non deve poter cancellare un account.**

        E' l'unica azione del prodotto che non si annulla, e una richiesta
        ripetuta da un client che riprova da se' non e' una volonta'.
        """
        empty = client.request("DELETE", "/me", headers=bearer(ragno))

        assert empty.status_code == 422
        assert client.get("/me", headers=bearer(ragno)).status_code == 200

    def test_a_stranger_cannot_delete_anyone(self, client: TestClient) -> None:
        """Senza gettone non si cancella niente: l'autorizzazione e' del server (S1)."""
        refused = client.request("DELETE", "/me", json={"user_tag": "ragno"})

        assert refused.status_code == 401

    def test_the_session_dies_with_the_account(
        self, client: TestClient, ragno: dict[str, str]
    ) -> None:
        """Il gettone di chi non esiste piu' non apre niente."""
        client.request("DELETE", "/me", headers=bearer(ragno), json={"user_tag": "ragno"})

        assert client.get("/me", headers=bearer(ragno)).status_code == 401
