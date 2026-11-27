"""Chi passa a raccogliere, e ogni quanto (D202, ADR 0002).

Le `purge_*` erano metodi provati che non chiamava nessuno: "il canale
dimentica" era scritto e non eseguito. Questi test coprono la meta' che
mancava — che qualcuno le chiami davvero, che non lo faccia a ogni richiesta, e
che un fallimento della pulizia non porti giu' la richiesta di chi stava
soltanto leggendo il proprio piano.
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
from four_monkeys_api.sweeper import SWEEP_EVERY, Sweeper

CLIENT_ID = "123456.apps.googleusercontent.com"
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


class CountingStore:
    """Uno store che conta le passate invece di cancellare davvero.

    Qui interessa **chi chiama e quando**, non cosa se ne va: quello lo
    provano `test_delivery.py` e `test_store.py`. Contare basta, e non lega
    questi test alla forma dei dati.
    """

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.raises = False

    def purge_delivered(self, now: datetime) -> int:
        if self.raises:
            raise RuntimeError("il database non risponde")
        self.calls.append("delivered")
        return 1

    def purge_expired(self, now: datetime) -> int:
        self.calls.append("expired")
        return 2

    def purge_expired_tokens(self, now: datetime) -> int:
        self.calls.append("tokens")
        return 3

    def purge_expired_enquiries(self, now: datetime) -> int:
        self.calls.append("enquiries")
        return 4

    def purge_old_notices(self, now: datetime) -> int:
        self.calls.append("notices")
        return 5

    def purge_old_plans(self, now: datetime) -> int:
        self.calls.append("plans")
        return 6

    def purge_undelivered_likes(self, now: datetime) -> int:
        self.calls.append("likes")
        return 7

    def purge_expired_snapshots(self, now: datetime) -> int:
        self.calls.append("snapshots")
        return 8

    def purge_card_refreshes(self, now: datetime) -> int:
        self.calls.append("refreshes")
        return 9

    def purge_unconfirmed_deliveries(self, now: datetime) -> int:
        self.calls.append("unconfirmed")
        return 12

    def purge_photo_keys(self, now: datetime) -> int:
        self.calls.append("photo_keys")
        return 10

    def purge_admin_links(self, now: datetime) -> int:
        self.calls.append("admin_links")
        return 11

    def purge_expired_shared_items(self, now: datetime) -> int:
        self.calls.append("shared_items")
        return 13


class TestWhenItSweeps:
    def test_the_first_request_sweeps(self) -> None:
        """Nulla e non "adesso" all'avvio.

        Un server riparte spesso dopo essere stato fermo, ed e' precisamente il
        momento in cui c'e' piu' roba scaduta: aspettare il primo quarto d'ora
        vorrebbe dire tenerla apposta.
        """
        counter = CountingStore()
        sweeper = Sweeper(counter)

        assert sweeper.maybe_sweep(NOW) is not None
        assert counter.calls == [
            "delivered",
            "expired",
            "tokens",
            "enquiries",
            "notices",
            "plans",
            "likes",
            "snapshots",
            "refreshes",
            "unconfirmed",
            "photo_keys",
            "admin_links",
            "shared_items",
        ]

    def test_it_does_not_sweep_at_every_request(self) -> None:
        """Le `purge_*` scandiscono le tabelle.

        Farle a ogni `GET` del log vorrebbe dire pagare la pulizia dell'intero
        database a ogni sincronizzazione di ogni telefono.
        """
        counter = CountingStore()
        sweeper = Sweeper(counter)

        sweeper.maybe_sweep(NOW)
        for minute in range(1, 15):
            assert sweeper.maybe_sweep(NOW + timedelta(minutes=minute)) is None

        assert counter.calls.count("expired") == 1

    def test_after_the_interval_it_sweeps_again(self) -> None:
        counter = CountingStore()
        sweeper = Sweeper(counter)

        sweeper.maybe_sweep(NOW)
        assert sweeper.maybe_sweep(NOW + SWEEP_EVERY) is not None
        assert counter.calls.count("expired") == 2

    def test_the_interval_can_be_shortened(self) -> None:
        """Iniettabile: un quarto d'ora non si aspetta in un test."""
        counter = CountingStore()
        sweeper = Sweeper(counter, every=timedelta(seconds=30))

        sweeper.maybe_sweep(NOW)
        assert sweeper.maybe_sweep(NOW + timedelta(seconds=31)) is not None

    def test_a_failed_sweep_does_not_retry_at_every_request(self) -> None:
        """L'istante si segna **prima** di lavorare.

        Se una `purge_*` solleva, ritentare a ogni richiesta successiva
        trasformerebbe un errore in una scansione continua del database — cioe'
        un problema di manutenzione in un problema di carico.
        """
        counter = CountingStore()
        counter.raises = True
        sweeper = Sweeper(counter)

        sweeper.maybe_sweep(NOW)

        assert sweeper.due(NOW + timedelta(minutes=1)) is False

    def test_a_failed_purge_does_not_skip_the_others(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """R100, D616: un guasto in `purge_delivered` non ferma le altre otto."""
        counter = CountingStore()
        counter.raises = True

        swept = Sweeper(counter).sweep(NOW)

        assert swept.failed == ("delivered",)
        assert swept.delivered == 0
        assert counter.calls == [
            "expired",
            "tokens",
            "enquiries",
            "notices",
            "plans",
            "likes",
            "snapshots",
            "refreshes",
            "unconfirmed",
            "photo_keys",
            "admin_links",
            "shared_items",
        ]
        assert "la pulizia delivered e' fallita" in caplog.text


class TestWhatItReports:
    def test_it_says_how_much_it_took_away(self) -> None:
        """Per poterlo **dire**, non dedurre."""
        swept = Sweeper(CountingStore()).sweep(NOW)

        assert (
            swept.delivered,
            swept.expired,
            swept.tokens,
            swept.enquiries,
            swept.notices,
            swept.plans,
            swept.likes,
            swept.snapshots,
            swept.refreshes,
            swept.unconfirmed,
            swept.photo_keys,
            swept.admin_links,
            swept.shared_items,
        ) == (1, 2, 3, 4, 5, 6, 7, 8, 9, 12, 10, 11, 13)
        assert swept.total == 91


class TestItRunsForReal:
    """Che sia **attaccato al server**, non solo che funzioni da solo."""

    @pytest.fixture
    def clock(self) -> Now:
        return Now()

    @pytest.fixture
    def store(self) -> Store:
        created = Store()
        yield created
        created.close()

    @pytest.fixture
    def google(self) -> FakeGoogle:
        return FakeGoogle()

    @pytest.fixture
    def client(self, store: Store, google: FakeGoogle, clock: Now) -> TestClient:
        app = create_app(
            settings=Settings(database_path=":memory:", google_client_id=CLIENT_ID, dev_mode=True),
            store=store,
            verifier=google,
            now=clock,
        )
        with TestClient(app, client=("127.0.0.1", 50000)) as created:
            yield created

    def test_a_request_takes_away_what_expired(
        self, client: TestClient, store: Store, google: FakeGoogle, clock: Now
    ) -> None:
        """Il difetto che c'era: nessuno chiamava le `purge_*`.

        Senza il middleware questa condivisione resterebbe in tabella per
        sempre, e ADR 0002 sarebbe una promessa che nessuno mantiene.
        """
        google.add("id-autore", "autore@example.com")
        session = client.post("/auth/google", json={"id_token": "id-autore"}).json()
        headers = {"Authorization": f"Bearer {session['token']}"}

        client.put("/activities/vecchia/share", headers=headers)
        client.post(
            "/activities/vecchia/operations",
            headers=headers,
            json={
                "op_id": "op-1",
                "kind": OperationKind.activity_shared.value,
                "payload": {"author_tag": "autore", "plan": {}},
            },
        )
        assert store.shared("vecchia") is not None

        # Trentuno giorni dopo, una richiesta qualunque — perfino `/health`,
        # che non ha niente a che vedere con le condivisioni.
        clock.at = NOW + timedelta(days=31)
        client.get("/health")

        assert store.shared("vecchia") is None

    def test_a_broken_sweep_does_not_break_the_request(
        self, client: TestClient, clock: Now
    ) -> None:
        """La pulizia e' manutenzione.

        Negare a qualcuno il proprio piano perche' una `DELETE` e' andata
        storta sarebbe il peggior baratto possibile: chi legge non puo' farci
        niente, e quel che voleva non c'entra.
        """

        class Broken:
            def purge_delivered(self, now: datetime) -> int:
                raise RuntimeError("il database non risponde")

        client.app.state.sweeper = Sweeper(Broken())
        clock.at = NOW + timedelta(hours=1)

        assert client.get("/health").status_code == 200
