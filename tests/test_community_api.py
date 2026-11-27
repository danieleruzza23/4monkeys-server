"""Gli endpoint della Community (D222, ADR 0005).

`test_community_profiles.py` prova le **tabelle**: che uscendo non resti una
riga, che il contatto non venga letto, che le colonne siano un elenco chiuso.
Qui si prova quel che si vede **da fuori**, che e' un'altra domanda: una regola
applicata nello store e scavalcata da un endpoint sarebbe verde di la' e rotta
sul campo.

Tre cose, e ognuna e' una riga di ADR 0005:

- **chi non e' entrato non sfoglia** (§4, D39): la simmetria del cancello;
- **il contatto non esce**, ne' dalle carte ne' da un `GET` (§3, R16) — e
  senza match e' **404 e non 403**, che confermerebbe il match;
- **il blocco lo applica il server** (§4, D46, S1), nei due versi.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import ClassVar

import pytest
from fastapi.testclient import TestClient

from four_monkeys_api.app import create_app
from four_monkeys_api.auth import AuthError, GoogleIdentity
from four_monkeys_api.config import Settings
from four_monkeys_api.store import Store

CLIENT_ID = "123456.apps.googleusercontent.com"
NOW = datetime(2026, 8, 14, 10, 0, tzinfo=UTC)

PROFILE = {
    "gender": "female",
    "birth_year": 1995,
    "city": "Lecco",
    "bio": "Vado in Grignetta ogni domenica.",
    "wall_profiles": "vertical,overhang",
    "hold_types": "crimp",
    "rock_types": "limestone",
    "trad_capable": True,
    "equipment_levels": {"climbing": "equipaggiato", "skialp": "nullo"},
    "contact_channel": "telegram",
    "contact_value": "@ragno",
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


def make_client(store: Store, google: FakeGoogle, *, photos_public: bool = False) -> TestClient:
    """Un client, con la vetrina delle foto **spenta** come in produzione.

    Accenderla e' una scelta esplicita di un test: il default qui e' il default
    vero (ADR 0007), o si proverebbe un prodotto che non esiste.

    Accesa, **porta con se' il recapito di moderazione**: senza, il server non
    parte (R14). Non e' un dettaglio del fixture — e' il presidio, e un test che
    lo aggirasse proverebbe una configurazione che in produzione non esiste.
    """
    app = create_app(
        settings=Settings(
            database_path=":memory:",
            google_client_id=CLIENT_ID,
            dev_mode=True,
            community_photos_public=photos_public,
            moderation_contact="moderazione@example.org" if photos_public else "",
        ),
        store=store,
        verifier=google,
        now=lambda: NOW,
    )
    return TestClient(app, client=("127.0.0.1", 50000))


@pytest.fixture
def client(store: Store, google: FakeGoogle) -> TestClient:
    with make_client(store, google) as created:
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
    return sign_in_as(client, google, "chiodo@example.invalid", "chiodo")


#: Dove si legge ciascuna consegna, e sotto che nome si conferma (D693).
_DELIVERIES = {
    "matches": "/community/matches",
    "card_refreshes": "/community/card-refreshes",
    "rematch_requests": "/community/rematch-requests",
}


def take(client: TestClient, who: dict[str, str], kind: str = "matches") -> list:
    """Legge una consegna **e la conferma**, come fa il telefono dopo averla
    scritta (D693)."""
    got = client.get(_DELIVERIES[kind], headers=bearer(who)).json()
    client.post(
        "/community/received",
        headers=bearer(who),
        json={kind: [row["user_tag"] for row in got]},
    )
    return got


def enter(client: TestClient, who: dict[str, str], **fields):
    return client.put("/community/profile", headers=bearer(who), json={**PROFILE, **fields})


#: Pubbliche P-256 finte, della forma giusta (D633): il server non le apre.
RAGNO_PUB = "B" + "A" * 86
CHIODO_PUB = "B" + "Q" * 86
OTHER_PUB = "B" + "w" * 86
KEY_ID = "k" * 43
WRAPPED = "d3JhcHBlZC1rZXktb2YtMzItYnl0ZXMtLS0tLS0tLS0="
KEY_NONCE = "bm9uY2Utb2YtMTI="
KEY_MAC = "bWFjLW9mLXNpeHRlZW4tYg=="


def photo_keys(owner_pub: str, reader_pub: str, key_id: str = KEY_ID) -> dict[str, object]:
    return {
        "owner_public_key": owner_pub,
        "reader_public_key": reader_pub,
        "keys": [
            {
                "position": 2,
                "key_id": key_id,
                "wrapped": WRAPPED,
                "nonce": KEY_NONCE,
                "mac": KEY_MAC,
            }
        ],
    }


def like_with_keys(
    client: TestClient, who: dict[str, str], tag: str, owner_pub: str, reader_pub: str
):
    return client.put(
        f"/community/likes/{tag}", headers=bearer(who), json=photo_keys(owner_pub, reader_pub)
    )


class TestReporting:
    """D408: **bloccare non e' segnalare** (D260), e questa e' l'altra strada."""

    def segnala(
        self,
        client: TestClient,
        chi: dict[str, str],
        tag: str,
        what: str = "photo",
        reason: str = "inappropriate",
    ):
        return client.post(
            "/community/reports",
            headers=bearer(chi),
            json={"user_tag": tag, "what": what, "reason": reason},
        )

    def test_a_report_reaches_the_queue(
        self, client: TestClient, store: Store, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        enter(client, ragno)
        enter(client, chiodo)

        risposta = self.segnala(client, chiodo, "ragno")

        assert risposta.status_code == 204
        coda = store.community_reports()
        assert [(r["subject_id"], r["what"], r["reports"]) for r in coda] == [
            (store.user_by_tag("ragno").user_id, "photo", 1)
        ]

    def test_the_card_stays_in_the_deck(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """**Segnalare non nasconde**: la carta resta finche' un Moderator non
        decide. Chi vuole anche non vederla piu' **blocca**, che e' un gesto suo
        — unirli farebbe perdere i like (D260) a chi voleva solo avvisare.
        """
        enter(client, ragno)
        enter(client, chiodo)
        self.segnala(client, chiodo, "ragno")

        cards = client.get("/community/cards", headers=bearer(chiodo)).json()

        assert [card["user_tag"] for card in cards] == ["ragno"]

    def test_reporting_twice_does_not_count_twice(
        self, client: TestClient, store: Store, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """**204 anche la seconda volta**, ma la coda non pesa il doppio.

        Distinguere direbbe a chi preme due volte che la prima era arrivata,
        cioe' che di quella carta esiste una coda.
        """
        enter(client, ragno)
        enter(client, chiodo)

        assert self.segnala(client, chiodo, "ragno").status_code == 204
        assert self.segnala(client, chiodo, "ragno").status_code == 204

        assert store.community_reports()[0]["reports"] == 1

    def test_two_people_weigh_two(
        self,
        client: TestClient,
        store: Store,
        google: FakeGoogle,
        ragno: dict[str, str],
        chiodo: dict[str, str],
    ) -> None:
        """**Dieci persone diverse non sono una che insiste**, e la coda lo dice."""
        terzo = sign_in_as(client, google, "terzo@example.invalid", "terzo")
        enter(client, ragno)
        enter(client, chiodo)
        enter(client, terzo)
        self.segnala(client, chiodo, "ragno")
        self.segnala(client, terzo, "ragno")

        assert store.community_reports()[0]["reports"] == 2

    def test_photo_and_bio_are_two_queues(
        self, client: TestClient, store: Store, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """Gli stessi due contenuti che un Moderator sa togliere (D407)."""
        enter(client, ragno)
        enter(client, chiodo)
        self.segnala(client, chiodo, "ragno", what="photo")
        self.segnala(client, chiodo, "ragno", what="bio")

        assert {r["what"] for r in store.community_reports()} == {"photo", "bio"}

    def test_an_unknown_tag_answers_the_same(
        self, client: TestClient, store: Store, chiodo: dict[str, str]
    ) -> None:
        """**204 comunque** (D80): un 404 farebbe di questa rotta il modo di
        sapere chi e' iscritto."""
        enter(client, chiodo)

        risposta = self.segnala(client, chiodo, "mai-esistito")

        assert risposta.status_code == 204
        assert store.community_reports() == []

    def test_one_cannot_report_oneself(
        self, client: TestClient, store: Store, chiodo: dict[str, str]
    ) -> None:
        enter(client, chiodo)

        assert self.segnala(client, chiodo, "chiodo").status_code == 204
        assert store.community_reports() == []

    def test_a_free_reason_is_refused(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """**Elenco chiuso**: un campo libero sarebbe un canale di messaggi
        verso un Moderator, e andrebbe moderato a sua volta."""
        enter(client, ragno)
        enter(client, chiodo)

        risposta = self.segnala(client, chiodo, "ragno", reason="mi sta antipatico")

        assert risposta.status_code == 422

    def test_the_tenth_passes_and_the_eleventh_does_not(
        self, client: TestClient, store: Store, google: FakeGoogle, chiodo: dict[str, str]
    ) -> None:
        """**Il tetto vive sul server** (D408), al contrario di quello dei like
        (D41, R27): li' e' una convenzione, qui e' cio' che impedisce a una
        persona sola di riempire la coda di un Moderator.
        """
        enter(client, chiodo)
        for numero in range(10):
            altro = sign_in_as(client, google, f"tizio{numero}@example.invalid", f"tizio{numero}")
            enter(client, altro)

        for numero in range(10):
            risposta = self.segnala(client, chiodo, f"tizio{numero}")
            assert risposta.status_code == 204, f"la {numero + 1}a e' stata rifiutata"

        undicesimo = sign_in_as(client, google, "undici@example.invalid", "undici")
        enter(client, undicesimo)

        oltre = self.segnala(client, chiodo, "undici")

        assert oltre.status_code == 429
        assert "report_quota_reached" in oltre.text

    def test_the_ceiling_is_per_person(
        self, client: TestClient, google: FakeGoogle, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """Chi ha finito le sue non ferma gli altri."""
        terzo = sign_in_as(client, google, "terzo@example.invalid", "terzo")
        enter(client, ragno)
        enter(client, chiodo)
        enter(client, terzo)
        for numero in range(10):
            altro = sign_in_as(client, google, f"tizio{numero}@example.invalid", f"tizio{numero}")
            enter(client, altro)
            self.segnala(client, chiodo, f"tizio{numero}")

        assert self.segnala(client, chiodo, "ragno").status_code == 429
        assert self.segnala(client, terzo, "ragno").status_code == 204

    def test_who_reported_never_leaves_towards_the_app(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """**Chi e' segnalato non sa da chi**, e nessuna rotta dell'app lo dice.

        E' un dato sensibile: sta nel database perche' serve al Moderator e al
        tetto, e non perche' qualcuno debba leggerlo di la'.
        """
        enter(client, ragno)
        enter(client, chiodo)
        self.segnala(client, chiodo, "ragno")

        # **Il motivo e' l'indizio che conta**: `chiodo` compare perche' e' una
        # carta nello sfoglio, non perche' ha segnalato — e cercarlo proverebbe
        # il contrario di quel che serve.
        for percorso in ("/community/cards", "/community/matches"):
            body = client.get(percorso, headers=bearer(ragno))
            assert "inappropriate" not in body.text, percorso
            assert "report" not in body.text.lower(), percorso

    def test_leaving_the_community_takes_the_reports_away(
        self, client: TestClient, store: Store, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """⚠️ **A differenza delle rimozioni** (D407g), la segnalazione se ne va:
        e' un giudizio su un contenuto che non c'e' piu'.
        """
        enter(client, ragno)
        enter(client, chiodo)
        self.segnala(client, chiodo, "ragno")

        client.delete("/community/profile", headers=bearer(ragno))

        assert store.community_reports() == []


class TestTakedown:
    """D407: quel che un Moderator toglie **smette di uscire**, e torna."""

    #: **In chiaro**, come la vera prima foto (ADR 0007): niente `nonce`, niente
    #: `mac`, niente chiave — cifrarla per un pubblico indistinto non
    #: proteggerebbe nessuno, e toglierebbe al server la possibilita' di
    #: guardarla, cioe' proprio quel che serve per rimuoverla.
    PUBLIC: ClassVar[dict[str, object]] = {"position": 1, "blob": "bGEtZmFjY2lh"}

    def togli(self, store: Store, tag: str, what: str) -> None:
        utente = store.user_by_tag(tag)
        assert utente is not None
        store.take_down(user_id=utente.user_id, what=what, reason="segnalata", by="op-1", now=NOW)

    def test_a_taken_down_photo_does_not_leave_the_server(
        self, store: Store, google: FakeGoogle
    ) -> None:
        """**La riga che regge R14.**

        Un test che guardasse la sola schermata passerebbe con i byte gia' sul
        filo: qui si guarda il corpo intero della risposta.
        """
        with make_client(store, google, photos_public=True) as client:
            ragno = sign_in_as(client, google, "riccardo@example.invalid", "ragno")
            chiodo = sign_in_as(client, google, "chiodo@example.invalid", "chiodo")
            enter(client, ragno, photos=[self.PUBLIC])
            enter(client, chiodo)
            self.togli(store, "ragno", "photo")

            body = client.get("/community/cards", headers=bearer(chiodo))

            assert body.json()[0]["photo"] is None
            assert "bGEtZmFjY2lh" not in body.text

    def test_a_taken_down_bio_comes_out_empty(
        self, client: TestClient, store: Store, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """**Vuota, non assente**: chi guarda non distingue «non l'ha scritta»
        da «gliela hanno tolta»."""
        enter(client, ragno, bio="una bio qualunque")
        enter(client, chiodo)
        self.togli(store, "ragno", "bio")

        body = client.get("/community/cards", headers=bearer(chiodo))

        assert body.json()[0]["bio"] == ""
        assert "una bio qualunque" not in body.text

    def test_the_card_stays(
        self, client: TestClient, store: Store, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """**Togliere un contenuto non e' sospendere** (D397): la carta resta
        nello sfoglio, senza quel che le e' stato tolto."""
        enter(client, ragno, bio="una bio qualunque")
        enter(client, chiodo)
        self.togli(store, "ragno", "bio")

        cards = client.get("/community/cards", headers=bearer(chiodo)).json()

        assert [card["user_tag"] for card in cards] == ["ragno"]

    def test_taking_down_the_bio_leaves_the_photo(self, store: Store, google: FakeGoogle) -> None:
        """Due rimozioni distinte, e **una non implica l'altra**."""
        with make_client(store, google, photos_public=True) as client:
            ragno = sign_in_as(client, google, "riccardo@example.invalid", "ragno")
            chiodo = sign_in_as(client, google, "chiodo@example.invalid", "chiodo")
            enter(client, ragno, photos=[self.PUBLIC], bio="una bio qualunque")
            enter(client, chiodo)
            self.togli(store, "ragno", "bio")

            card = client.get("/community/cards", headers=bearer(chiodo)).json()[0]

            assert card["bio"] == ""
            assert card["photo"] is not None, "la foto se n'e' andata con la bio"

    def test_a_taken_down_bio_does_not_come_back_after_a_match(
        self, client: TestClient, store: Store, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """**La vetrina e' il motivo, non il limite.**

        Una bio tolta perche' offensiva resta offensiva dopo un match: se
        passasse di li', moderare varrebbe solo finche' nessuno ti ha scelto.
        """
        enter(client, ragno, bio="una bio qualunque")
        enter(client, chiodo)
        self.togli(store, "ragno", "bio")
        client.put("/community/likes/chiodo", headers=bearer(ragno))
        client.put("/community/likes/ragno", headers=bearer(chiodo))

        body = client.get("/community/matches", headers=bearer(chiodo))

        assert [m["user_tag"] for m in body.json()] == ["ragno"]
        assert body.json()[0]["bio"] == ""
        assert "una bio qualunque" not in body.text

    def test_the_content_is_not_deleted_and_comes_back(
        self, store: Store, google: FakeGoogle
    ) -> None:
        """**Non cancella**: rimettere restituisce quel che c'era.

        Se il gesto avesse cancellato la riga, revocare la rimozione darebbe una
        carta vuota — la stessa trappola che D397 evita non cancellando il
        profilo di chi sospende.
        """
        with make_client(store, google, photos_public=True) as client:
            ragno = sign_in_as(client, google, "riccardo@example.invalid", "ragno")
            chiodo = sign_in_as(client, google, "chiodo@example.invalid", "chiodo")
            enter(client, ragno, photos=[self.PUBLIC], bio="una bio qualunque")
            enter(client, chiodo)
            self.togli(store, "ragno", "photo")
            self.togli(store, "ragno", "bio")

            utente = store.user_by_tag("ragno")
            assert utente is not None
            store.restore(user_id=utente.user_id, what="photo")
            store.restore(user_id=utente.user_id, what="bio")

            card = client.get("/community/cards", headers=bearer(chiodo)).json()[0]

            assert card["photo"]["blob"] == "bGEtZmFjY2lh"
            assert card["bio"] == "una bio qualunque"

    def test_syncing_again_does_not_undo_the_takedown(
        self, store: Store, google: FakeGoogle
    ) -> None:
        """**Il device rimanda la sua carta, e la rimozione regge** (ADR 0002).

        E' la ragione per cui la rimozione e' una riga sua e non un `DELETE`:
        il telefono non sa di essere stato moderato, e il primo
        `PUT /community/profile` rimetterebbe tutto — con un 204 che non
        insospettisce nessuno.
        """
        with make_client(store, google, photos_public=True) as client:
            ragno = sign_in_as(client, google, "riccardo@example.invalid", "ragno")
            chiodo = sign_in_as(client, google, "chiodo@example.invalid", "chiodo")
            enter(client, ragno, photos=[self.PUBLIC], bio="una bio qualunque")
            enter(client, chiodo)
            self.togli(store, "ragno", "photo")
            self.togli(store, "ragno", "bio")

            # Il telefono risincronizza, ignaro.
            enter(client, ragno, photos=[self.PUBLIC], bio="una bio qualunque")

            card = client.get("/community/cards", headers=bearer(chiodo)).json()[0]

            assert card["photo"] is None, "la sincronizzazione ha rimesso la foto"
            assert card["bio"] == "", "la sincronizzazione ha rimesso la bio"

    def test_leaving_the_community_does_not_lift_it(
        self, client: TestClient, store: Store, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """**Uscire e rientrare non rimette in vetrina quel che era stato tolto**
        (come D397c).

        E' la ragione per cui la riga sta in una tabella sua invece che su
        `community_profiles`, che uscendo si cancella.
        """
        enter(client, ragno, bio="una bio qualunque")
        enter(client, chiodo)
        self.togli(store, "ragno", "bio")

        client.delete("/community/profile", headers=bearer(ragno))
        enter(client, ragno, bio="una bio qualunque")

        card = client.get("/community/cards", headers=bearer(chiodo)).json()[0]

        assert card["bio"] == "", "uscire e rientrare ha tolto la rimozione"


class TestSuspension:
    """D397: la Community chiusa a chi e' sospeso, e **il codice che lo dice**."""

    def sospendi(self, store: Store, tag: str, motivo: str = "bio segnalata") -> None:
        utente = store.user_by_tag(tag)
        assert utente is not None
        store.suspend_from_community(user_id=utente.user_id, reason=motivo, by="op-1", now=NOW)

    def test_everything_closes_at_once(
        self, client: TestClient, store: Store, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """**Tutta la Community**, non solo lo sfoglio: chi e' sospeso non manda
        e non riceve niente."""
        assert enter(client, ragno).status_code == 204
        assert enter(client, chiodo).status_code == 204
        self.sospendi(store, "ragno")

        assert client.get("/community/cards", headers=bearer(ragno)).status_code == 403
        assert client.get("/community/matches", headers=bearer(ragno)).status_code == 403
        assert client.put("/community/likes/chiodo", headers=bearer(ragno)).status_code == 403
        assert client.put("/community/blocks/chiodo", headers=bearer(ragno)).status_code == 403
        assert enter(client, ragno).status_code == 403

    def test_the_refusal_says_which_one_it_is(
        self, client: TestClient, store: Store, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """**Sospeso e «non sei entrato» sono tutti e due 403**, e l'app deve
        distinguerli: uno disegna la schermata con `Icons.block`, l'altro il
        cancello. Senza il codice manderebbe a cercare un guasto."""
        assert enter(client, ragno).status_code == 204
        self.sospendi(store, "ragno")

        sospeso = client.get("/community/cards", headers=bearer(ragno))
        fuori = client.get("/community/cards", headers=bearer(chiodo))

        assert sospeso.status_code == fuori.status_code == 403
        assert sospeso.json()["detail"] == "community_suspended"
        assert fuori.json()["detail"] != "community_suspended"

    def test_the_reason_never_reaches_the_suspended(
        self, client: TestClient, store: Store, ragno: dict[str, str]
    ) -> None:
        """**Il motivo e' scritto per l'audit, non per chi lo legge di se'.**"""
        assert enter(client, ragno).status_code == 204
        self.sospendi(store, "ragno", motivo="insulti a un altro utente")

        risposta = client.get("/community/cards", headers=bearer(ragno))

        assert "insulti" not in risposta.text

    def test_a_suspended_card_leaves_the_browse(
        self, client: TestClient, store: Store, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """**Non riceve, e non lo si riceve**: la carta smette di uscire."""
        assert enter(client, ragno).status_code == 204
        assert enter(client, chiodo).status_code == 204
        prima = client.get("/community/cards", headers=bearer(chiodo)).json()
        assert any(card["user_tag"] == "ragno" for card in prima)

        self.sospendi(store, "ragno")

        dopo = client.get("/community/cards", headers=bearer(chiodo)).json()
        assert not any(card["user_tag"] == "ragno" for card in dopo)

    def test_leaving_stays_open(
        self, client: TestClient, store: Store, ragno: dict[str, str]
    ) -> None:
        """**L'unica rotta che resta aperta** (D397b): uscire e' come si
        esercita l'art. 17 su questi dati (R26), e una sospensione che lo
        chiudesse terrebbe la carta di qualcuno in ostaggio."""
        assert enter(client, ragno).status_code == 204
        self.sospendi(store, "ragno")

        uscito = client.delete("/community/profile", headers=bearer(ragno))

        assert uscito.status_code == 204

    def test_leaving_does_not_lift_it(
        self, client: TestClient, store: Store, ragno: dict[str, str]
    ) -> None:
        """**Uscire e rientrare non e' il modo di togliersela.**

        E' la ragione per cui la sospensione sta in una tabella sua e non in
        `community_profiles`, che uscendo si cancella (R26).
        """
        assert enter(client, ragno).status_code == 204
        self.sospendi(store, "ragno")
        assert client.delete("/community/profile", headers=bearer(ragno)).status_code == 204

        rientro = enter(client, ragno)

        assert rientro.status_code == 403
        assert rientro.json()["detail"] == "community_suspended"

    def test_lifting_it_reopens_without_signing_in_again(
        self, client: TestClient, store: Store, ragno: dict[str, str]
    ) -> None:
        """**Vale subito**, nei due versi: la guardia legge a ogni richiesta,
        quindi non serve un gettone nuovo."""
        assert enter(client, ragno).status_code == 204
        self.sospendi(store, "ragno")
        assert client.get("/community/cards", headers=bearer(ragno)).status_code == 403

        utente = store.user_by_tag("ragno")
        assert utente is not None
        assert store.lift_community_suspension(utente.user_id) is True

        assert client.get("/community/cards", headers=bearer(ragno)).status_code == 200

    def test_the_card_survives_the_suspension(
        self, client: TestClient, store: Store, ragno: dict[str, str]
    ) -> None:
        """**Sospendere non cancella**: una sospensione revocata non deve
        restituire una carta vuota — e' quel che tiene distinti i due gesti."""
        assert enter(client, ragno).status_code == 204
        utente = store.user_by_tag("ragno")
        assert utente is not None

        self.sospendi(store, "ragno")

        assert store.community_profile(utente.user_id) is not None


class TestTheGateIsSymmetric:
    """§4, D39: chi non e' entrato non e' cercabile, e **non cerca**."""

    def test_you_must_be_in_to_browse(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        assert enter(client, ragno).status_code == 204

        # `chiodo` e' registrato ma non e' entrato in Community.
        refused = client.get("/community/cards", headers=bearer(chiodo))

        assert refused.status_code == 403

    def test_entering_opens_the_browse(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        enter(client, ragno)
        enter(client, chiodo)

        cards = client.get("/community/cards", headers=bearer(chiodo))

        assert cards.status_code == 200
        assert [c["user_tag"] for c in cards.json()] == ["ragno"]

    def test_leaving_closes_it_again(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """Uscire e' reversibile e **immediato**: non si sfoglia da fuori."""
        enter(client, ragno)
        enter(client, chiodo)

        assert client.delete("/community/profile", headers=bearer(chiodo)).status_code == 204

        assert client.get("/community/cards", headers=bearer(chiodo)).status_code == 403

    def test_leaving_twice_is_not_an_error(
        self, client: TestClient, chiodo: dict[str, str]
    ) -> None:
        """204 anche a chi non era dentro: la differenza non si osserva."""
        assert client.delete("/community/profile", headers=bearer(chiodo)).status_code == 204
        assert client.delete("/community/profile", headers=bearer(chiodo)).status_code == 204

    def test_coming_back_rewrites_the_same_card(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        enter(client, ragno, city="Lecco")
        client.delete("/community/profile", headers=bearer(ragno))
        enter(client, ragno, city="Milano")
        enter(client, chiodo)

        cards = client.get("/community/cards", headers=bearer(chiodo)).json()

        assert [c["city"] for c in cards] == ["Milano"]

    def test_nobody_reads_without_a_token(self, client: TestClient) -> None:
        assert client.get("/community/cards").status_code == 401


class TestTheContactDoesNotLeave:
    """§3, R16, D42: sale col profilo, e non esce da nessuna ricerca."""

    def test_the_card_has_no_contact_field_at_all(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """**Non vuoto: assente.** Un campo che esiste si riempie prima o poi."""
        enter(client, ragno)
        enter(client, chiodo)

        card = client.get("/community/cards", headers=bearer(chiodo)).json()[0]

        assert "contact_channel" not in card
        assert "contact_value" not in card
        # E il resto c'e': sottrarre troppo e' un difetto quanto sottrarre
        # troppo poco — senza citta' e livello non si sceglie nessuno.
        assert card["city"] == "Lecco"
        assert card["equipment_levels"] == {"climbing": "equipaggiato", "skialp": "nullo"}
        assert card["bio"] == "Vado in Grignetta ogni domenica."

    def test_without_a_match_it_is_404(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """**404 e non 403**: un 403 confermerebbe il match."""
        enter(client, ragno)
        enter(client, chiodo)

        asked = client.get("/community/matches/ragno/contact", headers=bearer(chiodo))

        assert asked.status_code == 404

    def test_an_unknown_tag_looks_the_same(
        self, client: TestClient, chiodo: dict[str, str]
    ) -> None:
        """Chi non esiste e chi non ha un match con te si distinguono? No.

        Se si distinguessero, questo endpoint direbbe **quali tag esistono** a
        chiunque li provasse — la stessa ragione per cui l'invito risponde 202
        a tutti (D80).
        """
        enter(client, chiodo)

        assert (
            client.get("/community/matches/nessuno/contact", headers=bearer(chiodo)).status_code
            == 404
        )

    def test_not_even_your_own(self, client: TestClient, ragno: dict[str, str]) -> None:
        """Il proprio contatto si legge dal proprio telefono, non da qui."""
        enter(client, ragno)

        assert (
            client.get("/community/matches/ragno/contact", headers=bearer(ragno)).status_code == 404
        )


class TestTheBlockIsApplaidByTheServer:
    """§4, D46, S1: filtrarlo sul device sarebbe nascondere un pulsante."""

    def test_you_do_not_see_who_you_blocked(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        enter(client, ragno)
        enter(client, chiodo)

        assert client.put("/community/blocks/ragno", headers=bearer(chiodo)).status_code == 204

        assert client.get("/community/cards", headers=bearer(chiodo)).json() == []

    def test_nor_does_who_blocked_you_show_up(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """Nei due versi: altrimenti bloccare si scoprirebbe sparendo."""
        enter(client, ragno)
        enter(client, chiodo)

        client.put("/community/blocks/ragno", headers=bearer(chiodo))

        assert client.get("/community/cards", headers=bearer(ragno)).json() == []

    def test_blocking_an_unknown_tag_says_nothing(
        self, client: TestClient, chiodo: dict[str, str]
    ) -> None:
        """204 comunque: un 404 direbbe chi e' iscritto (D80)."""
        enter(client, chiodo)

        assert client.put("/community/blocks/nessuno", headers=bearer(chiodo)).status_code == 204

    def test_blocking_yourself_does_nothing(
        self, client: TestClient, store: Store, ragno: dict[str, str]
    ) -> None:
        enter(client, ragno)

        assert client.put("/community/blocks/ragno", headers=bearer(ragno)).status_code == 204

        with store._read() as db:
            count = db.execute("SELECT COUNT(*) AS n FROM community_blocks").fetchone()
        assert count["n"] == 0

    def test_unblocking_puts_the_card_back_in_the_deck(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """Sbloccare rimette in circolo, o «Sblocca» sull'app mentirebbe."""
        enter(client, ragno)
        enter(client, chiodo)
        client.put("/community/blocks/ragno", headers=bearer(chiodo))
        assert client.get("/community/cards", headers=bearer(chiodo)).json() == []

        assert client.delete("/community/blocks/ragno", headers=bearer(chiodo)).status_code == 204

        cards = client.get("/community/cards", headers=bearer(chiodo)).json()
        assert [card["user_tag"] for card in cards] == ["ragno"]

    def test_unblocking_does_not_bring_the_likes_back(
        self, client: TestClient, store: Store, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """**Sbloccare e' smettere di impedire, non tornare indietro.**

        Il blocco aveva sciolto il match (D46); toglierlo non lo ricompone, o
        due persone si ritroverebbero in contatto senza che nessuna delle due
        l'abbia chiesto di nuovo.
        """
        enter(client, ragno)
        enter(client, chiodo)
        client.put("/community/likes/chiodo", headers=bearer(ragno))
        client.put("/community/likes/ragno", headers=bearer(chiodo))
        client.put("/community/blocks/ragno", headers=bearer(chiodo))

        client.delete("/community/blocks/ragno", headers=bearer(chiodo))

        assert client.get("/community/matches", headers=bearer(chiodo)).json() == []
        assert client.get("/community/matches", headers=bearer(ragno)).json() == []

    def test_unblocking_someone_never_blocked_says_nothing(
        self, client: TestClient, chiodo: dict[str, str]
    ) -> None:
        """204 comunque, come il `PUT`: distinguere direbbe chi e' iscritto."""
        enter(client, chiodo)

        assert client.delete("/community/blocks/nessuno", headers=bearer(chiodo)).status_code == 204

    def test_unblocking_only_lifts_your_own_block(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """**Non si sblocca per conto di un altro** (S1).

        Se chiodo ha bloccato ragno, ragno che sblocca chiodo non tocca quel
        blocco: potesse, «Sblocca» sarebbe il modo di annullare il blocco altrui.
        """
        enter(client, ragno)
        enter(client, chiodo)
        client.put("/community/blocks/ragno", headers=bearer(chiodo))

        client.delete("/community/blocks/chiodo", headers=bearer(ragno))

        assert client.get("/community/cards", headers=bearer(ragno)).json() == []


class TestWhatTheServerRefusesToAccept:
    """L'elenco chiuso di §1, dal lato della **richiesta**.

    Lo schema difende la tabella; questo difende l'ingresso. Un device che
    mandasse un campo in piu' non lo fa entrare, e il `user_tag` non si manda:
    lo mette il server da chi chiama (S1).
    """

    def test_a_field_that_is_not_in_the_list_does_not_enter(
        self, client: TestClient, store: Store, ragno: dict[str, str]
    ) -> None:
        assert enter(client, ragno, photo_url="https://example.invalid/a.jpg").status_code == 204

        with store._read() as db:
            columns = {row["name"] for row in db.execute("PRAGMA table_info(community_profiles)")}
        assert not [name for name in columns if "photo" in name]

    def test_the_bio_has_a_ceiling(self, client: TestClient, ragno: dict[str, str]) -> None:
        """≤500 caratteri (D44): il tetto lo applica il server, non il form."""
        assert enter(client, ragno, bio="x" * 501).status_code == 422

    def test_you_cannot_write_someone_elses_profile(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """Non c'e' un modo di provarci: il percorso non nomina nessuno.

        Il tag mandato nel corpo **non viene letto** — il profilo scritto e'
        quello di chi ha il gettone, sempre.
        """
        enter(client, ragno)
        enter(client, chiodo, user_tag="ragno", city="Milano")

        cards = client.get("/community/cards", headers=bearer(ragno)).json()

        assert [(c["user_tag"], c["city"]) for c in cards] == [("chiodo", "Milano")]


class TestTheMatchIsReciprocal:
    """D40: destra like, like reciproco = match. E **solo allora** il contatto.

    La risposta al like e' un booleano solo, e la ragione e' R13: sapere «lui
    ti ha gia' messo like, tocca a te» sarebbe esibire la meccanica di
    scarsita' che D41 introduce e R13 vieta di mostrare. Qui si sa di essere
    **ricambiati**, mai di essere desiderati.
    """

    def like(self, client: TestClient, who: dict[str, str], tag: str):
        return client.put(f"/community/likes/{tag}", headers=bearer(who))

    def test_one_like_opens_nothing(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        enter(client, ragno)
        enter(client, chiodo)

        first = self.like(client, chiodo, "ragno")

        assert first.status_code == 200
        assert first.json() == {"matched": False}
        assert (
            client.get("/community/matches/ragno/contact", headers=bearer(chiodo)).status_code
            == 404
        )

    def test_the_second_like_opens_the_contact(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """Il verso positivo: senza, ogni altro test qui sarebbe verde a vuoto."""
        enter(client, ragno)
        enter(client, chiodo)

        self.like(client, chiodo, "ragno")
        assert self.like(client, ragno, "chiodo").json() == {"matched": True}

        contact = client.get("/community/matches/ragno/contact", headers=bearer(chiodo))

        assert contact.status_code == 200
        assert contact.json() == {
            "user_tag": "ragno",
            "channel": "telegram",
            "value": "@ragno",
        }

    def test_the_match_is_delivered_with_the_whole_card(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """D246: il match si **consegna**, carta e recapito compresi.

        Non piu' i soli tag: dopo la consegna i due like si cancellano, e un
        contatto chiesto piu' tardi non troverebbe piu' niente. Esce **una volta
        sola**, ed e' il momento in cui l'Album si riempie.
        """
        enter(client, ragno)
        enter(client, chiodo)
        self.like(client, chiodo, "ragno")
        self.like(client, ragno, "chiodo")

        delivered = client.get("/community/matches", headers=bearer(chiodo)).json()

        assert [m["user_tag"] for m in delivered] == ["ragno"]
        # La carta intera: senza, di una persona a cui hai messo like una
        # settimana prima non ti resterebbe niente da guardare.
        assert delivered[0]["city"] == "Lecco"
        assert delivered[0]["equipment_levels"] == {"climbing": "equipaggiato", "skialp": "nullo"}
        # E il recapito, che sulle carte da sfogliare non c'e' nemmeno (D42).
        assert delivered[0]["contact_channel"] == "telegram"
        assert delivered[0]["contact_value"] == "@ragno"

    def test_taking_the_like_back_closes_it_for_both(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """Un consenso che non si revoca non e' un consenso."""
        enter(client, ragno)
        enter(client, chiodo)
        self.like(client, chiodo, "ragno")
        self.like(client, ragno, "chiodo")

        assert client.delete("/community/likes/chiodo", headers=bearer(ragno)).status_code == 204

        assert (
            client.get("/community/matches/ragno/contact", headers=bearer(chiodo)).status_code
            == 404
        )
        assert client.get("/community/matches", headers=bearer(chiodo)).json() == []

    def test_blocking_after_a_match_closes_the_contact(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """Altrimenti e' **meta' blocco**: sparisce dalle carte e resta
        raggiungibile sul telefono di chi ha bloccato."""
        enter(client, ragno)
        enter(client, chiodo)
        self.like(client, chiodo, "ragno")
        self.like(client, ragno, "chiodo")

        client.put("/community/blocks/chiodo", headers=bearer(ragno))

        assert (
            client.get("/community/matches/ragno/contact", headers=bearer(chiodo)).status_code
            == 404
        )
        assert client.get("/community/matches", headers=bearer(chiodo)).json() == []

    def test_a_like_says_nothing_about_who_exists(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """Tag inesistente, tag fuori dalla Community, tag che ti ha bloccato:
        **tutti `matched: false`**, e indistinguibili (D80, D46)."""
        enter(client, chiodo)
        # `ragno` esiste come utente ma **non e' entrato** in Community.

        assert self.like(client, chiodo, "nessuno").json() == {"matched": False}
        assert self.like(client, chiodo, "ragno").json() == {"matched": False}

    def test_a_block_is_not_observable_through_a_like(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """Chi ti ha bloccato non lo scopri mettendogli like.

        `ragno` blocca, poi `chiodo` mette like: se la risposta fosse diversa
        da un like qualunque non ricambiato, il blocco diventerebbe leggibile
        da fuori — cioe' un'informazione su chi ha bloccato (D46).
        """
        enter(client, ragno)
        enter(client, chiodo)
        client.put("/community/blocks/chiodo", headers=bearer(ragno))
        # `ragno` aveva anche messo like prima di bloccare: nemmeno cosi' il
        # like di `chiodo` fa nascere un match.
        self.like(client, ragno, "chiodo")

        assert self.like(client, chiodo, "ragno").json() == {"matched": False}

    def test_you_cannot_like_from_outside_the_gate(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """Chi non e' in Community non sfoglia (§4) e quindi non mette like."""
        enter(client, ragno)

        assert self.like(client, chiodo, "ragno").status_code == 403
        assert client.get("/community/matches", headers=bearer(chiodo)).status_code == 403

    def test_leaving_takes_the_matches_away(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """R26: uscendo non resta niente, **i like compresi**."""
        enter(client, ragno)
        enter(client, chiodo)
        self.like(client, chiodo, "ragno")
        self.like(client, ragno, "chiodo")

        client.delete("/community/profile", headers=bearer(ragno))

        assert client.get("/community/matches", headers=bearer(chiodo)).json() == []
        # E se rientra, il match **non torna**: i like erano suoi e sono andati.
        enter(client, ragno)
        assert client.get("/community/matches", headers=bearer(chiodo)).json() == []


class TestThePhotosHaveTwoRegimes:
    """ADR 0007: la prima in vetrina, le altre col match.

    **Il punto delicato e' il confine**: quel che si prova qui e' che una foto
    riservata non esca mai da una lettura pubblica, e che la vetrina **da spenta
    non lasci uscire niente** — non che non si disegni: nascondere un pulsante
    non e' sicurezza (S1).
    """

    PUBLIC: ClassVar[dict[str, object]] = {"position": 1, "blob": "bGEtZmFjY2lh"}
    RESERVED: ClassVar[dict[str, object]] = {
        "position": 2,
        "blob": "cmlzZXJ2YXRh",
        "nonce": "bm9uY2U=",
        "mac": "bWFj",
        "key_id": KEY_ID,
    }

    def test_the_showcase_is_off_and_nothing_comes_out(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """**Spenta di default**, finche' non c'e' il Moderator (R14).

        E spenta vuol dire che la foto **non lascia il server**: un test che
        guardasse solo la schermata passerebbe con i byte gia' sul filo.
        """
        enter(client, ragno, photos=[self.PUBLIC, self.RESERVED])
        enter(client, chiodo)

        card = client.get("/community/cards", headers=bearer(chiodo)).json()[0]

        assert card["photo"] is None
        assert "bGEtZmFjY2lh" not in client.get("/community/cards", headers=bearer(chiodo)).text

    def test_with_the_showcase_on_only_the_public_one_comes_out(
        self, store: Store, google: FakeGoogle
    ) -> None:
        """Accesa, esce **la prima e nient'altro**."""
        with make_client(store, google, photos_public=True) as client:
            ragno = sign_in_as(client, google, "riccardo@example.invalid", "ragno")
            chiodo = sign_in_as(client, google, "chiodo@example.invalid", "chiodo")
            enter(client, ragno, photos=[self.PUBLIC, self.RESERVED])
            enter(client, chiodo)

            body = client.get("/community/cards", headers=bearer(chiodo))
            card = body.json()[0]

            assert card["photo"]["position"] == 1
            assert card["photo"]["blob"] == "bGEtZmFjY2lh"
            # La riservata **non c'e' in nessuna forma**: ne' i byte, ne' il
            # sigillo, ne' un conteggio da cui dedurre che esista.
            assert "cmlzZXJ2YXRh" not in body.text
            assert "bm9uY2U=" not in body.text
            assert card["photo"]["wrapped_key"] is None

    def test_the_showcase_never_hands_out_a_key(self, store: Store, google: FakeGoogle) -> None:
        """**Nemmeno la chiave cifrata per chi sfoglia**, a vetrina accesa (D633).

        Qui c'e' una chiave posata **proprio per chi guarda**: se lo sfoglio la
        portasse, il confine di ADR 0007 dipenderebbe da un like.
        """
        with make_client(store, google, photos_public=True) as client:
            ragno = sign_in_as(client, google, "riccardo@example.invalid", "ragno")
            chiodo = sign_in_as(client, google, "chiodo@example.invalid", "chiodo")
            enter(client, ragno, photos=[self.PUBLIC, self.RESERVED], public_key=RAGNO_PUB)
            enter(client, chiodo, public_key=CHIODO_PUB)
            like_with_keys(client, ragno, "chiodo", RAGNO_PUB, CHIODO_PUB)

            body = client.get("/community/cards", headers=bearer(chiodo))

            assert WRAPPED not in body.text
            assert body.json()[0]["photo"]["wrapped_key"] is None
            assert body.json()[0]["public_key"] == RAGNO_PUB

    def test_the_match_delivers_them_all_still_sealed(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """La consegna porta tutte, **e non dipende dalla vetrina**.

        Queste non sono mai state pubbliche e chi le riceve e' stato scelto: la
        vetrina qui e' spenta, e arrivano lo stesso.
        """
        enter(client, ragno, photos=[self.PUBLIC, self.RESERVED], public_key=RAGNO_PUB)
        enter(client, chiodo, public_key=CHIODO_PUB)
        client.put("/community/likes/ragno", headers=bearer(chiodo))
        like_with_keys(client, ragno, "chiodo", RAGNO_PUB, CHIODO_PUB)

        delivered = client.get("/community/matches", headers=bearer(chiodo)).json()

        photos = delivered[0]["photos"]
        assert [p["position"] for p in photos] == [1, 2]
        # **Ancora cifrata**: il server la ridà com'e'.
        assert photos[1]["blob"] == "cmlzZXJ2YXRh"
        assert photos[1]["nonce"] == "bm9uY2U="
        # **La chiave arriva cifrata per chi legge** (D633), con la pubblica di
        # chi la possiede: e' tutto quel che serve al telefono per aprirla.
        assert photos[1]["wrapped_key"] == WRAPPED
        assert photos[1]["key_nonce"] == KEY_NONCE
        assert photos[1]["key_mac"] == KEY_MAC
        assert delivered[0]["public_key"] == RAGNO_PUB
        # La pubblica non ne ha, e non ne deve avere.
        assert photos[0]["wrapped_key"] is None

    def test_a_key_wrapped_for_someone_else_does_not_come_out(
        self, client: TestClient, store: Store, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """Una chiave cifrata per **un'altra pubblica** non entra (D633): chi la
        riceverebbe non la sa aprire, e una pubblica cambiata vuol dire un
        telefono nuovo."""
        enter(client, ragno, photos=[self.PUBLIC, self.RESERVED], public_key=RAGNO_PUB)
        enter(client, chiodo, public_key=CHIODO_PUB)
        client.put("/community/likes/ragno", headers=bearer(chiodo))
        like_with_keys(client, ragno, "chiodo", RAGNO_PUB, OTHER_PUB)

        delivered = client.get("/community/matches", headers=bearer(chiodo)).json()

        assert delivered[0]["photos"][1]["wrapped_key"] is None
        with store._read() as db:
            assert db.execute("SELECT COUNT(*) AS n FROM community_photo_keys").fetchone()["n"] == 0

    def test_a_changed_photo_mutes_its_old_key(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """La chiave di una foto che non c'e' piu' non esce: aprirebbe niente."""
        enter(client, ragno, photos=[self.PUBLIC, self.RESERVED], public_key=RAGNO_PUB)
        enter(client, chiodo, public_key=CHIODO_PUB)
        client.put("/community/likes/ragno", headers=bearer(chiodo))
        like_with_keys(client, ragno, "chiodo", RAGNO_PUB, CHIODO_PUB)
        enter(
            client,
            ragno,
            photos=[self.PUBLIC, {**self.RESERVED, "key_id": "n" * 43}],
            public_key=RAGNO_PUB,
        )

        delivered = client.get("/community/matches", headers=bearer(chiodo)).json()

        assert delivered[0]["photos"][1]["wrapped_key"] is None

    def test_the_key_stays_until_the_match_is_gone(
        self, client: TestClient, store: Store, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """**Il match si riconsegna finche' l'altro non l'ha ritirato** (D246), e
        ogni consegna deve portare la chiave: una arrivata senza cancellerebbe
        dall'Album la copia gia' aperta. Se ne va quando se ne va la coppia."""
        enter(client, ragno, photos=[self.PUBLIC, self.RESERVED], public_key=RAGNO_PUB)
        enter(client, chiodo, public_key=CHIODO_PUB)
        client.put("/community/likes/ragno", headers=bearer(chiodo))
        like_with_keys(client, ragno, "chiodo", RAGNO_PUB, CHIODO_PUB)

        first = client.get("/community/matches", headers=bearer(chiodo)).json()
        again = client.get("/community/matches", headers=bearer(chiodo)).json()

        assert first[0]["photos"][1]["wrapped_key"] == WRAPPED
        assert again[0]["photos"][1]["wrapped_key"] == WRAPPED

        take(client, chiodo)
        take(client, ragno)

        with store._read() as db:
            assert db.execute("SELECT COUNT(*) AS n FROM community_photo_keys").fetchone()["n"] == 0

    def test_an_old_app_reserved_photo_is_not_kept(
        self, client: TestClient, store: Store, ragno: dict[str, str]
    ) -> None:
        """**Un'app di prima manda la chiave in chiaro** (D633): la riservata
        non si conserva, la chiave non arriva nel database, e il resto della
        carta si scrive lo stesso."""
        old = {**self.RESERVED, "key": "Y2hpYXZl"}
        del old["key_id"]

        response = enter(client, ragno, photos=[self.PUBLIC, old], city="Como")

        assert response.status_code == 204
        with store._read() as db:
            rows = db.execute("SELECT * FROM community_photos").fetchall()
        assert [row["position"] for row in rows] == [1]
        assert all("Y2hpYXZl" not in repr(tuple(row)) for row in rows)

    def test_the_shape_must_match_the_regime(
        self, client: TestClient, ragno: dict[str, str]
    ) -> None:
        """Una pubblica col sigillo, o una riservata senza, **si rifiutano**.

        Una riservata senza MAC sarebbe una foto che nessuno puo' verificare;
        una pubblica col sigillo suggerirebbe una protezione che non c'e'.
        """
        sealed_public = enter(
            client, ragno, photos=[{**self.PUBLIC, "nonce": "bg==", "mac": "bQ=="}]
        )
        bare_reserved = enter(client, ragno, photos=[{"position": 2, "blob": "eA=="}])
        # Una pubblica con l'impronta di una chiave suggerirebbe una cifratura
        # che non c'e'.
        keyed_public = enter(client, ragno, photos=[{**self.PUBLIC, "key_id": KEY_ID}])

        assert sealed_public.status_code == 422
        assert bare_reserved.status_code == 422
        assert keyed_public.status_code == 422

    def test_leaving_takes_them_away(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """Uscendo non resta niente (V7, R26), foto comprese."""
        enter(client, ragno, photos=[self.PUBLIC, self.RESERVED])
        enter(client, chiodo)

        client.delete("/community/profile", headers=bearer(ragno))

        assert client.get("/community/cards", headers=bearer(chiodo)).json() == []


class TestTheSkillsTravelWithTheCard:
    """D58: le capacita' **fanno parte della carta**.

    Quel che si prova qui e' che le undici caselle attraversano il filo intere:
    la carta di un altro deve mostrare le righe che mostra la propria, o
    sarebbero due tabelle diverse per la stessa domanda.
    """

    def test_the_eleven_boxes_come_back_whole(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """**Tutte e undici**, non quelle che a qualcuno vengono in mente.

        Un test che ne controllasse tre passerebbe con le altre otto perse per
        strada, ed e' esattamente il modo in cui R25 dice che un campo si
        scopre mancante: con due telefoni in mano.
        """
        declared = {
            "sport": "climbing",
            "comfort_grade": "6a",
            "limit_grade": "7a+",
            "trad_grade": "E2",
            "km_comfort": 12,
            "ascent_comfort_metres": 1400,
            "min_per_pitch_leader": 25,
            "min_per_pitch_second": 15,
            "min_per_abseil": 8,
            "confidence": "intermediate",
            "start_year": 2014,
        }
        enter(client, ragno, skills=[declared])
        enter(client, chiodo)

        card = client.get("/community/cards", headers=bearer(chiodo)).json()[0]

        assert card["skills"] == [declared]

    def test_a_card_without_skills_says_nothing(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """Vuota **non e' "non ne ha"**: e' una carta che non le porta.

        Chi disegna la carta in quel caso non disegna la tabella, invece di
        disegnarla piena di trattini.
        """
        enter(client, ragno)
        enter(client, chiodo)

        card = client.get("/community/cards", headers=bearer(chiodo)).json()[0]

        assert card["skills"] == []

    def test_registered_disciplines_fit_on_the_card(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """Le quattro core **e** una registrata (D536).

        Il tetto era quattro, come le core: una disciplina registrata in piu'
        faceva rifiutare l'intero profilo con un 422, a ogni giro.
        """
        sports = ["climbing", "ice_mixed", "skialp", "mountaineering", "canyoning"]
        enter(client, ragno, skills=[{"sport": s, "start_year": 2019} for s in sports])
        enter(client, chiodo)

        card = client.get("/community/cards", headers=bearer(chiodo)).json()[0]

        assert [row["sport"] for row in card["skills"]] == sports

    def test_correcting_the_profile_drops_what_is_no_longer_declared(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """**Si riscrivono tutte, non si aggiornano.**

        Chi toglie una disciplina dal Profilo si aspetta che sparisca anche
        dalla propria carta: un aggiornamento riga per riga lascerebbe in piedi
        quel che questo giro non nomina piu', e la carta direbbe una cosa che
        sul telefono non c'e' piu'.
        """
        enter(client, ragno, skills=[{"sport": "climbing", "limit_grade": "7a"}])
        enter(client, ragno, skills=[{"sport": "skialp", "start_year": 2019}])
        enter(client, chiodo)

        card = client.get("/community/cards", headers=bearer(chiodo)).json()[0]

        assert [row["sport"] for row in card["skills"]] == ["skialp"]

    def test_the_match_carries_them_too(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """La consegna porta la carta **intera** (D246).

        L'Album e' l'unica copia che resta: quel che non arriva qui non si
        recupera piu', perche' subito dopo i due like si cancellano.
        """
        enter(client, ragno, skills=[{"sport": "climbing", "limit_grade": "7a"}])
        enter(client, chiodo)
        client.put("/community/likes/ragno", headers=bearer(chiodo))
        client.put("/community/likes/chiodo", headers=bearer(ragno))

        matches = client.get("/community/matches", headers=bearer(chiodo)).json()

        assert [row["sport"] for row in matches[0]["skills"]] == ["climbing"]


class TestTheRatingTravelsWithTheCard:
    """D242: la media delle uscite **fa parte della carta**, non di una tabella.

    Il server non tiene i voti e non puo' verificarla (R28): quel che si prova
    qui e' che il numero **attraversa il filo** — sale col profilo e scende sulla
    carta di chi sfoglia — e che le due meta' non si separano mai.
    """

    def test_the_average_goes_up_and_comes_back_down(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        enter(client, ragno, rating=4.2, rating_count=7)
        enter(client, chiodo)

        card = client.get("/community/cards", headers=bearer(chiodo)).json()[0]

        assert card["rating"] == 4.2
        assert card["rating_count"] == 7

    def test_without_enough_outings_the_card_says_nothing(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """Sotto soglia il device manda `None`, e **non zero** (D242).

        `None` e 0.0 sono due cose diverse: "non abbastanza uscite per dire" e
        "valutato pessimo". Chi disegna la carta distingue tacendo.
        """
        enter(client, ragno)
        enter(client, chiodo)

        card = client.get("/community/cards", headers=bearer(chiodo)).json()[0]

        assert card["rating"] is None
        assert card["rating_count"] == 0

    def test_a_number_never_travels_without_its_measure(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """Media e conteggio salgono insieme o non sale nessuno dei due.

        Una media senza la misura su cui e' fatta non si sa quanto pesi (come
        R23 per l'affollamento), e sulla carta si leggerebbe come se valesse
        quanto una media su trenta uscite.
        """
        enter(client, ragno, rating=5.0, rating_count=0)
        enter(client, chiodo)

        card = client.get("/community/cards", headers=bearer(chiodo)).json()[0]

        assert card["rating"] is None
        assert card["rating_count"] == 0

    def test_a_count_without_an_average_is_not_a_reputation(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        enter(client, ragno, rating=None, rating_count=30)
        enter(client, chiodo)

        card = client.get("/community/cards", headers=bearer(chiodo)).json()[0]

        assert card["rating"] is None
        assert card["rating_count"] == 0

    @pytest.mark.parametrize("out_of_range", [0.0, -1.0, 5.5, 99.0])
    def test_a_number_that_is_not_a_star_average_is_refused(
        self, client: TestClient, ragno: dict[str, str], out_of_range: float
    ) -> None:
        """Fuori da 1–5 non e' una media di stellate (D242).

        Il server non puo' verificarla (R28), ma **puo' rifiutare quel che non
        e' nemmeno della forma giusta**: scriverlo in colonna renderebbe la
        carta capace di mostrare "0 stelle", che D242 vieta apposta.
        """
        refused = enter(client, ragno, rating=out_of_range, rating_count=9)

        assert refused.status_code == 422

    def test_leaving_takes_the_rating_away(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """R26: uscire non lascia in piedi la reputazione di nessuno.

        Rientrando la media **risale dal device** (D240): scende in locale, e
        uscire resta reversibile senza costare quel che si era raccolto.
        """
        enter(client, ragno, rating=4.5, rating_count=12)
        enter(client, chiodo)

        client.delete("/community/profile", headers=bearer(ragno))

        assert client.get("/community/cards", headers=bearer(chiodo)).json() == []


class TestTheMatchIsDeliveredThenForgotten:
    """D246: consegnato a tutt'e due, il server **non lo tiene**.

    E' il punto in cui la Community smette di sapere chi si e' accoppiato con
    chi: da li' in poi la relazione vive negli Album sui due telefoni, e il
    server torna a essere un canale invece di un registro (ADR 0002).
    """

    def like(self, client: TestClient, who: dict[str, str], tag: str):
        return client.put(f"/community/likes/{tag}", headers=bearer(who))

    def test_one_side_alone_does_not_take_it_away(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """Passa uno solo: il match **resta**, o l'altro non lo vedrebbe mai."""
        enter(client, ragno)
        enter(client, chiodo)
        self.like(client, chiodo, "ragno")
        self.like(client, ragno, "chiodo")

        take(client, chiodo)

        # `ragno` non e' ancora passato: il suo match dev'esserci ancora.
        still = client.get("/community/matches", headers=bearer(ragno)).json()
        assert [m["user_tag"] for m in still] == ["chiodo"]

    def test_when_both_have_taken_it_the_server_forgets(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str], store: Store
    ) -> None:
        enter(client, ragno)
        enter(client, chiodo)
        self.like(client, chiodo, "ragno")
        self.like(client, ragno, "chiodo")

        take(client, chiodo)
        take(client, ragno)

        # **Le righe non ci sono piu'**, e si legge dalla tabella: chiedere
        # all'API proverebbe solo che una query filtra (come R26).
        with store._read() as db:
            left = db.execute("SELECT COUNT(*) AS n FROM community_likes").fetchone()
        assert left["n"] == 0

    def test_after_the_delivery_the_list_is_empty(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """**Si consegna una volta sola.**

        Riaprire i match non li ripesca: quel che si e' preso sta nell'Album sul
        telefono, e il server non ha piu' niente da dire su quella coppia.
        """
        enter(client, ragno)
        enter(client, chiodo)
        self.like(client, chiodo, "ragno")
        self.like(client, ragno, "chiodo")

        take(client, chiodo)
        take(client, ragno)

        assert client.get("/community/matches", headers=bearer(chiodo)).json() == []

    def test_the_card_does_not_come_back_in_the_deck(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """Cancellare i like non deve **rimettere la carta nello sfoglio**.

        Sarebbe il difetto peggiore di questa decisione: uno si rivede davanti
        qualcuno con cui ha gia' fatto match, e non capisce perche'. Le carte
        pero' non si filtrano sui like — chi ha gia' un Album lo sa il device —
        quindi qui si verifica solo che lo sfoglio resti coerente.
        """
        enter(client, ragno)
        enter(client, chiodo)
        self.like(client, chiodo, "ragno")
        self.like(client, ragno, "chiodo")
        take(client, chiodo)
        take(client, ragno)

        deck = client.get("/community/cards", headers=bearer(chiodo)).json()

        # ⚠️ La carta **ricompare**: e' il device a saperlo, dall'Album (D246).
        # Scritto come test perche' sia una scelta letta e non una sorpresa.
        assert [c["user_tag"] for c in deck] == ["ragno"]

    def test_who_never_comes_back_loses_the_match(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str], store: Store
    ) -> None:
        """Trenta giorni, poi il like se ne va comunque (`LIKE_TTL`).

        Il prezzo dichiarato: chi non apre l'app per un mese **perde il match e
        non lo sapra' mai**. E' meno grave di un registro permanente di chi si e'
        accoppiato con chi, che e' quel che si sta togliendo.
        """
        enter(client, ragno)
        enter(client, chiodo)
        self.like(client, chiodo, "ragno")
        self.like(client, ragno, "chiodo")

        assert store.purge_undelivered_likes(NOW + timedelta(days=31)) == 2

        assert client.get("/community/matches", headers=bearer(chiodo)).json() == []

    def test_a_delivered_like_waiting_for_the_other_does_not_expire_early(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str], store: Store
    ) -> None:
        """Chi e' passato **non perde** il match perche' l'altro tarda.

        La scadenza guarda i like **non consegnati**: quello gia' consegnato
        aspetta l'altro, e cancellarlo toglierebbe a chi si e' fatto trovare un
        match che aveva gia' in mano.
        """
        enter(client, ragno)
        enter(client, chiodo)
        self.like(client, chiodo, "ragno")
        self.like(client, ragno, "chiodo")
        take(client, chiodo)

        # Quello di `ragno`, mai consegnato, se ne va; quello di `chiodo` no.
        assert store.purge_undelivered_likes(NOW + timedelta(days=31)) == 1


class TestTheShowcaseGateHoldsAtTheAppDoor:
    """Il presidio vale anche da `create_app` (R14).

    `settings_from_env` non e' l'unica via: un `Settings` costruito a mano entra
    da qui, ed e' precisamente quel che fanno i test. Se il presidio stesse solo
    nella lettura dell'ambiente, la porta piu' usata sarebbe quella scoperta.
    """

    def test_photos_on_without_a_contact_never_builds_the_app(
        self, store: Store, google: FakeGoogle
    ) -> None:
        with pytest.raises(ValueError):
            create_app(
                settings=Settings(
                    database_path=":memory:",
                    google_client_id=CLIENT_ID,
                    dev_mode=True,
                    community_photos_public=True,
                    moderation_contact="",
                ),
                store=store,
                verifier=google,
                now=lambda: NOW,
            )


class TestACardThatChangesReachesWhoHasIt:
    """D578: chi ha la mia carta nell'Album la riceve aggiornata.

    L'avviso e' un legame **in transito**: nasce quando la carta cambia e
    sparisce al ritiro. Non porta la carta — il destinatario ritira il profilo
    di oggi — e non verifica un match che il server ha dimenticato (D246).
    """

    def notify(self, client: TestClient, who: dict[str, str], *tags: str):
        return client.put(
            "/community/card-refreshes", headers=bearer(who), json={"user_tags": list(tags)}
        )

    def test_the_recipient_gets_todays_card(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        enter(client, ragno)
        enter(client, chiodo)
        enter(client, ragno, hold_types="crimp,sloper", city="Como")
        assert self.notify(client, ragno, "chiodo").status_code == 204

        got = client.get("/community/card-refreshes", headers=bearer(chiodo)).json()

        assert [c["user_tag"] for c in got] == ["ragno"]
        assert got[0]["hold_types"] == "crimp,sloper"
        assert got[0]["city"] == "Como"

    def test_a_photo_added_after_the_match_travels_with_its_key(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """D582: la consegna e' una, ma le foto nuove hanno questa strada."""
        enter(client, ragno, public_key=RAGNO_PUB)
        enter(client, chiodo, public_key=CHIODO_PUB)
        enter(
            client,
            ragno,
            photos=[TestThePhotosHaveTwoRegimes.PUBLIC, TestThePhotosHaveTwoRegimes.RESERVED],
            public_key=RAGNO_PUB,
        )
        # **Prima le chiavi, poi l'avviso** (D633): e' quel che fa il telefono.
        assert (
            client.put(
                "/community/photo-keys/chiodo",
                headers=bearer(ragno),
                json=photo_keys(RAGNO_PUB, CHIODO_PUB),
            ).status_code
            == 204
        )
        self.notify(client, ragno, "chiodo")

        got = client.get("/community/card-refreshes", headers=bearer(chiodo)).json()

        photos = got[0]["photos"]
        assert [p["position"] for p in photos] == [1, 2]
        assert photos[1]["wrapped_key"] == WRAPPED
        assert photos[0]["wrapped_key"] is None
        assert got[0]["public_key"] == RAGNO_PUB

    def test_a_card_without_photos_says_so(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """`[]` e' «le ha tolte»: il destinatario le toglie anche lui."""
        enter(client, ragno)
        enter(client, chiodo)
        self.notify(client, ragno, "chiodo")

        got = client.get("/community/card-refreshes", headers=bearer(chiodo)).json()

        assert got[0]["photos"] == []

    def test_a_taken_down_public_photo_stays_down(self, store: Store, google: FakeGoogle) -> None:
        with make_client(store, google) as client:
            ragno = sign_in_as(client, google, "riccardo@example.invalid", "ragno")
            chiodo = sign_in_as(client, google, "chiodo@example.invalid", "chiodo")
            enter(
                client,
                ragno,
                photos=[TestThePhotosHaveTwoRegimes.PUBLIC, TestThePhotosHaveTwoRegimes.RESERVED],
            )
            enter(client, chiodo)
            self.notify(client, ragno, "chiodo")
            owner = store.user_by_tag("ragno")
            assert owner is not None
            store.take_down(
                user_id=owner.user_id, what="photo", reason="segnalata", by="op-1", now=NOW
            )

            got = client.get("/community/card-refreshes", headers=bearer(chiodo)).json()

            assert [p["position"] for p in got[0]["photos"]] == [2]

    def test_the_contact_does_not_leave(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        enter(client, ragno)
        enter(client, chiodo)
        self.notify(client, ragno, "chiodo")

        got = client.get("/community/card-refreshes", headers=bearer(chiodo)).json()

        assert "contact_value" not in got[0]
        assert "contact_channel" not in got[0]

    def test_asking_is_receiving(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str], store: Store
    ) -> None:
        enter(client, ragno)
        enter(client, chiodo)
        self.notify(client, ragno, "chiodo")

        take(client, chiodo, "card_refreshes")

        assert client.get("/community/card-refreshes", headers=bearer(chiodo)).json() == []
        with store._read() as db:
            left = db.execute("SELECT COUNT(*) AS n FROM community_card_refreshes").fetchone()
        assert left["n"] == 0

    def test_notifying_twice_is_one_row(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        enter(client, ragno)
        enter(client, chiodo)
        self.notify(client, ragno, "chiodo")
        self.notify(client, ragno, "chiodo")

        got = client.get("/community/card-refreshes", headers=bearer(chiodo)).json()

        assert len(got) == 1

    def test_unknown_and_blocking_tags_answer_the_same(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        enter(client, ragno)
        enter(client, chiodo)
        client.put("/community/blocks/ragno", headers=bearer(chiodo))

        unknown = self.notify(client, ragno, "nessuno")
        blocked = self.notify(client, ragno, "chiodo")

        assert unknown.status_code == blocked.status_code == 204
        assert client.get("/community/card-refreshes", headers=bearer(chiodo)).json() == []

    def test_a_block_that_arrives_later_still_holds(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        enter(client, ragno)
        enter(client, chiodo)
        self.notify(client, ragno, "chiodo")
        client.put("/community/blocks/ragno", headers=bearer(chiodo))

        assert client.get("/community/card-refreshes", headers=bearer(chiodo)).json() == []

    def test_outside_the_gate_neither_sends_nor_asks(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        enter(client, chiodo)

        assert self.notify(client, ragno, "chiodo").status_code == 403
        assert client.get("/community/card-refreshes", headers=bearer(ragno)).status_code == 403

    def test_leaving_takes_the_notices_away(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str], store: Store
    ) -> None:
        enter(client, ragno)
        enter(client, chiodo)
        self.notify(client, ragno, "chiodo")

        client.delete("/community/profile", headers=bearer(ragno))

        with store._read() as db:
            left = db.execute("SELECT COUNT(*) AS n FROM community_card_refreshes").fetchone()
        assert left["n"] == 0

    def test_an_unclaimed_notice_expires(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str], store: Store
    ) -> None:
        enter(client, ragno)
        enter(client, chiodo)
        self.notify(client, ragno, "chiodo")

        assert store.purge_card_refreshes(NOW + timedelta(days=29)) == 0
        assert store.purge_card_refreshes(NOW + timedelta(days=31)) == 1


class TestWhoWasMatchedCanAskAgain:
    """D583: dopo un match consegnato il server non ha piu' i like, quindi chi
    elimina il contatto e rimette «Mi interessa» non puo' piu' fare match da
    solo. Il segnale «mi interessi di nuovo» e' **in transito**: porta il tag,
    non la carta, e chi lo riceve decide se ricambiare.
    """

    def like(self, client: TestClient, who: dict[str, str], tag: str):
        return client.put(f"/community/likes/{tag}", headers=bearer(who))

    def ask(self, client: TestClient, who: dict[str, str], tag: str):
        return client.put(f"/community/rematch-requests/{tag}", headers=bearer(who))

    def matched_then_forgotten(self, client: TestClient, ragno, chiodo) -> None:
        enter(client, ragno)
        enter(client, chiodo)
        self.like(client, chiodo, "ragno")
        self.like(client, ragno, "chiodo")
        take(client, chiodo)
        take(client, ragno)

    def test_the_stall_without_the_request(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        """Il difetto: il like di uno solo non basta, l'altro non e' piu' sul server."""
        self.matched_then_forgotten(client, ragno, chiodo)

        assert self.like(client, ragno, "chiodo").json() == {"matched": False}

    def test_the_other_answers_and_the_match_is_delivered_again(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        self.matched_then_forgotten(client, ragno, chiodo)
        self.like(client, ragno, "chiodo")
        assert self.ask(client, ragno, "chiodo").status_code == 204

        asked = client.get("/community/rematch-requests", headers=bearer(chiodo)).json()
        assert asked == [{"user_tag": "ragno"}]
        assert self.like(client, chiodo, "ragno").json() == {"matched": True}

        for who, other in ((ragno, "chiodo"), (chiodo, "ragno")):
            got = client.get("/community/matches", headers=bearer(who)).json()
            assert [m["user_tag"] for m in got] == [other]

    def test_asking_is_receiving(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str], store: Store
    ) -> None:
        enter(client, ragno)
        enter(client, chiodo)
        self.ask(client, ragno, "chiodo")

        take(client, chiodo, "rematch_requests")

        assert client.get("/community/rematch-requests", headers=bearer(chiodo)).json() == []
        with store._read() as db:
            left = db.execute("SELECT COUNT(*) AS n FROM community_rematch_requests").fetchone()
        assert left["n"] == 0

    def test_asking_twice_is_one_row(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        enter(client, ragno)
        enter(client, chiodo)
        self.ask(client, ragno, "chiodo")
        self.ask(client, ragno, "chiodo")

        assert len(client.get("/community/rematch-requests", headers=bearer(chiodo)).json()) == 1

    def test_unknown_and_blocking_tags_answer_the_same(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        enter(client, ragno)
        enter(client, chiodo)
        client.put("/community/blocks/ragno", headers=bearer(chiodo))

        unknown = self.ask(client, ragno, "nessuno")
        blocked = self.ask(client, ragno, "chiodo")

        assert unknown.status_code == blocked.status_code == 204
        assert client.get("/community/rematch-requests", headers=bearer(chiodo)).json() == []

    def test_a_block_that_arrives_later_still_holds(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        enter(client, ragno)
        enter(client, chiodo)
        self.ask(client, ragno, "chiodo")
        client.put("/community/blocks/ragno", headers=bearer(chiodo))

        assert client.get("/community/rematch-requests", headers=bearer(chiodo)).json() == []

    def test_asking_oneself_leaves_nothing(
        self, client: TestClient, ragno: dict[str, str], store: Store
    ) -> None:
        enter(client, ragno)

        assert self.ask(client, ragno, "ragno").status_code == 204
        with store._read() as db:
            left = db.execute("SELECT COUNT(*) AS n FROM community_rematch_requests").fetchone()
        assert left["n"] == 0

    def test_outside_the_gate_neither_asks_nor_reads(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        enter(client, chiodo)

        assert self.ask(client, ragno, "chiodo").status_code == 403
        assert client.get("/community/rematch-requests", headers=bearer(ragno)).status_code == 403

    def test_leaving_takes_the_requests_away(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str], store: Store
    ) -> None:
        enter(client, ragno)
        enter(client, chiodo)
        self.ask(client, ragno, "chiodo")

        client.delete("/community/profile", headers=bearer(ragno))

        with store._read() as db:
            left = db.execute("SELECT COUNT(*) AS n FROM community_rematch_requests").fetchone()
        assert left["n"] == 0

    def test_an_unclaimed_request_expires(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str], store: Store
    ) -> None:
        enter(client, ragno)
        enter(client, chiodo)
        self.ask(client, ragno, "chiodo")

        assert store.purge_card_refreshes(NOW + timedelta(days=29)) == 0
        assert store.purge_card_refreshes(NOW + timedelta(days=31)) == 1


class TestADeliveryWaitsForTheConfirmation:
    """Match, carte cambiate e rimatch restano finche' il telefono conferma, al
    massimo 48 ore dalla prima consegna (D693, R141)."""

    def matched(self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]) -> None:
        enter(client, ragno)
        enter(client, chiodo)
        client.put("/community/likes/ragno", headers=bearer(chiodo))
        client.put("/community/likes/chiodo", headers=bearer(ragno))

    def test_reading_without_confirming_gives_it_again(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        self.matched(client, ragno, chiodo)

        client.get("/community/matches", headers=bearer(chiodo))
        again = client.get("/community/matches", headers=bearer(chiodo)).json()

        assert [m["user_tag"] for m in again] == ["ragno"]

    def test_confirmed_by_both_the_server_forgets(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str], store: Store
    ) -> None:
        self.matched(client, ragno, chiodo)

        take(client, chiodo)
        take(client, ragno)

        with store._read() as db:
            assert db.execute("SELECT COUNT(*) AS n FROM community_likes").fetchone()["n"] == 0

    def test_after_48_hours_the_match_counts_as_delivered(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str], store: Store
    ) -> None:
        self.matched(client, ragno, chiodo)
        client.get("/community/matches", headers=bearer(chiodo))
        client.get("/community/matches", headers=bearer(ragno))

        assert store.purge_unconfirmed_deliveries(NOW + timedelta(hours=47)) == 0
        assert store.purge_unconfirmed_deliveries(NOW + timedelta(hours=49)) == 1

        with store._read() as db:
            assert db.execute("SELECT COUNT(*) AS n FROM community_likes").fetchone()["n"] == 0

    def test_the_window_starts_at_the_first_delivery_not_at_the_post(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str], store: Store
    ) -> None:
        enter(client, ragno)
        enter(client, chiodo)
        client.put("/community/rematch-requests/chiodo", headers=bearer(ragno))

        # Mai offerta: 49 ore dopo la posa resta.
        assert store.purge_unconfirmed_deliveries(NOW + timedelta(hours=49)) == 0
        assert client.get("/community/rematch-requests", headers=bearer(chiodo)).json() == [
            {"user_tag": "ragno"}
        ]

    def test_an_unconfirmed_card_refresh_goes_with_its_keys(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str], store: Store
    ) -> None:
        enter(client, ragno)
        enter(client, chiodo)
        client.put(
            "/community/card-refreshes", headers=bearer(ragno), json={"user_tags": ["chiodo"]}
        )
        client.get("/community/card-refreshes", headers=bearer(chiodo))

        assert store.purge_unconfirmed_deliveries(NOW + timedelta(hours=49)) == 1
        assert client.get("/community/card-refreshes", headers=bearer(chiodo)).json() == []

    def test_confirming_a_stranger_answers_the_same(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        self.matched(client, ragno, chiodo)

        unknown = client.post(
            "/community/received", headers=bearer(chiodo), json={"matches": ["nessuno"]}
        )
        known = client.post(
            "/community/received", headers=bearer(chiodo), json={"matches": ["ragno"]}
        )

        assert unknown.status_code == known.status_code == 204

    def test_confirming_a_like_never_offered_leaves_it_alone(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str], store: Store
    ) -> None:
        # Codex ciclo 9, c9-M1-1: un like unilaterale confermato prendeva
        # `delivered_at` e non scadeva piu'.
        enter(client, ragno)
        enter(client, chiodo)
        client.put("/community/likes/ragno", headers=bearer(chiodo))

        client.post("/community/received", headers=bearer(chiodo), json={"matches": ["ragno"]})

        with store._read() as db:
            row = db.execute("SELECT delivered_at FROM community_likes").fetchone()
        assert row["delivered_at"] is None

    def test_a_card_republished_after_the_read_is_not_confirmed(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str]
    ) -> None:
        # c9-M1-1: l'avviso ripubblicato fra GET e POST se ne andava con le
        # chiavi nuove, e nell'Album restava la carta vecchia.
        enter(client, ragno)
        enter(client, chiodo)
        refresh = {"user_tags": ["chiodo"]}
        client.put("/community/card-refreshes", headers=bearer(ragno), json=refresh)
        client.get("/community/card-refreshes", headers=bearer(chiodo))
        client.put("/community/card-refreshes", headers=bearer(ragno), json=refresh)

        client.post(
            "/community/received", headers=bearer(chiodo), json={"card_refreshes": ["ragno"]}
        )

        again = client.get("/community/card-refreshes", headers=bearer(chiodo)).json()
        assert [c["user_tag"] for c in again] == ["ragno"]

    def test_a_late_match_lives_thirty_days_from_the_match(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str], store: Store
    ) -> None:
        # Codex ciclo 10, c10-M3-3: `LIKE_TTL` si contava dal like piu' vecchio,
        # e un match nato al giorno 29,9 spariva al 30 per tutt'e due.
        enter(client, ragno)
        enter(client, chiodo)
        a = store.user_by_tag("ragno")
        b = store.user_by_tag("chiodo")
        store.like(liker_id=a.user_id, liked_id=b.user_id, now=NOW)
        later = NOW + timedelta(days=29, hours=22)
        assert store.like(liker_id=b.user_id, liked_id=a.user_id, now=later)

        assert store.purge_undelivered_likes(NOW + timedelta(days=30, hours=1)) == 0
        assert [
            m["user_tag"] for m in client.get("/community/matches", headers=bearer(ragno)).json()
        ] == ["chiodo"]

    def test_an_offered_like_left_alone_still_expires(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str], store: Store
    ) -> None:
        # Codex ciclo 10, c10-M1-1: offerto, l'altro toglie il like prima della
        # conferma; la conferma (o la purga delle 48 ore) gli dava
        # `delivered_at`, e «ragno ha messo like a chiodo» restava per sempre.
        self.matched(client, ragno, chiodo)
        client.get("/community/matches", headers=bearer(ragno))
        client.delete("/community/likes/ragno", headers=bearer(chiodo))

        client.post("/community/received", headers=bearer(ragno), json={"matches": ["chiodo"]})
        store.purge_unconfirmed_deliveries(NOW + timedelta(hours=49))

        assert store.purge_undelivered_likes(NOW + timedelta(days=31)) == 1
        with store._read() as db:
            assert db.execute("SELECT COUNT(*) AS n FROM community_likes").fetchone()["n"] == 0

    def test_a_delivered_half_pair_does_not_stay_forever(
        self, client: TestClient, ragno: dict[str, str], chiodo: dict[str, str], store: Store
    ) -> None:
        # c10-M1-1 (r3 M3-2): consegnato a chiodo, ragno non torna; tolta la
        # riga di ragno a 30 giorni, quella di chiodo restava senza scadenza.
        self.matched(client, ragno, chiodo)
        take(client, chiodo)
        store.purge_undelivered_likes(NOW + timedelta(days=31))

        store.purge_undelivered_likes(NOW + timedelta(days=31, minutes=1))

        with store._read() as db:
            assert db.execute("SELECT COUNT(*) AS n FROM community_likes").fetchone()["n"] == 0

    def test_outside_the_community_it_is_refused(
        self, client: TestClient, ragno: dict[str, str]
    ) -> None:
        got = client.post("/community/received", headers=bearer(ragno), json={})
        assert got.status_code == 403
