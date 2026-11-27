"""Il registro dei `@rifTag` (D196), che da D403 sta nel database.

**Due meta' che non vanno confuse.** Il *seme* si legge dall'ambiente una volta
sola (`seed_from_env`, `seed`); il *registro* si legge dal database
(`registry`). I test del primo parlano di stringhe, quelli del secondo di righe
— e la riga che li separa e' tutta la decisione di D403.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from four_monkeys_api.refuges import (
    is_refuge_tag,
    may_claim,
    registry,
    seed,
    seed_from_env,
    tag_for_email,
)
from four_monkeys_api.store import Store

NOW = datetime(2026, 9, 1, 9, 0, tzinfo=UTC)


@pytest.fixture
def store() -> Store:
    return Store(":memory:")


@pytest.fixture
def seminato(store: Store) -> Store:
    """Un registro col solo rifugio delle prove, seminato dall'ambiente."""
    seed(store, NOW, env={"FOUR_MONKEYS_REFUGES": "rifprova:rifprova@example.org"})
    return store


class TestTheTestRefuge:
    """Serve ad avere due parti in gioco senza aspettare la console (D196)."""

    def test_the_test_refuge_is_seeded(self, seminato: Store) -> None:
        assert is_refuge_tag("rifprova", seminato)
        assert may_claim("rifprova", "rifprova@example.org", seminato)

    def test_anybody_else_cannot_claim_it(self, seminato: Store) -> None:
        assert not may_claim("rifprova", "riccardo@example.com", seminato)

    def test_an_ordinary_tag_is_not_a_refuge(self, seminato: Store) -> None:
        assert not is_refuge_tag("ragno", seminato)
        # E per un tag qualsiasi la domanda non si pone nemmeno: `may_claim`
        # risponde no, perche' chi chiama lo fa solo dopo `is_refuge_tag`.
        assert not may_claim("ragno", "riccardo@example.com", seminato)


class TestTheRegistryReadFromTheOtherEnd:
    """Chi entra non dichiara che tipo di account ha: glielo dice il server
    guardando la casella con cui e' entrato (D210)."""

    def test_the_mailbox_of_a_refuge_is_a_refuge(self, seminato: Store) -> None:
        assert tag_for_email("rifprova@example.org", seminato) == "rifprova"

    def test_anybody_else_is_a_person(self, seminato: Store) -> None:
        assert tag_for_email("riccardo@example.com", seminato) is None

    def test_case_and_spaces_do_not_matter(self, seminato: Store) -> None:
        # La stessa casella scritta come la scriverebbe un telefono.
        assert tag_for_email("  RifProva@EXAMPLE.org ", seminato) == "rifprova"

    def test_a_refuge_verified_from_the_console_is_found_too(self, seminato: Store) -> None:
        seminato.verify_refuge(
            tag="rifbrioschi", email="gestione@brioschi.it", verified_by="op-1", now=NOW
        )
        assert tag_for_email("gestione@brioschi.it", seminato) == "rifbrioschi"

    def test_with_several_tags_the_answer_does_not_wobble(self, store: Store) -> None:
        """Non e' un caso previsto, ma la risposta dev'essere sempre la stessa.

        Un ordine che dipendesse da come sono entrate le righe farebbe aprire
        allo stesso rifugio due schermate diverse in due giorni diversi.
        """
        store.verify_refuge(tag="zeta", email="una@posta.it", verified_by=None, now=NOW)
        store.verify_refuge(tag="alfa", email="una@posta.it", verified_by=None, now=NOW)
        assert tag_for_email("una@posta.it", store) == "alfa"


class TestTheAtSignAndTheCase:
    def test_the_at_sign_is_tolerated(self, seminato: Store) -> None:
        # E' come si legge, e chi lo scrive lo copia da un'etichetta.
        assert is_refuge_tag("@rifprova", seminato)
        assert may_claim("@rifprova", "rifprova@example.org", seminato)

    def test_capitals_do_not_matter(self, seminato: Store) -> None:
        assert is_refuge_tag("RifProva", seminato)
        assert may_claim("RIFPROVA", "RifProva@EXAMPLE.org", seminato)

    def test_spaces_around_do_not_matter(self, seminato: Store) -> None:
        assert may_claim("  rifprova ", " rifprova@example.org  ", seminato)

    def test_the_console_writes_them_straight(self, store: Store) -> None:
        """Chiocciola, maiuscole e spazi si normalizzano **scrivendo**.

        Se entrassero storti, `registry()` non li troverebbe piu': chi cerca
        normalizza, chi scrive deve aver gia' normalizzato.
        """
        store.verify_refuge(
            tag="  @RifBrioschi ", email="  GESTIONE@Brioschi.IT ", verified_by=None, now=NOW
        )
        assert registry(store) == {"rifbrioschi": "gestione@brioschi.it"}


class TestTheSeed:
    """Il seme si legge **una volta sola**, ed e' la decisione di D403."""

    def test_it_parses_what_the_environment_says(self) -> None:
        env = {"FOUR_MONKEYS_REFUGES": "uno:a@x.it,due:b@x.it, tre:c@x.it"}
        assert seed_from_env(env) == {
            "uno": "a@x.it",
            "due": "b@x.it",
            "tre": "c@x.it",
        }

    def test_a_crooked_line_is_skipped_and_the_rest_survives(self) -> None:
        """Un server che non parte e' peggio di un rifugio in meno."""
        parsed = seed_from_env({"FOUR_MONKEYS_REFUGES": "senzaposta,:senzatag,buono:ok@x.it,"})
        assert parsed["buono"] == "ok@x.it"
        assert "senzaposta" not in parsed

    def test_no_refuge_is_built_into_the_code(self) -> None:
        # Il codice e' pubblico (D919): un rifugio incorporato varrebbe su
        # ogni server terzo, con la casella di chi l'ha scritto.
        assert seed_from_env({}) == {}

    def test_it_fills_an_empty_registry(self, store: Store) -> None:
        written = seed(store, NOW, env={"FOUR_MONKEYS_REFUGES": "rifbrioschi:gestione@brioschi.it"})

        assert written == 1
        assert is_refuge_tag("rifbrioschi", store)
        assert not is_refuge_tag("rifprova", store)

    def test_it_does_nothing_on_a_registry_that_has_rows(self, store: Store) -> None:
        """**A tabella piena non semina**, ed e' tutta la differenza.

        Leggere l'ambiente a ogni avvio rimetterebbe in piedi i rifugi tolti
        dalla console.
        """
        store.verify_refuge(tag="unico", email="a@x.it", verified_by="op-1", now=NOW)

        written = seed(store, NOW, env={"FOUR_MONKEYS_REFUGES": "rifbrioschi:gestione@brioschi.it"})

        assert written == 0
        assert not is_refuge_tag("rifbrioschi", store)
        assert not is_refuge_tag("rifprova", store)

    def test_a_revoked_refuge_does_not_come_back_at_the_next_start(self, store: Store) -> None:
        """**Il guasto che D403 esiste per evitare.**

        Si semina, si toglie un rifugio dalla console, si riavvia: se tornasse,
        una revoca varrebbe fino al riavvio successivo — e nel frattempo
        l'Admin ha creduto di averla fatta.
        """
        # Due rifugi: tolto uno, il registro non e' vuoto e il seme tace.
        env = {"FOUR_MONKEYS_REFUGES": "rifbrioschi:gestione@brioschi.it,rifaltro:a@x.it"}
        seed(store, NOW, env=env)
        assert is_refuge_tag("rifbrioschi", store)

        assert store.unverify_refuge("rifbrioschi") is True

        # Il riavvio.
        seed(store, NOW, env=env)

        assert not is_refuge_tag("rifbrioschi", store)

    def test_the_last_refuge_removed_lets_the_seed_speak_again(self, store: Store) -> None:
        """Un caso limite dichiarato: **a registro vuoto il seme torna**.

        Non e' un difetto ma il prezzo della condizione «se e' vuoto»: chi
        toglie l'ultimo rifugio e riavvia se li ritrova. Vale la pena saperlo,
        e non vale un secondo stato ("gia' seminato") da tenere in piedi.
        """
        env = {"FOUR_MONKEYS_REFUGES": "rifbrioschi:gestione@brioschi.it"}
        seed(store, NOW, env=env)
        store.unverify_refuge("rifbrioschi")

        assert seed(store, NOW, env=env) == 1


class TestVerifyingAndUnverifying:
    def test_reassigning_is_not_an_error(self, seminato: Store) -> None:
        """Un rifugio cambia gestione, e la casella con lui (D196)."""
        seminato.verify_refuge(
            tag="rifprova", email="nuova@gestione.it", verified_by="op-2", now=NOW
        )

        assert may_claim("rifprova", "nuova@gestione.it", seminato)
        assert not may_claim("rifprova", "rifprova@example.org", seminato)

    def test_removing_one_that_is_not_there_says_so(self, store: Store) -> None:
        assert store.unverify_refuge("mai-esistito") is False
