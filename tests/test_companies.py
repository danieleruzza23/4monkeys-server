"""Il registro delle aziende (D454a), gemello di quello dei rifugi.

**Perche' esiste un registro e non un interruttore nell'app**: quel che
un'azienda pubblica finisce nell'indice pubblico della Vetrina, che scaricano
tutti (D454b). Un tipo di account che l'app si autodichiara metterebbe quella
portata a disposizione di chiunque, cioe' la bacheca che D237 ha escluso.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from four_monkeys_api.companies import (
    company_tag_for_email,
    is_company_tag,
    may_publish,
)
from four_monkeys_api.config import Settings
from four_monkeys_api.store import Store

NOW = datetime(2026, 9, 6, 9, 0, tzinfo=UTC)


def _impostazioni() -> Settings:
    """Il minimo che `Settings` esige, senza `force_roles` (D211).

    Con quello acceso `_kind_of` risponderebbe prima di guardare i registri, e
    questi test non proverebbero niente.
    """
    return Settings(database_path=":memory:", google_client_id=None, dev_mode=False)


@pytest.fixture
def store() -> Store:
    return Store(":memory:")


@pytest.fixture
def registrata(store: Store) -> Store:
    """Un'azienda verificata da console, che e' l'unico modo di entrarci."""
    store.verify_company(
        tag="edizioniversante",
        email="redazione@versante.example",
        name="Edizioni Versante",
        verified_by="op-1",
        now=NOW,
    )
    return store


class TestChiEUnAzienda:
    def test_il_tag_registrato_e_di_un_azienda(self, registrata: Store) -> None:
        assert is_company_tag("edizioniversante", registrata)

    def test_un_tag_qualsiasi_non_lo_e(self, registrata: Store) -> None:
        assert not is_company_tag("ragno", registrata)

    def test_la_chiocciola_e_le_maiuscole_non_contano(self, registrata: Store) -> None:
        # Come lo scriverebbe un telefono con la maiuscola automatica.
        assert is_company_tag("@EdizioniVersante", registrata)


class TestIlRegistroLettoDallAltroCapo:
    """Il tipo non si chiede a chi entra: glielo si dice (D210, D454a)."""

    def test_la_casella_di_un_azienda_e_un_azienda(self, registrata: Store) -> None:
        assert company_tag_for_email("redazione@versante.example", registrata) == "edizioniversante"

    def test_chiunque_altro_e_una_persona(self, registrata: Store) -> None:
        assert company_tag_for_email("riccardo@example.com", registrata) is None

    def test_con_piu_tag_la_risposta_non_oscilla(self, store: Store) -> None:
        """Non e' un caso previsto, ma la risposta dev'essere sempre la stessa.

        Un ordine che dipendesse da come sono entrate le righe farebbe entrare
        lo stesso account come due aziende diverse a due accessi diversi.
        """
        for tag in ("zeta", "alfa"):
            store.verify_company(
                tag=tag,
                email="due@example.com",
                name=tag.title(),
                verified_by=None,
                now=NOW,
            )
        assert company_tag_for_email("due@example.com", store) == "alfa"


class TestPubblicareANomeDiUnMarchio:
    """**Si chiede a ogni pubblicazione, non solo all'accesso** (S1)."""

    def test_l_intestataria_puo_pubblicare(self, registrata: Store) -> None:
        assert may_publish("edizioniversante", "redazione@versante.example", registrata)

    def test_nessun_altro_puo(self, registrata: Store) -> None:
        assert not may_publish("edizioniversante", "tizio@example.com", registrata)

    def test_dopo_un_passaggio_di_mano_il_vecchio_non_pubblica_piu(self, registrata: Store) -> None:
        """Il marchio cambia gestione: la sessione aperta di prima non basta."""
        registrata.verify_company(
            tag="edizioniversante",
            email="nuova@versante.example",
            name="Edizioni Versante",
            verified_by="op-1",
            now=NOW,
        )
        assert not may_publish("edizioniversante", "redazione@versante.example", registrata)
        assert may_publish("edizioniversante", "nuova@versante.example", registrata)


class TestIlNomeEsteso:
    def test_il_nome_registrato_si_legge(self, registrata: Store) -> None:
        assert registrata.company_name("edizioniversante") == "Edizioni Versante"

    def test_un_tag_sconosciuto_non_ha_un_nome_di_ripiego(self, registrata: Store) -> None:
        """Un nome inventato comparirebbe sotto gli oggetti pubblicati."""
        assert registrata.company_name("chiunque") is None


class TestQualeTipoSpettaAUnaCasella:
    """`_kind_of` guarda due registri, e deve rispondere una cosa sola."""

    def test_un_azienda_entra_come_azienda(self, registrata: Store) -> None:
        from four_monkeys_api.app import _kind_of

        assert _kind_of("redazione@versante.example", _impostazioni(), registrata) == "company"

    def test_chiunque_altro_resta_una_persona(self, registrata: Store) -> None:
        from four_monkeys_api.app import _kind_of

        assert _kind_of("riccardo@example.com", _impostazioni(), registrata) == "user"

    def test_in_tutti_e_due_i_registri_vince_il_rifugio(self, registrata: Store) -> None:
        """Non e' un caso previsto, ma la risposta non deve dipendere
        dall'ordine con cui si guarda: un tipo che oscilla aprirebbe schermate
        diverse a due accessi diversi."""
        from four_monkeys_api.app import _kind_of

        registrata.verify_refuge(
            tag="rifdoppio",
            email="redazione@versante.example",
            verified_by="op-1",
            now=NOW,
        )
        assert _kind_of("redazione@versante.example", _impostazioni(), registrata) == "refuge"
