"""La colonna che lega un oggetto di Vetrina a chi l'ha pubblicato (D461e).

**Il difetto che questi test colgono**: una colonna dichiarata solo nel
`CREATE TABLE` arriva ai database **nuovi** e non a quelli che esistono gia',
e la suite intera gira su `:memory:` — cioe' sempre e solo sul caso nuovo. Un
database di produzione resterebbe senza la colonna, e a dirlo sarebbe un
`OperationalError` alla prima pubblicazione.
"""

import sqlite3
from datetime import UTC, datetime

from four_monkeys_api.store import Store

NOW = datetime(2026, 9, 7, tzinfo=UTC)


def _voce(**extra):
    voce = {
        "id": "v1",
        "kind": "gear",
        "category_id": "c1",
        "title": "Piccozza",
        "link": "https://example.org/piccozza",
    }
    voce.update(extra)
    return voce


class TestLaColonnaArrivaAncheAiVecchi:
    def test_un_database_senza_la_colonna_la_prende_riaprendolo(self, tmp_path) -> None:
        """**La doppia dichiarazione**: `CREATE TABLE` per i nuovi, `ALTER` per
        chi c'era gia'."""
        percorso = str(tmp_path / "vecchio.sqlite")
        Store(percorso)

        # Si toglie la colonna a mano, per avere davvero la tabella di prima:
        # ricrearla a mano diverebbe da com'era, e proverebbe un'altra cosa.
        with sqlite3.connect(percorso) as db:
            db.execute("ALTER TABLE showcase_items DROP COLUMN company_tag")
            colonne = {r[1] for r in db.execute("PRAGMA table_info(showcase_items)")}
            assert "company_tag" not in colonne

        Store(percorso)

        with sqlite3.connect(percorso) as db:
            colonne = {r[1] for r in db.execute("PRAGMA table_info(showcase_items)")}
        assert "company_tag" in colonne

    def test_quel_che_ce_gia_non_si_perde_e_resta_di_nessuno(self, tmp_path) -> None:
        """**`NULL` e non un ripiego inventato**: quel che ha pubblicato l'Admin
        non e' di nessuna azienda, e attribuirlo darebbe a qualcuno il potere di
        ritirare voci che non ha scritto."""
        percorso = str(tmp_path / "con-righe.sqlite")
        store = Store(percorso)
        store.publish_showcase_category(
            {"id": "c1", "kind": "gear", "label": "Attrezzatura"}, by="op-1", now=NOW
        )
        store.publish_showcase_item(_voce(), by="op-1", now=NOW)

        with sqlite3.connect(percorso) as db:
            db.execute("ALTER TABLE showcase_items DROP COLUMN company_tag")

        riaperto = Store(percorso)

        voci = riaperto.showcase_items()
        assert len(voci) == 1
        assert voci[0]["title"] == "Piccozza"
        assert voci[0]["company_tag"] is None


class TestIlTagSiScriveESiRilegge:
    def test_una_voce_pubblicata_da_unazienda_porta_il_suo_tag(self, tmp_path) -> None:
        store = Store(str(tmp_path / "nuovo.sqlite"))
        store.publish_showcase_category(
            {"id": "c1", "kind": "gear", "label": "Attrezzatura"}, by="op-1", now=NOW
        )

        store.publish_showcase_item(_voce(company_tag="marchiox"), by=None, now=NOW)

        assert store.showcase_items()[0]["company_tag"] == "marchiox"

    def test_una_voce_dellamministratore_non_e_di_nessuno(self, tmp_path) -> None:
        """**`published_by` non risponde a « di chi e' »** (D461e): e' chi ha
        premuto, e un operatore di console non e' un'azienda."""
        store = Store(str(tmp_path / "admin.sqlite"))
        store.publish_showcase_category(
            {"id": "c1", "kind": "gear", "label": "Attrezzatura"}, by="op-1", now=NOW
        )

        store.publish_showcase_item(_voce(), by="op-1", now=NOW)

        voce = store.showcase_items()[0]
        assert voce["published_by"] == "op-1"
        assert voce["company_tag"] is None
