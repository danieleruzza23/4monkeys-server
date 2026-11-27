"""L'hardening del 2° giro d'audit (D617): le note che non erano rischi."""

from __future__ import annotations

import os
import sqlite3
import uuid

import pytest
import test_crowding_plans as base
from test_admin_app import admin, bearer, client, entra, orologio, passkeys, settings, store

from four_monkeys_api.admin import AdminRole
from four_monkeys_api.admin_auth import (
    AdminAuth,
    AdminAuthError,
    install_first_operator,
    recover_operator,
)
from four_monkeys_api.operations import OperationKind
from four_monkeys_api.store import LastAdmin, OpIdTaken, Store

# Fixture riusate: pytest le trova per nome nel modulo.
__all__ = ["admin", "client", "orologio", "passkeys", "settings", "store"]


def _admin(store: Store, operator_id: str):
    return store.create_operator(
        operator_id=operator_id,
        email=f"{operator_id}@example.org",
        role=AdminRole.admin,
        now=base.NOW,
    )


class TestUltimoAdminNellaTransazione:
    def test_la_seconda_revoca_incrociata_non_passa(self, store: Store):
        _admin(store, "a")
        _admin(store, "b")
        assert store.revoke_operator(operator_id="a", now=base.NOW) is not None
        with pytest.raises(LastAdmin):
            store.revoke_operator(operator_id="b", now=base.NOW)
        assert store.active_admins() == 1

    def test_ne_il_declassamento(self, store: Store):
        _admin(store, "a")
        with pytest.raises(LastAdmin):
            store.set_operator_role(operator_id="a", role=AdminRole.moderator)
        assert store.operator_by_id("a").role is AdminRole.admin

    def test_un_moderator_si_revoca_sempre(self, store: Store):
        _admin(store, "a")
        store.create_operator(
            operator_id="m", email="m@example.org", role=AdminRole.moderator, now=base.NOW
        )
        assert store.revoke_operator(operator_id="m", now=base.NOW) is not None


class TestIlRevocatoNonRiceveLink:
    def test_nessun_link_dopo_la_revoca(self, store: Store):
        _admin(store, "a")
        _admin(store, "b")
        auth = AdminAuth(store)
        in_volo = auth.request_link("b@example.org", base.NOW)
        store.revoke_operator(operator_id="b", now=base.NOW)
        assert auth.request_link("b@example.org", base.NOW) is None
        with pytest.raises(AdminAuthError):
            auth.peek_link(in_volo, base.NOW)
        with pytest.raises(AdminAuthError):
            auth.redeem_link(in_volo, base.NOW)


class TestLaCatenaDelRegistro:
    def test_intatta(self, client, store: Store, passkeys, admin, orologio):
        token = entra(client, store, passkeys, admin, orologio)
        risposta = client.get("/audit/chain", headers=bearer(token))
        assert risposta.status_code == 200, risposta.text
        assert risposta.json()["broken_at_seq"] is None
        assert risposta.json()["entries"] >= 1

    def test_una_riga_ritoccata_si_vede(self, client, store: Store, passkeys, admin, orologio):
        token = entra(client, store, passkeys, admin, orologio)
        client.get("/people", params={"q": "x"}, headers=bearer(token))
        with store._write() as db:
            db.execute("UPDATE audit_log SET reason = 'ritoccata' WHERE seq = 2")
        assert client.get("/audit/chain", headers=bearer(token)).json()["broken_at_seq"] == 2


class TestOpIdLegatoAGestoEAttore:
    def test_la_ritentata_identica_passa_l_altra_no(self, store: Store):
        autore = store.create_user(
            user_id="u-a", email="a@example.invalid", user_tag="alfa", now=base.NOW
        )
        activity = str(uuid.uuid4())
        store.share(activity, author_id=autore.user_id, now=base.NOW)
        op_id = str(uuid.uuid4())

        def manda(kind, payload):
            return store.append(
                activity,
                op_id=op_id,
                actor_id=autore.user_id,
                kind=kind,
                payload=payload,
                now=base.NOW,
            )

        prima = manda(OperationKind.plan_updated, {"plan": {}})
        assert manda(OperationKind.plan_updated, {"plan": {}}).seq == prima.seq
        with pytest.raises(OpIdTaken):
            manda(OperationKind.activity_revoked, {})


class TestUnCommitFallitoNonBloccaLeScritture:
    def test_dopo_il_guasto_si_scrive_ancora(self, store: Store):
        """D618: il COMMIT che fallisce chiude la transazione."""
        _admin(store, "a")
        vero = store._db

        class CommitRotto:
            def __init__(self, db):
                self.db = db

            def execute(self, sql, *args):
                if sql == "COMMIT":
                    raise sqlite3.OperationalError("database is locked")
                return self.db.execute(sql, *args)

            def __getattr__(self, name):
                return getattr(self.db, name)

        store._db = CommitRotto(vero)
        with pytest.raises(sqlite3.OperationalError):
            _admin(store, "b")
        store._db = vero
        assert not vero.in_transaction
        _admin(store, "c")
        assert store.operator_by_id("c") is not None


class TestInsediamentoDallaMacchina:
    """R105: un Admin attivo blocca, i revocati no, e il gesto sta nel registro."""

    def test_con_un_admin_in_servizio_si_rifiuta(self, store: Store):
        install_first_operator(store, email="a@example.org", role=AdminRole.admin, now=base.NOW)
        with pytest.raises(AdminAuthError):
            install_first_operator(store, email="b@example.org", role=AdminRole.admin, now=base.NOW)

    def test_l_insediamento_entra_nel_registro(self, store: Store):
        op = install_first_operator(
            store, email="a@example.org", role=AdminRole.admin, now=base.NOW
        )
        (riga,) = store.audit_entries()
        assert riga.operator_id == op.operator_id
        assert riga.reason == "[insediamento dalla macchina]"

    def test_i_revocati_non_chiudono_la_via(self, store: Store):
        store.create_operator(
            operator_id="vecchio", email="v@example.org", role=AdminRole.admin, now=base.NOW
        )
        with store._write() as db:
            db.execute(
                "UPDATE operators SET revoked_at = ? WHERE operator_id = 'vecchio'",
                (base.NOW.isoformat(),),
            )
        nuovo = install_first_operator(
            store, email="n@example.org", role=AdminRole.admin, now=base.NOW
        )
        assert store.operator_by_id(nuovo.operator_id).is_active
        with pytest.raises(AdminAuthError):
            install_first_operator(store, email="v@example.org", role=AdminRole.admin, now=base.NOW)


class TestRecuperoDellaChiave:
    """R105: chi perde la passkey rientra dalla macchina, e resta scritto."""

    def test_toglie_chiavi_e_sessioni_e_lo_scrive(self, store: Store):
        op = install_first_operator(
            store, email="a@example.org", role=AdminRole.admin, now=base.NOW
        )
        store.create_passkey(
            credential_id=b"persa",
            operator_id=op.operator_id,
            public_key=b"",
            sign_count=0,
            device_type="single_device",
            now=base.NOW,
        )
        recover_operator(store, email="A@example.org", now=base.NOW)

        assert store.passkeys_of(op.operator_id) == []
        assert store.audit_entries()[-1].reason.startswith("[recupero dalla macchina")
        assert AdminAuth(store).request_link("a@example.org", base.NOW) is not None

    def test_un_recapito_sconosciuto_non_tocca_niente(self, store: Store):
        with pytest.raises(AdminAuthError):
            recover_operator(store, email="nessuno@example.org", now=base.NOW)
        assert store.audit_entries() == []


class TestWalEAttesa:
    """D623: il file del server e' in WAL e aspetta il lock 15 secondi."""

    def test_un_file_e_in_wal(self, tmp_path):
        disco = Store(str(tmp_path / "db.sqlite3"))
        modo = disco._db.execute("PRAGMA journal_mode").fetchone()[0]
        assert modo == "wal"
        assert disco._db.execute("PRAGMA busy_timeout").fetchone()[0] == 15000

    def test_una_lettura_aperta_non_ferma_la_scrittura(self, tmp_path):
        percorso = str(tmp_path / "db.sqlite3")
        disco = Store(percorso)
        lettore = sqlite3.connect(percorso, isolation_level=None)
        lettore.execute("BEGIN")
        lettore.execute("SELECT COUNT(*) FROM operators").fetchone()
        _admin(disco, "a")  # in rollback journal aspetterebbe il lettore
        lettore.execute("COMMIT")
        lettore.close()
        assert disco.operator_by_id("a") is not None


class TestLeCancellazioniSopravvivonoAlRipristino:
    """D624: un backup ripristinato non riporta chi ha chiesto di sparire."""

    def test_chi_ricompare_si_ricancella_all_avvio(self, tmp_path):
        percorso = str(tmp_path / "db.sqlite3")
        backup = str(tmp_path / "backup.sqlite3")
        disco = Store(percorso)
        disco.create_user(user_id="u-a", email="a@example.invalid", user_tag="alfa", now=base.NOW)
        disco.create_user(user_id="u-b", email="b@example.invalid", user_tag="beta", now=base.NOW)
        copia = sqlite3.connect(backup)
        disco._db.backup(copia)
        copia.close()

        disco.forget_user("u-a", now=base.NOW)
        disco._db.close()
        os.replace(backup, percorso)  # il ripristino
        for coda in ("-wal", "-shm"):
            if os.path.exists(percorso + coda):
                os.remove(percorso + coda)

        riaperto = Store(percorso)
        assert riaperto.user_by_id("u-a") is None
        assert riaperto.user_by_id("u-b") is not None
        assert riaperto.replay_forgotten() == []

    def test_il_file_tiene_solo_l_id(self, tmp_path):
        percorso = str(tmp_path / "db.sqlite3")
        disco = Store(percorso)
        disco.create_user(user_id="u-a", email="a@example.invalid", user_tag="alfa", now=base.NOW)
        disco.forget_user("u-a", now=base.NOW)
        with open(percorso + ".cancellati", encoding="utf-8") as journal:
            assert journal.read() == "u-a\n"
