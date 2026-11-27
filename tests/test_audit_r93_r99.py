"""I sette rischi dell'audit del 15.10, secondo giro (R93–R99, D615), chiusi.

Come `test_audit_r88_r92`: ogni prova e' la sonda dell'audit **rovesciata**.
"""

from __future__ import annotations

import uuid
from datetime import timedelta

import pytest
import test_crowding_plans as base
from test_crowding_plans import REFUGE_TAG, bearer, share, sign_in_as
from test_four_eyes import MOTIVO, con_chiave, prova

from four_monkeys_api.admin import AdminRole, Power
from four_monkeys_api.four_eyes import FourEyes, FourEyesError
from four_monkeys_api.operations import OperationKind
from four_monkeys_api.store import NotTheAuthor, Store

client = base.client
clock = base.clock
google = base.google
store = base.store


def _push(client, who, activity, kind: OperationKind, payload, subject_id=None, op_id=None):
    body = {"op_id": op_id or str(uuid.uuid4()), "kind": kind.value, "payload": payload}
    if subject_id is not None:
        body["subject_id"] = subject_id
    return client.post(f"/activities/{activity}/operations", headers=bearer(who), json=body)


def _invite(client, who, activity, tag):
    return client.post(
        f"/activities/{activity}/invitations", headers=bearer(who), json={"user_tag": tag}
    )


def _pull(client, who, activity, after=0):
    return client.get(
        f"/activities/{activity}/operations", headers=bearer(who), params={"after": after}
    )


class TestR93IlGestoStaNellaProposta:
    BERSAGLIO = "op-bersaglio"

    def _approvata(self, store: Store, action: str):
        quattro = FourEyes(store)
        prima = con_chiave(store, "op-1", AdminRole.admin)
        seconda = con_chiave(store, "op-2", AdminRole.admin)
        p = quattro.propose(
            prima,
            Power.roles_assign,
            subject_id=self.BERSAGLIO,
            reason=MOTIVO,
            proof=prova(prima, base.NOW),
            now=base.NOW,
            action=action,
        )
        quattro.approve(seconda, p.proposal_id, proof=prova(seconda, base.NOW), now=base.NOW)
        return quattro, prima, p

    def test_un_declassamento_non_si_spende_su_un_admin(self, store):
        quattro, prima, p = self._approvata(store, "role:moderator")
        with pytest.raises(FourEyesError):
            quattro.spend(
                prima,
                p.proposal_id,
                Power.roles_assign,
                subject_id=self.BERSAGLIO,
                now=base.NOW,
                action="role:admin",
            )

    def test_anche_la_spesa_rifiutata_entra_nel_registro(self, store):
        quattro, prima, p = self._approvata(store, "role:moderator")
        with pytest.raises(FourEyesError):
            quattro.spend(
                prima,
                p.proposal_id,
                Power.roles_assign,
                subject_id=self.BERSAGLIO,
                now=base.NOW,
                action="role:admin",
            )
        ultima = store.audit_entries(since_seq=0, limit=50)[-1]
        assert not ultima.allowed
        assert ultima.reason.startswith("[spesa role:admin]")

    def test_un_ruolo_senza_gesto_non_si_propone(self, store):
        prima = con_chiave(store, "op-1", AdminRole.admin)
        with pytest.raises(ValueError):
            FourEyes(store).propose(
                prima,
                Power.roles_assign,
                subject_id=self.BERSAGLIO,
                reason=MOTIVO,
                proof=prova(prima, base.NOW),
                now=base.NOW,
            )

    def test_l_esecuzione_entra_nel_registro(self, store):
        quattro, prima, p = self._approvata(store, "revoke")
        quattro.spend(
            prima,
            p.proposal_id,
            Power.roles_assign,
            subject_id=self.BERSAGLIO,
            now=base.NOW,
            action="revoke",
        )
        righe = store.audit_entries(since_seq=0, limit=50)
        assert righe[-1].reason.startswith("[spesa revoke]")
        # Il gesto si legge anche su proposta e approvazione.
        assert all(r.reason.startswith("[revoke]") for r in righe[:-1])


class TestR94LaSequenzaNonTornaIndietro:
    def test_il_compagno_riceve_quel_che_segue_una_cancellazione(self, client, google):
        a = sign_in_as(client, google, "a@example.invalid", "alfa")
        b = sign_in_as(client, google, "b@example.invalid", "beta")
        c = sign_in_as(client, google, "c@example.invalid", "gamma")
        activity = str(uuid.uuid4())
        assert share(client, a, activity).status_code == 201
        _invite(client, a, activity, "beta")
        _invite(client, a, activity, "gamma")
        b_id = client.get("/me", headers=bearer(b)).json()["user_id"]
        joined = _push(
            client,
            b,
            activity,
            OperationKind.member_joined,
            {"user_tag": "beta"},
            subject_id=b_id,
        )
        assert joined.status_code == 201, joined.text
        cursor = max(o["seq"] for o in _pull(client, c, activity).json())

        gone = client.request("DELETE", "/me", headers=bearer(b), json={"user_tag": "beta"})
        assert gone.status_code == 204
        assert (
            _push(client, a, activity, OperationKind.plan_updated, {"plan": {}}).status_code == 201
        )

        dopo = _pull(client, c, activity, after=cursor).json()
        assert [o["kind"] for o in dopo] == [OperationKind.plan_updated.value]


class TestR95LaFirmaEDiChiManda:
    def test_l_autore_dichiarato_viene_riscritto(self, client, google):
        a = sign_in_as(client, google, "a@example.invalid", "alfa")
        sign_in_as(client, google, "v@example.invalid", "vittima")
        activity = str(uuid.uuid4())
        client.put(f"/activities/{activity}/share", headers=bearer(a))
        sent = _push(
            client,
            a,
            activity,
            OperationKind.activity_shared,
            {"author_tag": "vittima", "plan": {}},
        )
        assert sent.status_code == 201, sent.text
        assert sent.json()["payload"]["author_tag"] == "alfa"


class TestR96UnIdCancellatoNonSiRiapre:
    def test_l_ex_compagno_non_riapre_il_canale(self, client, google, store):
        a = sign_in_as(client, google, "a@example.invalid", "alfa")
        b = sign_in_as(client, google, "b@example.invalid", "beta")
        activity = str(uuid.uuid4())
        assert share(client, a, activity).status_code == 201
        client.request("DELETE", "/me", headers=bearer(a), json={"user_tag": "alfa"})

        assert client.put(f"/activities/{activity}/share", headers=bearer(b)).status_code == 403
        with pytest.raises(NotTheAuthor):
            store.share(activity, author_id="chiunque", now=base.NOW)


class TestR97L_InvitoHaIlFiltroDell_Avviso:
    def test_chi_occupa_il_tag_di_un_rifugio_non_entra_in_cordata(self, client, google, store):
        a = sign_in_as(client, google, "a@example.invalid", "alfa")
        google.add("id-occupante", "occupante@example.com")
        squatter = client.post("/auth/google", json={"id_token": "id-occupante"}).json()
        store.rename_user(user_id=squatter["user_id"], user_tag=REFUGE_TAG)
        activity = str(uuid.uuid4())
        assert share(client, a, activity).status_code == 201

        assert _invite(client, a, activity, REFUGE_TAG).status_code == 202
        assert _pull(client, squatter, activity).status_code == 404


class TestR98LeOperazioniSulGruppoSonoLegate:
    def test_invito_e_avviso_non_passano_dal_log(self, client, google):
        a = sign_in_as(client, google, "a@example.invalid", "alfa")
        b = sign_in_as(client, google, "b@example.invalid", "beta")
        activity = str(uuid.uuid4())
        assert share(client, a, activity).status_code == 201
        b_id = client.get("/me", headers=bearer(b)).json()["user_id"]
        for kind in (OperationKind.member_invited, OperationKind.member_notified):
            sent = _push(client, a, activity, kind, {"user_tag": "altro"}, subject_id=b_id)
            assert sent.status_code == 403
        assert _pull(client, b, activity).status_code == 404

    def test_la_revoca_per_tag_toglie_davvero(self, client, google):
        a = sign_in_as(client, google, "a@example.invalid", "alfa")
        b = sign_in_as(client, google, "b@example.invalid", "beta")
        activity = str(uuid.uuid4())
        assert share(client, a, activity).status_code == 201
        _invite(client, a, activity, "beta")
        assert _pull(client, b, activity).status_code == 200

        # Come la manda il telefono: il tag e basta.
        sent = _push(client, a, activity, OperationKind.member_revoked, {"user_tag": "@Beta"})
        assert sent.status_code == 201, sent.text
        assert sent.json()["payload"]["user_tag"] == "beta"
        assert _pull(client, b, activity).status_code == 404

    def test_avvisare_chi_e_stato_tolto_lo_riapre_in_lettura(self, client, google):
        """Codex ciclo 10 (D697): `notify:` con l'`op_id` fisso restituiva
        l'avviso vecchio, e chi era stato tolto non leggeva piu' niente."""
        a = sign_in_as(client, google, "a@example.invalid", "alfa")
        b = sign_in_as(client, google, "b@example.invalid", "beta")
        activity = str(uuid.uuid4())
        assert share(client, a, activity).status_code == 201
        client.post(
            f"/activities/{activity}/notifications", headers=bearer(a), json={"user_tag": "beta"}
        )
        _push(client, a, activity, OperationKind.member_revoked, {"user_tag": "beta"})
        assert _pull(client, b, activity).status_code == 404

        client.post(
            f"/activities/{activity}/notifications", headers=bearer(a), json={"user_tag": "beta"}
        )

        assert _pull(client, b, activity).status_code == 200
        # In lettura: un avviso non e' un invito (D98).
        rientro = _push(client, b, activity, OperationKind.member_joined, {"user_tag": "beta"})
        assert rientro.status_code == 403

    def test_col_soggetto_il_tag_e_il_suo(self, client, google):
        a = sign_in_as(client, google, "a@example.invalid", "alfa")
        b = sign_in_as(client, google, "b@example.invalid", "beta")
        sign_in_as(client, google, "c@example.invalid", "gamma")
        activity = str(uuid.uuid4())
        assert share(client, a, activity).status_code == 201
        b_id = client.get("/me", headers=bearer(b)).json()["user_id"]
        sent = _push(client, a, activity, OperationKind.member_revoked, {"user_tag": "gamma"}, b_id)
        assert sent.status_code == 201
        assert sent.json()["payload"]["user_tag"] == "beta"

    def test_la_revoca_non_dice_se_un_tag_esiste(self, client, google):
        """D80: stessa risposta per un tag iscritto e uno che non c'e'."""
        a = sign_in_as(client, google, "a@example.invalid", "alfa")
        sign_in_as(client, google, "b@example.invalid", "beta")
        activity = str(uuid.uuid4())
        assert share(client, a, activity).status_code == 201
        risposte = [
            _push(client, a, activity, OperationKind.member_revoked, {"user_tag": tag})
            for tag in ("@Beta", "@Nessuno")
        ]
        assert [r.status_code for r in risposte] == [201, 201]
        assert [r.json()["payload"] for r in risposte] == [
            {"user_tag": "beta"},
            {"user_tag": "nessuno"},
        ]


class TestR99IlNomeSeNeVaColCanale:
    def _righe(self, store: Store, activity: str, *, named: bool = False) -> int:
        prefix = f"{activity}:"
        named_only = " AND user_tag IS NOT NULL" if named else ""
        with store._read() as db:
            return db.execute(
                "SELECT COUNT(*) AS n FROM crowding_plans WHERE substr(row_id, 1, ?) = ?"
                + named_only,
                (len(prefix), prefix),
            ).fetchone()["n"]

    def test_il_canale_chiuso_porta_via_il_nome(self, client, google, store):
        a = sign_in_as(client, google, "a@example.invalid", "alfa")
        activity = str(uuid.uuid4())
        assert share(client, a, activity).status_code == 201
        client.put(
            f"/activities/{activity}/crowding/name", headers=bearer(a), json={"published": True}
        )
        assert self._righe(store, activity, named=True) > 0

        store.purge_expired(store.shared(activity).expires_at + timedelta(seconds=1))

        # Il conteggio resta fino al giorno dell'uscita, senza nome (D215).
        assert self._righe(store, activity) > 0
        assert self._righe(store, activity, named=True) == 0

    def test_la_cancellazione_toglie_anche_le_righe_dei_canali_chiusi(self, client, google, store):
        a = sign_in_as(client, google, "a@example.invalid", "alfa")
        activity = str(uuid.uuid4())
        assert share(client, a, activity).status_code == 201
        store.purge_expired(base.NOW + timedelta(days=400))
        # Una riga rimasta da prima di D615g, col nome pubblicato.
        with store._write() as db:
            db.execute(
                "INSERT INTO crowding_plans (row_id, route, wall, day, user_tag, sent_at) "
                "VALUES (?, 'r', 'w', 'd', 'alfa', 't')",
                (f"{activity}:9",),
            )

        client.request("DELETE", "/me", headers=bearer(a), json={"user_tag": "alfa"})

        assert self._righe(store, activity) == 0
