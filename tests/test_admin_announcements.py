"""Gli avvisi della piattaforma dalla console (D725)."""

# ruff: noqa: F811 — le fixture importate si ridichiarano come argomenti

from __future__ import annotations

import hashlib
from io import BytesIO

from fastapi.testclient import TestClient
from PIL import Image
from test_admin_app import (  # noqa: F401 — fixture di pytest
    _ricorda_deposito,
    admin,
    bearer,
    client,
    con_chiave,
    entra,
    moderatore,
    orologio,
    passkeys,
    secondo,
    settings,
    store,
)

MOTIVO = "avviso di manutenzione del 6.11"


def _jpeg() -> bytes:
    out = BytesIO()
    Image.new("RGB", (40, 30), (10, 120, 10)).save(out, format="JPEG")
    return out.getvalue()


def _bozza(client: TestClient, token: str, body: str = "Ciao **tutti**") -> dict:
    risposta = client.post("/announcements", headers=bearer(token), json={"body_md": body})
    assert risposta.status_code == 201, risposta.text
    return risposta.json()


def _proponi(client, token, coppia, orologio, bozza) -> str:
    risposta = client.post(
        "/proposals",
        headers=con_chiave(token, coppia, orologio()),
        json={
            "power": "announcement_publish",
            "subject_id": bozza["id"],
            "reason": MOTIVO,
            "action": f"sha256:{bozza['content_sha256']}",
        },
    )
    assert risposta.status_code == 201, risposta.text
    return risposta.json()["proposal_id"]


def _approva(client, token, coppia, orologio, proposta: str) -> None:
    risposta = client.post(
        f"/proposals/{proposta}/approval", headers=con_chiave(token, coppia, orologio())
    )
    assert risposta.status_code == 200, risposta.text


class TestAnnouncements:
    def test_un_moderator_non_scrive_bozze(
        self, client, store, passkeys, admin, moderatore, orologio
    ) -> None:
        token = entra(client, store, passkeys, moderatore, orologio)
        risposta = client.post("/announcements", headers=bearer(token), json={"body_md": "x"})
        assert risposta.status_code == 403

    def test_la_bozza_dice_i_suoi_problemi(self, client, store, passkeys, admin, orologio) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        bozza = _bozza(client, token, "[x](http://a.it)")
        assert bozza["state"] == "draft"
        assert bozza["problems"] == ["link:scheme"]

    def test_l_anteprima_non_scrive(self, client, store, passkeys, admin, orologio) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        risposta = client.post(
            "/announcements/preview", headers=bearer(token), json={"body_md": "**a**"}
        )
        assert risposta.json() == {
            "blocks": [{"type": "paragraph", "spans": [{"kind": "bold", "text": "a"}]}],
            "problems": [],
        }
        assert client.get("/announcements", headers=bearer(token)).json() == []

    def test_da_soli_si_pubblica(self, client, store, passkeys, admin, orologio) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        bozza = _bozza(client, token)
        proposta = _proponi(client, token, admin, orologio, bozza)
        _approva(client, token, admin, orologio, proposta)

        risposta = client.post(
            f"/announcements/{bozza['id']}/publish",
            params={"proposal_id": proposta},
            headers=bearer(token),
        )

        assert risposta.status_code == 200, risposta.text
        assert risposta.json()["state"] == "published"

    def test_in_due_serve_il_secondo(
        self, client, store, passkeys, admin, secondo, orologio
    ) -> None:
        uno = entra(client, store, passkeys, admin, orologio)
        due = entra(client, store, passkeys, secondo, orologio)
        bozza = _bozza(client, uno)
        proposta = _proponi(client, uno, admin, orologio, bozza)

        da_solo = client.post(
            f"/proposals/{proposta}/approval", headers=con_chiave(uno, admin, orologio())
        )
        assert da_solo.status_code == 403

        _approva(client, due, secondo, orologio, proposta)
        risposta = client.post(
            f"/announcements/{bozza['id']}/publish",
            params={"proposal_id": proposta},
            headers=bearer(uno),
        )
        assert risposta.status_code == 200

    def test_cambiato_dopo_l_approvazione_non_si_pubblica(
        self, client, store, passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        bozza = _bozza(client, token)
        proposta = _proponi(client, token, admin, orologio, bozza)
        _approva(client, token, admin, orologio, proposta)
        client.put(
            f"/announcements/{bozza['id']}",
            headers=bearer(token),
            json={"body_md": "[clicca](https://evil.example)"},
        )

        risposta = client.post(
            f"/announcements/{bozza['id']}/publish",
            params={"proposal_id": proposta},
            headers=bearer(token),
        )

        assert risposta.status_code == 403
        assert client.get("/announcements", headers=bearer(token)).json()[0]["state"] == "draft"

    def test_con_problemi_non_si_pubblica(self, client, store, passkeys, admin, orologio) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        bozza = _bozza(client, token, "<b>ciao</b>")
        proposta = _proponi(client, token, admin, orologio, bozza)
        _approva(client, token, admin, orologio, proposta)

        risposta = client.post(
            f"/announcements/{bozza['id']}/publish",
            params={"proposal_id": proposta},
            headers=bearer(token),
        )

        assert risposta.status_code == 422
        assert risposta.json()["detail"] == {"problems": ["html"]}

    def test_immagine_caricata_e_ricodificata(
        self, client, store, passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        bozza = _bozza(client, token, "Foto\n\n![](immagine)")
        assert bozza["problems"] == ["image_missing"]

        risposta = client.put(
            f"/announcements/{bozza['id']}/image",
            headers=bearer(token) | {"content-type": "image/jpeg"},
            content=_jpeg(),
        )

        assert risposta.status_code == 200, risposta.text
        assert risposta.json()["problems"] == []
        assert len(risposta.json()["image_sha256"]) == 64

    def test_chi_approva_vede_l_immagine_della_bozza(
        self, client, store, passkeys, admin, moderatore, orologio
    ) -> None:
        """**Codex c13-M5**: prima l'immagine di una bozza non la serviva
        nessuno, e il secondo paio d'occhi approvava alla cieca."""
        token = entra(client, store, passkeys, admin, orologio)
        bozza = _bozza(client, token, "Foto\n\n![](immagine)")
        caricata = client.put(
            f"/announcements/{bozza['id']}/image",
            headers=bearer(token) | {"content-type": "image/jpeg"},
            content=_jpeg(),
        ).json()

        risposta = client.get(f"/announcements/{bozza['id']}/image", headers=bearer(token))
        assert risposta.status_code == 200
        assert risposta.headers["content-type"] == "image/jpeg"
        assert risposta.headers["cache-control"] == "no-store"
        assert hashlib.sha256(risposta.content).hexdigest() == caricata["image_sha256"]

        senza = _bozza(client, token)
        assert (
            client.get(f"/announcements/{senza['id']}/image", headers=bearer(token)).status_code
            == 404
        )
        mod = entra(client, store, passkeys, moderatore, orologio)
        assert (
            client.get(f"/announcements/{bozza['id']}/image", headers=bearer(mod)).status_code
            == 403
        )

    def test_un_immagine_finta_e_422(self, client, store, passkeys, admin, orologio) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        bozza = _bozza(client, token)
        risposta = client.put(
            f"/announcements/{bozza['id']}/image",
            headers=bearer(token) | {"content-type": "image/png"},
            content=b"GIF89a....",
        )
        assert risposta.status_code == 422
        assert risposta.json()["detail"] == "not_jpeg_or_png"

    def test_il_ritiro_vuole_motivo_e_chiave(
        self, client, store, passkeys, admin, secondo, orologio
    ) -> None:
        uno = entra(client, store, passkeys, admin, orologio)
        due = entra(client, store, passkeys, secondo, orologio)
        bozza = _bozza(client, uno)
        proposta = _proponi(client, uno, admin, orologio, bozza)
        _approva(client, due, secondo, orologio, proposta)
        client.post(
            f"/announcements/{bozza['id']}/publish",
            params={"proposal_id": proposta},
            headers=bearer(uno),
        )

        senza_chiave = client.post(
            f"/announcements/{bozza['id']}/withdraw", headers=bearer(due), json={"reason": "x"}
        )
        assert senza_chiave.status_code == 401

        # Da solo, anche con un secondo Admin in servizio: togliere non ha bisogno di due.
        risposta = client.post(
            f"/announcements/{bozza['id']}/withdraw",
            headers=con_chiave(due, secondo, orologio()),
            json={"reason": "link sbagliato"},
        )
        assert risposta.status_code == 200
        assert risposta.json()["state"] == "withdrawn"
        assert risposta.json()["body_md"] is None


def _pubblica(client, token, bozza, proposta):
    return client.post(
        f"/announcements/{bozza['id']}/publish",
        params={"proposal_id": proposta},
        headers=bearer(token),
    )


def _modifica(client, token, bozza, body: str) -> dict:
    risposta = client.put(
        f"/announcements/{bozza['id']}", headers=bearer(token), json={"body_md": body}
    )
    assert risposta.status_code == 200, risposta.text
    return risposta.json()


def _proponi_grezzo(client, token, coppia, orologio, bozza, action: str):
    return client.post(
        "/proposals",
        headers=con_chiave(token, coppia, orologio()),
        json={
            "power": "announcement_publish",
            "subject_id": bozza["id"],
            "reason": MOTIVO,
            "action": action,
        },
    )


def _cambia_sotto(store, bozza) -> None:
    """Scrittura diretta: la modifica non passa da `update_announcement`."""
    with store._write() as db:
        db.execute(
            "UPDATE announcements SET content_sha256 = ? WHERE id = ?", ("f" * 64, bozza["id"])
        )


class TestQuattroOcchiSullImpronta:
    """Approvato un testo, non se ne approva un altro (C1): la modifica spegne
    le proposte aperte, proposta e approvazione guardano l'impronta di oggi."""

    def test_modificata_dopo_la_proposta_non_si_approva(
        self, client, store, passkeys, admin, secondo, orologio
    ) -> None:
        uno = entra(client, store, passkeys, admin, orologio)
        due = entra(client, store, passkeys, secondo, orologio)
        bozza = _bozza(client, uno, "testo X")
        proposta = _proponi(client, uno, admin, orologio, bozza)
        _modifica(client, uno, bozza, "testo Y")

        risposta = client.post(
            f"/proposals/{proposta}/approval", headers=con_chiave(due, secondo, orologio())
        )

        assert risposta.status_code == 403
        assert store.proposal(proposta).used_at is not None

    def test_la_modifica_lascia_una_riga_nel_registro(
        self, client, store, passkeys, admin, orologio
    ) -> None:
        uno = entra(client, store, passkeys, admin, orologio)
        bozza = _bozza(client, uno, "testo X")
        proposta = _proponi(client, uno, admin, orologio, bozza)
        _modifica(client, uno, bozza, "testo Y")

        righe = [
            e
            for e in store.audit_entries()
            if e.subject_id == bozza["id"] and "annullata da una modifica" in (e.reason or "")
        ]
        assert len(righe) == 1
        assert righe[0].allowed
        assert righe[0].operator_id == admin[0].operator_id
        assert righe[0].power.value == "announcement_publish"
        assert proposta in righe[0].reason

    def test_approvare_una_proposta_annullata_si_legge_nel_registro(
        self, client, store, passkeys, admin, secondo, orologio
    ) -> None:
        uno = entra(client, store, passkeys, admin, orologio)
        due = entra(client, store, passkeys, secondo, orologio)
        bozza = _bozza(client, uno, "testo X")
        proposta = _proponi(client, uno, admin, orologio, bozza)
        _modifica(client, uno, bozza, "testo Y")

        risposta = client.post(
            f"/proposals/{proposta}/approval", headers=con_chiave(due, secondo, orologio())
        )

        assert risposta.status_code == 403
        rifiuti = [
            e
            for e in store.audit_entries()
            if e.subject_id == bozza["id"]
            and e.operator_id == secondo[0].operator_id
            and not e.allowed
        ]
        assert len(rifiuti) == 1

    def test_rimessa_com_era_non_si_approva_lo_stesso(
        self, client, store, passkeys, admin, secondo, orologio
    ) -> None:
        uno = entra(client, store, passkeys, admin, orologio)
        due = entra(client, store, passkeys, secondo, orologio)
        bozza = _bozza(client, uno, "testo X")
        proposta = _proponi(client, uno, admin, orologio, bozza)
        _modifica(client, uno, bozza, "testo Y")
        rimessa = _modifica(client, uno, bozza, "testo X")
        assert rimessa["content_sha256"] == bozza["content_sha256"]

        risposta = client.post(
            f"/proposals/{proposta}/approval", headers=con_chiave(due, secondo, orologio())
        )

        assert risposta.status_code == 403

    def test_l_immagine_spegne_la_proposta(
        self, client, store, passkeys, admin, secondo, orologio
    ) -> None:
        uno = entra(client, store, passkeys, admin, orologio)
        due = entra(client, store, passkeys, secondo, orologio)
        bozza = _bozza(client, uno, "Foto\n\n![](immagine)")
        proposta = _proponi(client, uno, admin, orologio, bozza)
        caricata = client.put(
            f"/announcements/{bozza['id']}/image",
            headers=bearer(uno) | {"content-type": "image/jpeg"},
            content=_jpeg(),
        )
        assert caricata.status_code == 200

        risposta = client.post(
            f"/proposals/{proposta}/approval", headers=con_chiave(due, secondo, orologio())
        )

        assert risposta.status_code == 403

    def test_proporre_un_impronta_che_non_e_quella_di_oggi_e_422(
        self, client, store, passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        bozza = _bozza(client, token, "testo X")
        for action in (
            "sha256:" + "0" * 64,
            "sha256:" + bozza["content_sha256"].upper(),
            "sha256:" + "g" * 64,
        ):
            risposta = _proponi_grezzo(client, token, admin, orologio, bozza, action)
            assert risposta.status_code == 422, action

    def test_proporre_un_avviso_gia_pubblicato_e_422(
        self, client, store, passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        bozza = _bozza(client, token)
        proposta = _proponi(client, token, admin, orologio, bozza)
        _approva(client, token, admin, orologio, proposta)
        assert _pubblica(client, token, bozza, proposta).status_code == 200

        risposta = _proponi_grezzo(
            client, token, admin, orologio, bozza, f"sha256:{bozza['content_sha256']}"
        )

        assert risposta.status_code == 422

    def test_cambiata_sotto_la_rotta_non_si_approva(
        self, client, store, passkeys, admin, secondo, orologio
    ) -> None:
        uno = entra(client, store, passkeys, admin, orologio)
        due = entra(client, store, passkeys, secondo, orologio)
        bozza = _bozza(client, uno, "testo X")
        proposta = _proponi(client, uno, admin, orologio, bozza)
        _cambia_sotto(store, bozza)

        risposta = client.post(
            f"/proposals/{proposta}/approval", headers=con_chiave(due, secondo, orologio())
        )

        assert risposta.status_code == 403
        assert store.proposal(proposta).approved_by is None
        # Il controllo prima della `WHERE` serve a questo: il rifiuto si legge.
        rifiuti = [
            e
            for e in store.audit_entries()
            if e.subject_id == bozza["id"]
            and e.operator_id == secondo[0].operator_id
            and not e.allowed
        ]
        assert len(rifiuti) == 1

    def test_la_where_da_sola_rifiuta(
        self, client, store, passkeys, admin, secondo, orologio
    ) -> None:
        uno = entra(client, store, passkeys, admin, orologio)
        bozza = _bozza(client, uno, "testo X")
        proposta = _proponi(client, uno, admin, orologio, bozza)
        _cambia_sotto(store, bozza)

        approvata = store.approve_proposal(
            proposal_id=proposta,
            approved_by=secondo[0].operator_id,
            now=orologio(),
            only_admins_count=True,
        )

        assert approvata is None

    def test_un_422_alla_pubblicazione_non_brucia_l_approvazione(
        self, client, store, passkeys, admin, orologio, monkeypatch
    ) -> None:
        from four_monkeys_api import admin_app

        token = entra(client, store, passkeys, admin, orologio)
        bozza = _bozza(client, token)
        proposta = _proponi(client, token, admin, orologio, bozza)
        _approva(client, token, admin, orologio, proposta)
        # Il problema si finge nel controllo: correggere il corpo cambierebbe
        # l'impronta, e quell'approvazione non varrebbe comunque piu'.
        monkeypatch.setattr(admin_app, "problems_for", lambda *_a, **_k: ["html"])
        assert _pubblica(client, token, bozza, proposta).status_code == 422
        assert store.proposal(proposta).used_at is None

        monkeypatch.undo()
        risposta = _pubblica(client, token, bozza, proposta)

        assert risposta.status_code == 200, risposta.text
        assert risposta.json()["state"] == "published"


class TestRotteDegliAvvisi:
    def test_id_sconosciuto_e_404(self, client, store, passkeys, admin, orologio) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        pubblica = client.post(
            "/announcements/nessuno/publish", params={"proposal_id": "x"}, headers=bearer(token)
        )
        ritira = client.post(
            "/announcements/nessuno/withdraw",
            headers=con_chiave(token, admin, orologio()),
            json={"reason": "prova"},
        )
        assert pubblica.status_code == 404
        assert ritira.status_code == 404

    def test_una_bozza_non_si_ritira(self, client, store, passkeys, admin, orologio) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        bozza = _bozza(client, token)
        risposta = client.post(
            f"/announcements/{bozza['id']}/withdraw",
            headers=con_chiave(token, admin, orologio()),
            json={"reason": "prova"},
        )
        assert risposta.status_code == 409
        assert risposta.json()["detail"] == "not_published"

    def test_un_moderator_non_pubblica_ne_ritira(
        self, client, store, passkeys, admin, moderatore, orologio
    ) -> None:
        uno = entra(client, store, passkeys, admin, orologio)
        mod = entra(client, store, passkeys, moderatore, orologio)
        bozza = _bozza(client, uno)
        pubblica = client.post(
            f"/announcements/{bozza['id']}/publish",
            params={"proposal_id": "x"},
            headers=bearer(mod),
        )
        ritira = client.post(
            f"/announcements/{bozza['id']}/withdraw",
            headers=con_chiave(mod, moderatore, orologio()),
            json={"reason": "prova"},
        )
        assert pubblica.status_code == 403
        assert ritira.status_code == 403

    def test_il_motivo_del_ritiro_ha_un_tetto(
        self, client, store, passkeys, admin, orologio
    ) -> None:
        token = entra(client, store, passkeys, admin, orologio)
        bozza = _bozza(client, token)
        risposta = client.post(
            f"/announcements/{bozza['id']}/withdraw",
            headers=con_chiave(token, admin, orologio()),
            json={"reason": "x" * 1001},
        )
        assert risposta.status_code == 422
