"""Le rotte /c2c della console (D918)."""

# ruff: noqa: F811 — le fixture importate si ridichiarano come argomenti

from __future__ import annotations

import logging
from datetime import UTC, datetime

from c2c_repos import repos  # noqa: F401 — fixture di pytest
from fastapi.testclient import TestClient
from test_admin_app import (  # noqa: F401 — fixture di pytest
    admin,
    bearer,
    client,
    entra,
    moderatore,
    orologio,
    passkeys,
    settings,
    store,
)

from four_monkeys_api import c2c_scan
from four_monkeys_api.admin_app import create_admin_app
from four_monkeys_api.genesi import GenesiError

NOW = datetime(2026, 11, 27, 9, 0, tzinfo=UTC)


def riga(cid: str, **extra) -> dict:
    return {
        "c2c_id": cid,
        "zone": "IT-21-piemonte",
        "discipline": "climbing",
        "title": "Via " + cid,
        "route_type": "multi",
        "state": "new",
        "reason": None,
        **extra,
    }


class FakeScanner:
    def __init__(self, *, due=False, error: Exception | None = None, due_error=None) -> None:
        self._due, self.error, self.due_error = due, error, due_error
        self.starts = 0
        self.imports: list[dict] = []

    def due(self) -> bool:
        if self.due_error:
            raise self.due_error
        return self._due

    def start_in_background(self) -> bool:
        self.starts += 1
        return self.starts == 1

    def import_selected(self, ids, *, by, reason, link=()):
        if self.error:
            raise self.error
        self.imports.append({"ids": ids, "by": by, "link": list(link)})
        return {"imported": len(ids), "linked": 0, "commit": "abc", "refused": {}}


def _client(store, settings, orologio, scanner) -> TestClient:
    from test_admin_app import access_keys

    return TestClient(
        create_admin_app(
            settings=settings,
            store=store,
            now=orologio,
            access=access_keys.verifier(),
            c2c=scanner,
        ),
        headers=access_keys.headers(),
    )


def test_il_moderatore_non_vede_le_vie_nuove(client, store, passkeys, moderatore, orologio) -> None:
    token = entra(client, store, passkeys, moderatore, orologio)
    assert client.get("/c2c/candidates", headers=bearer(token)).status_code == 403
    assert store.audit_entries()[-1].allowed is False


def test_senza_gettone_401(client) -> None:
    assert client.get("/c2c/candidates").status_code == 401


def test_elenco_candidati_con_abbinamento(client, store, passkeys, admin, orologio) -> None:
    store.add_c2c_candidates(
        [riga("1", match_kind="same", match_route_id="r9", match_label="Via X")], now=NOW
    )
    token = entra(client, store, passkeys, admin, orologio)
    r = client.get("/c2c/candidates?state=new", headers=bearer(token))
    assert r.status_code == 200
    assert r.json()[0]["match_route_id"] == "r9" and r.json()[0]["match_label"] == "Via X"
    assert client.get("/c2c/candidates?state=boh", headers=bearer(token)).status_code == 422


def test_scartare_si_registra_prima(client, store, passkeys, admin, orologio) -> None:
    store.add_c2c_candidates([riga("1")], now=NOW)
    token = entra(client, store, passkeys, admin, orologio)
    r = client.post(
        "/c2c/discard", headers=bearer(token), json={"ids": ["1"], "reason": "doppione"}
    )
    assert r.json() == {"changed": 1}
    assert store.audit_entries()[-1].power.value == "catalogs_publish"
    again = client.post(
        "/c2c/discard", headers=bearer(token), json={"ids": ["1"], "reason": "doppione"}
    )
    assert again.json() == {"changed": 0}


def test_scarico_senza_genesi_lo_dice(client, store, passkeys, admin, orologio) -> None:
    token = entra(client, store, passkeys, admin, orologio)
    r = client.post("/c2c/import", headers=bearer(token), json={"ids": ["1"], "reason": "x"})
    assert r.status_code == 503 and r.json()["detail"] == "import_not_configured"
    assert client.get("/c2c/scan", headers=bearer(token)).json()["import_ready"] is False


def test_scan_stato_e_controlla_adesso(store, settings, passkeys, admin, orologio) -> None:
    c = _client(store, settings, orologio, FakeScanner())
    token = entra(c, store, passkeys, admin, orologio)
    s = c.get("/c2c/scan", headers=bearer(token)).json()
    assert s == {"last": None, "running": c2c_scan.is_running(), "import_ready": True}
    body = {"reason": "a mano"}
    first = c.post("/c2c/scan", headers=bearer(token), json=body)
    second = c.post("/c2c/scan", headers=bearer(token), json=body)
    assert first.status_code == 202 and first.json() == {"started": True}
    assert second.json() == {"started": False}


def test_una_richiesta_qualsiasi_innesca_il_giro_settimanale(store, settings, orologio) -> None:
    fake = FakeScanner(due=True)
    c = _client(store, settings, orologio, fake)
    assert c.get("/health").status_code == 200
    assert fake.starts == 1


def test_se_due_fallisce_la_richiesta_risponde_e_si_logga(
    store, settings, orologio, caplog
) -> None:
    fake = FakeScanner(due_error=RuntimeError("boom"))
    c = _client(store, settings, orologio, fake)
    with caplog.at_level(logging.ERROR):
        assert c.get("/health").status_code == 200
    assert "boom" in caplog.text


def test_import_ok_e_errori(store, settings, passkeys, admin, orologio) -> None:
    fake = FakeScanner()
    c = _client(store, settings, orologio, fake)
    token = entra(c, store, passkeys, admin, orologio)
    body = {"ids": ["1"], "reason": "x"}
    assert c.post("/c2c/import", headers=bearer(token), json=body).json()["commit"] == "abc"
    fake.error = c2c_scan.ScanRunning()
    r = c.post("/c2c/import", headers=bearer(token), json=body)
    assert r.status_code == 409 and r.json()["detail"] == "scan_running"
    fake.error = GenesiError("push", "rifiutato")
    r = c.post("/c2c/import", headers=bearer(token), json=body)
    assert r.status_code == 502 and r.json()["detail"] == "genesi_push"


def test_il_link_va_solo_alla_via_abbinata(store, settings, passkeys, admin, orologio) -> None:
    fake = FakeScanner()
    c = _client(store, settings, orologio, fake)
    token = entra(c, store, passkeys, admin, orologio)
    body = {
        "ids": ["1"],
        "reason": "x",
        "link": ["1"],
        "route_id": "forged",
        "match_route_id": "forged",
    }
    assert c.post("/c2c/import", headers=bearer(token), json=body).status_code == 200
    # Al server arrivano solo id c2c: nessun id via dal client (S1).
    assert fake.imports == [{"ids": ["1"], "by": admin[0].operator_id, "link": ["1"]}]


def test_import_accetta_solo_link_e_rifiuta_i_due_vuoti(
    store, settings, passkeys, admin, orologio
) -> None:
    fake = FakeScanner()
    c = _client(store, settings, orologio, fake)
    token = entra(c, store, passkeys, admin, orologio)
    ok = c.post(
        "/c2c/import", headers=bearer(token), json={"ids": [], "link": ["2"], "reason": "x"}
    )
    assert ok.status_code == 200
    assert fake.imports == [{"ids": [], "by": admin[0].operator_id, "link": ["2"]}]
    for body in ({"ids": [], "link": [], "reason": "x"}, {"reason": "x"}):
        assert c.post("/c2c/import", headers=bearer(token), json=body).status_code == 422


def test_contratto_con_la_console_importc2c(
    store, settings, passkeys, admin, orologio, repos
) -> None:
    """Il corpo e' quello di `importC2C` (apps/admin/src/lib/api.ts): `ids`, `link`,
    `reason`; la console legge `imported`, `linked`, `commit`, `refused`.
    Scanner e Genesi veri: solo il client c2c e' finto."""
    from test_c2c_scan import OLD, Client, _candidate

    from four_monkeys_api.c2c_scan import Scanner
    from four_monkeys_api.genesi import Genesi

    _, work = repos
    _candidate(store, "1449413")
    _candidate(store, "55", match_kind="sure", match_route_id=OLD, match_label="x")
    _candidate(store, "56")
    scanner = Scanner(store, Client({}), Genesi(work, None), {}, lambda: NOW)
    # Un giro recente: la richiesta non ne innesca uno nuovo (il lock resterebbe preso).
    store.finish_c2c_scan(store.start_c2c_scan(now=NOW), now=NOW, outcome={"error": None})
    c = _client(store, settings, orologio, scanner)
    token = entra(c, store, passkeys, admin, orologio)
    body = {"ids": ["1449413"], "link": ["55", "56"], "reason": "prova"}
    r = c.post("/c2c/import", headers=bearer(token), json=body)
    assert r.status_code == 200
    out = r.json()
    assert set(out) == {"imported", "linked", "commit", "refused"}
    assert out["imported"] == 1 and out["linked"] == 1 and out["commit"]
    assert out["refused"] == {"56": "no_match"}
