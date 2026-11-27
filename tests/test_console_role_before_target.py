"""Il ruolo prima del bersaglio, su **ogni** rotta della console (D642, D809).

Due volte un Moderator ha imparato qualcosa dal bersaglio di una rotta che non
poteva usare: chi ha un account o e' l'ultimo Admin (D642), chi e' operatore
(Codex c13-M7). Ogni rotta era coerente con se'; nessun test lo vedeva.

Qui si percorrono **tutte** le rotte di `admin_app` con un Moderator col tasto
gia' toccato, e per ognuna si prova un bersaglio che esiste e uno che no. La
regola: **se una delle due risposte e' 403, lo sono tutte e due** — un 404 o
un 409 accanto a un 403 dice che il bersaglio e' stato guardato prima del ruolo.

Una rotta nuova entra da sola. Un corpo che questo giro non sa comporre da' 422
a tutti e due i bersagli e non dice niente: per questo il test conta anche
quante rotte ha raggiunto davvero, e fallisce se scendono.
"""

# ruff: noqa: F811 — le fixture importate si ridichiarano come argomenti

from __future__ import annotations

import re

from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from test_admin_app import (  # noqa: F401 — fixture di pytest
    MOTIVO,
    NOW,
    _ricorda_deposito,
    admin,
    client,
    con_chiave,
    entra,
    moderatore,
    orologio,
    passkeys,
    secondo,
    settings,
    store,
    utente,
)

from four_monkeys_api.admin import Power
from four_monkeys_api.store import Store

#: Le rotte che non hanno un bersaglio da proteggere: l'accesso stesso.
SENZA_BERSAGLIO = {"/session", "/session/link", "/step-up", "/passkeys", "/healthz"}

MANCANTE = "nessuno-cosi"

#: Le rotte raggiunte oltre la validazione: 41 al primo giro (15.11). Se
#: scendono, il giro ha smesso di arrivare ai gestori e non prova piu' niente.
#: **Visto rosso** senza il `_may` di c13-M7: `POST /proposals` 409 contro 403.
MINIMO_RAGGIUNTE = 40

_PARAM = re.compile(r"{([^}:]+)(?::[^}]+)?}")


def _corpi(route: APIRoute, bersaglio: str) -> list[dict | None]:
    """I corpi da provare: per i campi che nominano un bersaglio, quel bersaglio."""
    field = route.body_field
    if field is None:
        return [None]
    model = field.field_info.annotation
    if not hasattr(model, "model_json_schema"):
        return [None]
    schema = model.model_json_schema()  # type: ignore[union-attr]
    props = schema.get("properties", {})
    base: dict[str, object] = {}
    for name, spec in props.items():
        kind = spec.get("type")
        if name in ("subject_id", "email", "user_tag", "operator_id", "user_id", "target"):
            base[name] = bersaglio
        elif name == "reason":
            base[name] = MOTIVO
        elif kind == "string":
            base[name] = "x"
        elif kind == "integer":
            base[name] = 1
        elif kind == "boolean":
            base[name] = True
        elif kind == "array":
            base[name] = []
    if "power" in props:
        # Ogni potere: la proposta e' la rotta dove il bersaglio sta nel corpo.
        varianti = []
        for power in Power:
            varianti.append({**base, "power": power.value})
            varianti.append({**base, "power": power.value, "action": "install:admin"})
        return varianti
    return [base]


def _query(route: APIRoute) -> dict[str, str]:
    return {
        param.name: "x" for param in route.dependant.query_params if param.field_info.is_required()
    }


def test_un_moderator_non_impara_niente_dal_bersaglio(
    client: TestClient, store: Store, passkeys, admin, secondo, moderatore, orologio
) -> None:
    token = entra(client, store, passkeys, moderatore, orologio)
    # Bersagli che esistono: un operatore (per id e per email), un account, un avviso.
    esistenti = [
        admin[0].operator_id,
        "due@example.org",
        utente(store, orologio),
        store.create_announcement(announcement_id="avv-1", body_md="Ciao", by="op", now=NOW)["id"],
    ]

    oracoli: list[str] = []
    raggiunte: set[str] = set()
    for route in client.app.routes:
        if not isinstance(route, APIRoute) or route.path in SENZA_BERSAGLIO:
            continue
        params = _PARAM.findall(route.path)
        for method in sorted(route.methods - {"HEAD", "OPTIONS"}):
            for esistente in esistenti:
                risposte: dict[str, list[int]] = {}
                for bersaglio in (esistente, MANCANTE):
                    path = route.path
                    for name in params:
                        path = re.sub(r"{" + name + r"(?::[^}]+)?}", bersaglio, path)
                    for i, corpo in enumerate(_corpi(route, bersaglio)):
                        risposta = client.request(
                            method,
                            path,
                            headers=con_chiave(token, moderatore, orologio()),
                            params=_query(route),
                            json=corpo,
                        )
                        risposte.setdefault(str(i), []).append(risposta.status_code)
                for variante, (con, senza) in risposte.items():
                    if con != 422 or senza != 422:
                        raggiunte.add(f"{method} {route.path}")
                    if 403 in (con, senza) and con != senza:
                        oracoli.append(
                            f"{method} {route.path} [{variante}] "
                            f"{esistente!r}: {con}, {MANCANTE!r}: {senza}"
                        )

    assert oracoli == [], "\n".join(oracoli)
    assert len(raggiunte) >= MINIMO_RAGGIUNTE, sorted(raggiunte)
