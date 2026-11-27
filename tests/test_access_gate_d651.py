"""La console rifiuta chi non passa da Cloudflare Access (D651, R123).

La prova da fuori del 17.10: `--resolve admin.4monkeys.app:443:<IP>` rispondeva
`{"status":"ok"}`. Qui la stessa richiesta, senza il JWT di Access, deve
fermarsi a 403 — `/health` compresa.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time

import pytest
from access_keys import AUD, PRIVATE_KEY, TEAM, headers, token, verifier
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from four_monkeys_api.admin_app import create_admin_app
from four_monkeys_api.config import Settings
from four_monkeys_api.store import Store

RP_ID = "console.4monkeys.example"


def _console(**kwargs) -> TestClient:
    settings = Settings(
        database_path=":memory:",
        google_client_id=None,
        dev_mode=False,
        admin_rp_id=RP_ID,
        admin_origin=f"https://{RP_ID}",
        admin_access_team_domain=TEAM,
        admin_access_aud=AUD,
    )
    return TestClient(create_admin_app(settings=settings, store=Store(), access=verifier(**kwargs)))


def _unsigned(**claims) -> str:
    def part(data: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()

    body = {"aud": [AUD], "iss": f"https://{TEAM}", "exp": int(time.time()) + 3600, **claims}
    return f"{part({'alg': 'none', 'typ': 'JWT', 'kid': 'chiave-1'})}.{part(body)}."


def test_a_valid_access_token_reaches_the_console() -> None:
    assert _console().get("/health", headers=headers()).status_code == 200


@pytest.mark.parametrize(
    "assertion",
    [
        pytest.param(None, id="senza-header"),
        pytest.param("non-un-jwt", id="spazzatura"),
        pytest.param(
            token(key=rsa.generate_private_key(public_exponent=65537, key_size=2048)),
            id="firma-di-un-altro",
        ),
        pytest.param(token(aud=["un-altra-app"]), id="aud-sbagliato"),
        pytest.param(token(iss="https://altra.cloudflareaccess.com"), id="iss-sbagliato"),
        pytest.param(token(exp=int(time.time()) - 60), id="scaduto"),
        pytest.param(token(kid="chiave-sconosciuta"), id="kid-sconosciuto"),
        pytest.param(_unsigned(), id="alg-none"),
    ],
)
def test_without_a_valid_access_token_every_route_is_403(assertion: str | None) -> None:
    console = _console()
    sent = {} if assertion is None else {"Cf-Access-Jwt-Assertion": assertion}

    for method, path in [("GET", "/health"), ("POST", "/session/link"), ("GET", "/audit")]:
        assert console.request(method, path, headers=sent).status_code == 403, (method, path)


def test_hs256_signed_with_the_public_key_is_refused() -> None:
    """La confusione d'algoritmo: la chiave pubblica usata come segreto HMAC."""
    public_pem = PRIVATE_KEY.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    header, payload, _ = token().split(".")
    signature = hmac.new(public_pem, f"{header}.{payload}".encode(), hashlib.sha256).digest()
    forged_header = (
        base64.urlsafe_b64encode(
            json.dumps({"alg": "HS256", "typ": "JWT", "kid": "chiave-1"}).encode()
        )
        .rstrip(b"=")
        .decode()
    )
    forged = (
        f"{forged_header}.{payload}." + base64.urlsafe_b64encode(signature).rstrip(b"=").decode()
    )

    response = _console().get("/health", headers={"Cf-Access-Jwt-Assertion": forged})

    assert response.status_code == 403


def test_unreadable_access_keys_are_a_visible_503_not_a_pass(caplog) -> None:
    response = _console(fail=True).get("/health", headers=headers())

    assert response.status_code == 503
    assert "D651" in caplog.text


def test_the_console_does_not_start_in_production_without_access() -> None:
    settings = Settings(
        database_path=":memory:",
        google_client_id=None,
        dev_mode=False,
        admin_rp_id=RP_ID,
        admin_origin=f"https://{RP_ID}",
    )
    with pytest.raises(ValueError, match="D651"):
        create_admin_app(settings=settings, store=Store())


def test_dev_mode_may_run_without_access() -> None:
    settings = Settings(
        database_path=":memory:",
        google_client_id=None,
        dev_mode=True,
        admin_rp_id=RP_ID,
        admin_origin=f"https://{RP_ID}",
    )
    assert (
        TestClient(create_admin_app(settings=settings, store=Store())).get("/health").status_code
        == 200
    )


@pytest.mark.parametrize(
    ("team", "aud"),
    [(TEAM, ""), ("", AUD), (f"https://{TEAM}", AUD), (f"{TEAM}/", AUD)],
)
def test_access_settings_are_declared_together_and_as_a_bare_host(team: str, aud: str) -> None:
    with pytest.raises(ValueError, match="D651"):
        Settings(
            database_path=":memory:",
            google_client_id=None,
            dev_mode=False,
            admin_access_team_domain=team,
            admin_access_aud=aud,
        ).verify()
