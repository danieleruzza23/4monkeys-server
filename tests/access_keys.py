"""Un Cloudflare Access finto ma **crittograficamente vero** (D651).

Una chiave RSA vera e un JWKS servito da qui: la verifica che gira nei test e'
quella di produzione, senza rete. Un verificatore che accetta tutto avrebbe
reso verdi i test della console anche col cancello rotto.
"""

from __future__ import annotations

import json
import time
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from four_monkeys_api.access_gate import AccessVerifier

TEAM = "squadra.cloudflareaccess.com"
AUD = "aud-della-console"
KID = "chiave-1"

PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


class StaticJwks(jwt.PyJWKClient):
    """Il JWKS dalla memoria: `fetch_data` e' l'unico passo che va in rete."""

    def __init__(self, keys: dict[str, Any] | None = None, *, fail: bool = False) -> None:
        super().__init__(f"https://{TEAM}/cdn-cgi/access/certs", cache_keys=False)
        self._keys = keys if keys is not None else {KID: PRIVATE_KEY.public_key()}
        self._fail = fail

    def fetch_data(self) -> Any:
        if self._fail:
            raise jwt.PyJWKClientConnectionError("rete giu'")
        entries = []
        for kid, key in self._keys.items():
            entry = json.loads(RSAAlgorithm.to_jwk(key))
            entry.update(kid=kid, use="sig", alg="RS256")
            entries.append(entry)
        return {"keys": entries}


def verifier(**kwargs: Any) -> AccessVerifier:
    return AccessVerifier(team_domain=TEAM, aud=AUD, jwks=StaticJwks(**kwargs))


def token(*, key: Any = None, kid: str = KID, algorithm: str = "RS256", **claims: Any) -> str:
    payload = {
        "aud": [AUD],
        "iss": f"https://{TEAM}",
        "exp": int(time.time()) + 3600,
        "iat": int(time.time()),
        "email": "operatore@example.org",
        **claims,
    }
    return jwt.encode(
        payload, key if key is not None else PRIVATE_KEY, algorithm=algorithm, headers={"kid": kid}
    )


def headers() -> dict[str, str]:
    return {"Cf-Access-Jwt-Assertion": token()}
