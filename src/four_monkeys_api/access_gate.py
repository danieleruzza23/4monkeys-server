"""Cloudflare Access verificato **dall'origine**, a ogni richiesta (D651, R123).

Access davanti ad `admin.` (D495) fermava solo chi passava da Cloudflare: con
`--resolve` sull'IP del VPS la console rispondeva senza. **Qui la console
pretende il JWT che Access firma**, e chi arriva da un'altra strada non ce l'ha.

**Si guarda l'header e basta** (`Cf-Access-Jwt-Assertion`): Cloudflare lo manda
sempre all'origine, e accettare anche il cookie `CF_Authorization` sarebbe una
seconda porta da provare. La firma la verifica PyJWT, **mai a mano**: e' la
classe di codice in cui un errore non da' un test rosso ma una verifica che
accetta tutto. `algorithms=["RS256"]` fisso: e' cio' che ferma `alg: none` e
la confusione HS256 con la chiave pubblica.
"""

from __future__ import annotations

import logging

import jwt
from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

HEADER = b"cf-access-jwt-assertion"

_log = logging.getLogger("uvicorn.error")


class AccessDenied(Exception):
    """Il gettone manca, o non e' di Access per questa applicazione."""


class AccessUnavailable(Exception):
    """Le chiavi di Access non si leggono: non e' un rifiuto, e' un guasto."""


class AccessVerifier:
    def __init__(self, *, team_domain: str, aud: str, jwks: jwt.PyJWKClient | None = None) -> None:
        self.issuer = f"https://{team_domain}"
        self.aud = aud
        self.jwks = jwks or jwt.PyJWKClient(f"{self.issuer}/cdn-cgi/access/certs")

    def verify(self, token: str | None) -> None:
        if not token:
            raise AccessDenied("nessun gettone di Access")
        try:
            key = self.jwks.get_signing_key_from_jwt(token).key
        except jwt.PyJWKClientConnectionError as error:
            raise AccessUnavailable(str(error)) from error
        except (jwt.PyJWKClientError, jwt.DecodeError) as error:
            raise AccessDenied(str(error)) from error
        try:
            jwt.decode(
                token,
                key,
                algorithms=["RS256"],
                audience=self.aud,
                issuer=self.issuer,
                options={"require": ["exp", "iss", "aud"]},
                # Un orologio del VPS avanti di qualche secondo non chiude fuori tutti.
                leeway=30,
            )
        except jwt.InvalidTokenError as error:
            raise AccessDenied(str(error)) from error


class AccessGate:
    """Middleware ASGI: **ogni** rotta dell'API della console, `/health` compresa.

    Copre 8001, non le pagine e i file statici di Next su 3200: quelli li chiude
    il Tunnel (D651d), che toglie `admin.` dall'IP pubblico.

    Un `/health` anonimo risponderebbe `ok` a chi salta Access, e la prova da
    fuori (`--resolve` sull'IP) non distinguerebbe piu' una console chiusa da
    una aperta.
    """

    def __init__(self, app: ASGIApp, *, verifier: AccessVerifier) -> None:
        self.app = app
        self.verifier = verifier

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        raw = dict(scope["headers"]).get(HEADER)
        try:
            # Fuori dal ciclo degli eventi: il primo fetch delle chiavi e un
            # `kid` sconosciuto vanno in rete, e bloccherebbero ogni richiesta.
            await run_in_threadpool(self.verifier.verify, raw.decode("latin-1") if raw else None)
        except AccessDenied:
            await JSONResponse({"detail": "accesso negato"}, status_code=403)(scope, receive, send)
            return
        except AccessUnavailable as error:
            _log.error("Access (D651): chiavi non leggibili, console ferma: %s", error)
            await JSONResponse({"detail": "verifica di Access non disponibile"}, status_code=503)(
                scope, receive, send
            )
            return
        await self.app(scope, receive, send)
