"""Il tetto al corpo di ogni richiesta (R92, D613).

**Sta nell'app e non solo sul bordo**: Caddy e Cloudflare sono fatti del
server acceso, non del repository, e un'origine raggiungibile saltandoli non
ne avrebbe nessuno. Il tetto sta sopra il corpo legittimo piu' grande — il
profilo Community con sei foto (~8,5 MB) — e i tetti per campo stanno nei
modelli.

Conta i byte **anche senza `Content-Length`**: un corpo a pezzi (chunked) non
lo dichiara, e fidarsi dell'header lascerebbe passare proprio quello.
"""

from __future__ import annotations

from fastapi import HTTPException, status
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

MAX_BODY_BYTES = 10 * 1024 * 1024

_DETAIL = "richiesta troppo grande"


class BodyLimit:
    def __init__(self, app: ASGIApp, *, max_bytes: int = MAX_BODY_BYTES) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        declared = dict(scope["headers"]).get(b"content-length")
        if declared is not None and declared.isdigit() and int(declared) > self.max_bytes:
            response = JSONResponse(
                {"detail": _DETAIL}, status_code=status.HTTP_413_CONTENT_TOO_LARGE
            )
            await response(scope, receive, send)
            return

        received = 0

        async def counted() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    # Sollevata dentro la lettura del corpo: la rotta non e'
                    # ancora partita, e FastAPI la rende come una 413.
                    raise HTTPException(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail=_DETAIL
                    )
            return message

        await self.app(scope, counted, send)
