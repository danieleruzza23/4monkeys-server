"""Il log d'accesso di uvicorn, spento (D638)."""

from __future__ import annotations

import logging


class _NoAccessLog(logging.Filter):
    """Il log d'accesso di uvicorn **non esce**: IP e query con le posizioni.

    `/weather?latitude=`, `/crowding/count?route=&day=`: riga per riga, il
    registro di chi va dove che il prodotto non tiene (ADR 0002, D638).
    """

    def filter(self, record: logging.LogRecord) -> bool:
        return False


def quiet_access_log() -> None:
    """Un filtro sul logger e non `--no-access-log`: vale qualunque sia il comando."""
    access = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, _NoAccessLog) for f in access.filters):
        access.addFilter(_NoAccessLog())
